#!/usr/bin/env bash
# Holds the packs that a self-contained publish pulls from nuget.org, and that no packages.lock.json describes (the
# .NET runtime and apphost of each release platform, and the single-file analyzer tasks), to the hashes in
# tools/runtime-packs.sha512.
#
#   tools/runtime-packs.sh check [--restore]   fail when a pack in the NuGet cache is not the pinned one
#   tools/runtime-packs.sh locks [DIR]         fail when a publish restore added a package to a lock file
#   tools/runtime-packs.sh update              rewrite the pin file from a clean download (after raising the SDK)
#
# --restore runs the publish restore first, which downloads the packs without building anything. The hash is the
# SHA-512 of each downloaded .nupkg, computed here in base64 (the form NuGet writes beside it as .nupkg.sha512). The
# sidecar is a file in the same cache, so a pack swapped there could bring a matching sidecar, and a sidecar that
# disagrees with its .nupkg fails as well.
#
# The check covers the packs of the version the SDK in global.json publishes with (its bundled runtime), which is the
# version a publish on this computer uses. When that version is not in the pin file, the check fails: the SDK in
# global.json changed, and the pins are reviewed and refreshed with "update" in the same change. Packs of other
# versions in a shared NuGet cache (left by an older SDK) are counted and skipped, since no publish here uses them.
#
# The SDK carries the apphost pack of the system it runs on in its own packs folder, and a publish for that system
# takes the host stub (singlefilehost, the start of the executable) from there, not from NuGet. The check therefore
# downloads every platform's apphost pack and requires the SDK's own singlefilehost and apphost (.exe on Windows) to
# equal the same files in the pinned package. The other files there (libnethost, nethost.h and the like) serve
# programs that host .NET themselves and never reach a published program, and the macOS SDK's libnethost.dylib
# differs from the NuGet copy, so they are not compared.
#
# "locks" compares the lock files after a publish with the committed ones (in DIR, laid out like the repository, or
# in git's HEAD) and fails on any package the publish restore added beyond the single-file analyzer tasks
# (Microsoft.NET.ILLink.Tasks). A package the SDK starts to bring in silently would otherwise pass unseen.
set -euo pipefail
cd "$(dirname "$0")/.."
command -v openssl > /dev/null || { echo "::error::openssl is needed to hash the packs"; exit 1; }

PINS=tools/runtime-packs.sha512
PROJECT=src/Xrypt.App/Xrypt.App.csproj
RIDS="win-x64 linux-x64 osx-x64 osx-arm64"

LOCKS="src/Xrypt.App/packages.lock.json src/Xrypt.Engine/packages.lock.json"

# Prints the package ids a lock file names, lower-cased, one per line: the objects at the third level
# ("dependencies", then a target such as net10.0 or net10.0/linux-x64, then the package).
lock_ids() {
    tr -d '\r' | grep -oE '^ {6}"[^"]+": \{' | sed -E 's/^ +"([^"]+)".*/\1/' | tr 'A-Z' 'a-z' | sort -u
}

# Fails when a lock file in the working tree names a package that the committed one ($1, a folder laid out like the
# repository; git's HEAD when empty) does not, other than the single-file analyzer tasks the publish restore adds.
lock_additions() {
    local committed=${1:-} f added failed=0
    if [ -n "$committed" ] && command -v cygpath > /dev/null 2>&1; then
        committed=$(cygpath -u "$committed")
    fi
    for f in $LOCKS; do
        if [ -n "$committed" ]; then
            added=$(comm -13 <(lock_ids < "$committed/$f") <(lock_ids < "$f"))
        else
            added=$(comm -13 <(git show "HEAD:$f" | lock_ids) <(lock_ids < "$f"))
        fi
        added=$(grep -vx 'microsoft.net.illink.tasks' <<< "$added" || true)
        if [ -n "$added" ]; then
            echo "::error::the publish restore added packages to $f that the committed lock file does not name: $(tr '\n' ' ' <<< "$added")"
            failed=1
        fi
    done
    return $failed
}

restore() {
    # The publish restore, for which the project sets self-contained. It adds the single-file analyzer package to
    # packages.lock.json, which is not committed, so the lock files are restored afterward, once nothing else was added.
    local backup rc=0
    backup=$(mktemp -d)
    mkdir -p "$backup/src/Xrypt.Engine" "$backup/src/Xrypt.App"
    cp src/Xrypt.Engine/packages.lock.json "$backup/src/Xrypt.Engine/packages.lock.json"
    cp src/Xrypt.App/packages.lock.json "$backup/src/Xrypt.App/packages.lock.json"
    dotnet restore "$PROJECT" -p:_IsPublishing=true || rc=$?
    [ "$rc" -ne 0 ] || lock_additions "$backup" || rc=$?
    cp "$backup/src/Xrypt.Engine/packages.lock.json" src/Xrypt.Engine/packages.lock.json
    cp "$backup/src/Xrypt.App/packages.lock.json" src/Xrypt.App/packages.lock.json
    rm -rf "$backup"
    return $rc
}

cache_dir() {
    local dir
    if [ -n "${NUGET_PACKAGES:-}" ]; then
        dir=$NUGET_PACKAGES
    else
        dir=$(dotnet nuget locals global-packages --list | sed 's/^global-packages: *//' | tr -d '\r')
    fi
    # In Git Bash on Windows, C:\Temp becomes /c/Temp
    if command -v cygpath > /dev/null 2>&1; then
        dir=$(cygpath -u "$dir")
    fi
    printf '%s\n' "$dir"
}

# The SDK carries the app host of the system it runs on, so a restore never downloads that one while the release
# jobs on the other systems do. Every platform is fetched, so the pins cover each release job whichever system runs
# "update".
fetch_hosts() {
    local version=$1 dir rid
    dir=$(mktemp -d)
    {
        echo '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net10.0</TargetFramework></PropertyGroup><ItemGroup>'
        for rid in $RIDS; do
            echo "<PackageDownload Include=\"Microsoft.NETCore.App.Host.$rid\" Version=\"[$version]\" />"
        done
        echo '</ItemGroup></Project>'
    } > "$dir/hosts.csproj"
    dotnet restore "$dir/hosts.csproj" > /dev/null
    rm -rf "$dir"
}

# Prints the SHA-512 of a file in base64 on one line, as NuGet writes it.
sha512_base64() {
    openssl dgst -sha512 -binary "$1" | base64 | tr -d '\r\n'
}

# Names the tool that reads a file out of a zip (a .nupkg): unzip where it is installed, else a Python with its
# zipfile module, which every GitHub runner has, else Perl's IO::Uncompress::Unzip, which the .NET SDK image has when
# it has neither (tools/repro-build.sh builds there). The Windows image of 2026-12-07 has no unzip in Git Bash. A Store
# alias that only offers to install Python fails the import and is passed over.
zip_reader() {
    local py
    if command -v unzip > /dev/null; then echo unzip; return 0; fi
    for py in python3 python; do
        if command -v "$py" > /dev/null && "$py" -c "import zipfile" > /dev/null 2>&1; then echo "$py"; return 0; fi
    done
    if command -v perl > /dev/null && perl -MIO::Uncompress::Unzip -e 1 > /dev/null 2>&1; then echo perl; return 0; fi
    return 1
}

# A path a Windows program can open: Git Bash's /c/... becomes C:/...; elsewhere the path is kept.
native_path() {
    if command -v cygpath > /dev/null 2>&1; then cygpath -m "$1"; else printf '%s' "$1"; fi
}

# zip_has <zip> <entry>: whether the zip holds the entry. zip_cat <zip> <entry>: writes the entry to stdout.
# Both read with the tool in $ZIP, from zip_reader.
zip_has() {
    if [ "$ZIP" = unzip ]; then unzip -l "$1" "$2" > /dev/null 2>&1; return; fi
    if [ "$ZIP" = perl ]; then
        perl -MIO::Uncompress::Unzip -e 'IO::Uncompress::Unzip->new($ARGV[0], Name => $ARGV[1]) or exit 1' "$1" "$2" > /dev/null 2>&1
        return
    fi
    "$ZIP" -c 'import sys, zipfile; zipfile.ZipFile(sys.argv[1]).getinfo(sys.argv[2])' "$(native_path "$1")" "$2" > /dev/null 2>&1
}

zip_cat() {
    if [ "$ZIP" = unzip ]; then unzip -p "$1" "$2"; return; fi
    if [ "$ZIP" = perl ]; then
        perl -MIO::Uncompress::Unzip -e 'my $z = IO::Uncompress::Unzip->new($ARGV[0], Name => $ARGV[1]) or die "no entry\n";
            binmode STDOUT; my ($b, $n); print $b while ($n = $z->read($b)) > 0; die "read error\n" if $n < 0' "$1" "$2"
        return
    fi
    "$ZIP" -c 'import sys, zipfile; sys.stdout.buffer.write(zipfile.ZipFile(sys.argv[1]).read(sys.argv[2]))' "$(native_path "$1")" "$2"
}

# Compares the host stubs a publish takes from the SDK's own apphost packs (for the system the SDK runs on),
# singlefilehost and apphost (.exe on win-*), with the same files inside the pinned NuGet package of that version,
# which the caller has already checked. A stub missing from either side fails, so the check never passes having
# compared nothing. Prints how many files were compared.
sdk_hosts_match() {
    local version=$1 packs dir rid native nupkg f name sdk pinned compared=0 failed=0 ZIP
    ZIP=$(zip_reader) || { echo "::error::unzip, Python or Perl is needed to compare the SDK's apphost pack with the pinned one" >&2; return 1; }
    packs=$(dotnet msbuild "$PROJECT" -getProperty:NetCoreTargetingPackRoot | tr -d '\r\n')
    [ -n "$packs" ] || { echo "::error::could not read the SDK's packs folder" >&2; return 1; }
    if command -v cygpath > /dev/null 2>&1; then
        packs=$(cygpath -u "$packs")
    fi
    dir=$(cache_dir)
    for rid in $RIDS; do
        native="$packs/Microsoft.NETCore.App.Host.$rid/$version/runtimes/$rid/native"
        [ -d "$native" ] || continue
        nupkg="$dir/microsoft.netcore.app.host.$rid/$version/microsoft.netcore.app.host.$rid.$version.nupkg"
        [ -f "$nupkg" ] || { echo "::error::the $version apphost pack for $rid is not in the NuGet cache, so the SDK's copy could not be compared" >&2; failed=1; continue; }
        local ext=""
        case "$rid" in win-*) ext=".exe" ;; esac
        for name in "singlefilehost$ext" "apphost$ext"; do
            f="$native/$name"
            if [ ! -f "$f" ]; then
                echo "::error::the SDK's $rid apphost pack has no $name, so it could not be compared" >&2
                failed=1
                continue
            fi
            if ! zip_has "$nupkg" "runtimes/$rid/native/$name"; then
                echo "::error::the pinned Microsoft.NETCore.App.Host.$rid $version package has no $name" >&2
                failed=1
                continue
            fi
            sdk=$(sha512_base64 "$f")
            pinned=$(zip_cat "$nupkg" "runtimes/$rid/native/$name" | openssl dgst -sha512 -binary | base64 | tr -d '\r\n')
            if [ "$sdk" != "$pinned" ]; then
                echo "::error::the SDK's $rid apphost file $name differs from the pinned Microsoft.NETCore.App.Host.$rid $version package" >&2
                failed=1
            fi
            compared=$((compared + 1))
        done
    done
    echo "$compared"
    return $failed
}

# Prints the version of the runtime packs that the SDK selected by global.json publishes with.
sdk_pack_version() {
    dotnet msbuild "$PROJECT" -getProperty:BundledNETCoreAppPackageVersion | tr -d '\r\n '
}

# Prints "<id> <version> <hash>" for every pack of interest in the cache, with ids lower-cased as NuGet stores them. The
# hash is that of the .nupkg; MISSING means no .nupkg, and SIDECAR means the .nupkg.sha512 of NuGet beside it disagrees.
# With a version argument, packs of any other version are printed as OTHER and not hashed.
found() {
    local only=${1:-} dir id version hash nupkg sidecar
    dir=$(cache_dir)
    for id in microsoft.net.illink.tasks \
        $(for r in $RIDS; do echo "microsoft.netcore.app.runtime.$r microsoft.netcore.app.host.$r"; done); do
        [ -d "$dir/$id" ] || continue
        for version in $(ls "$dir/$id"); do
            if [ -n "$only" ] && [ "$version" != "$only" ]; then
                echo "$id $version OTHER"
                continue
            fi
            nupkg="$dir/$id/$version/$id.$version.nupkg"
            [ -f "$nupkg" ] || { echo "$id $version MISSING"; continue; }
            hash=$(sha512_base64 "$nupkg")
            sidecar="$nupkg.sha512"
            if [ -f "$sidecar" ] && [ "$(tr -d '\r\n ' < "$sidecar")" != "$hash" ]; then
                echo "$id $version SIDECAR"
                continue
            fi
            echo "$id $version $hash"
        done
    done
}

case "${1:-check}" in
    check)
        [ "${2:-}" = "--restore" ] && restore
        want=$(sdk_pack_version)
        [ -n "$want" ] || { echo "::error::could not read the SDK's runtime pack version"; exit 1; }
        fetch_hosts "$want" # every platform's apphost pack, including the one the SDK carries itself
        failed=0
        seen=0
        skipped=0
        entries=$(found "$want")
        while read -r id version hash; do
            [ -n "$id" ] || continue
            if [ "$hash" = "OTHER" ]; then
                skipped=$((skipped + 1))
                continue
            fi
            seen=$((seen + 1))
            # Whole fields are compared as text, because in a pattern the dots of an id or a version match any character.
            pinned=$(awk -v id="$id" -v ver="$version" '$1 == id && $2 == ver { print $3; exit }' "$PINS" | tr -d '\r')
            if [ "$hash" = "MISSING" ]; then
                echo "::error::$id $version has no .nupkg in the NuGet cache, so it could not be checked"
                failed=1
            elif [ "$hash" = "SIDECAR" ]; then
                echo "::error::$id $version: the .nupkg.sha512 NuGet keeps beside it does not match the package"
                failed=1
            elif [ -z "$pinned" ]; then
                echo "::error::$id $version is not in $PINS (the SDK changed? run tools/runtime-packs.sh update and review the change)"
                failed=1
            elif [ "$pinned" != "$hash" ]; then
                echo "::error::$id $version is not the pinned package (its hash differs from $PINS)"
                failed=1
            fi
        done <<< "$entries"
        for rid in $RIDS; do
            if ! grep -qF "microsoft.netcore.app.runtime.$rid $want " <<< "$entries"; then
                echo "::error::the $want runtime pack for $rid was not downloaded, so nothing was checked for it"
                failed=1
            fi
            if ! grep -qF "microsoft.netcore.app.host.$rid $want " <<< "$entries"; then
                echo "::error::the $want apphost pack for $rid was not downloaded, so nothing was checked for it"
                failed=1
            fi
        done
        hosts=0
        if [ "$failed" -eq 0 ]; then
            hosts=$(sdk_hosts_match "$want" | tail -n 1) || failed=1
        fi
        [ "$seen" -gt 0 ] || { echo "::error::no runtime packs found in the NuGet cache"; failed=1; }
        [ "$failed" -eq 0 ] && echo "The runtime packs match $PINS ($seen of version $want checked, $skipped of other versions skipped; $hosts host stubs of the SDK's own apphost pack equal the pinned ones)."
        exit "$failed"
        ;;
    locks)
        lock_additions "${2:-}"
        echo "The lock files name no package beyond the committed ones and the single-file analyzer tasks."
        ;;
    update)
        # A cache of its own, so only the packs this SDK brings are recorded.
        NUGET_PACKAGES=$(mktemp -d)
        export NUGET_PACKAGES
        restore
        fetch_hosts "$(ls "$NUGET_PACKAGES/microsoft.netcore.app.runtime.linux-x64" | head -n 1)"
        {
            echo "# id version sha512 (base64, of the .nupkg as NuGet stores it). Refreshed by tools/runtime-packs.sh update"
            echo "# when the SDK in global.json changes; checked after every publish (see RELEASE.md)."
            found | grep -v -e ' MISSING$' -e ' SIDECAR$' | sort
        } > "$PINS"
        rm -rf "$NUGET_PACKAGES"
        echo "Wrote $PINS"
        ;;
    *)
        echo "usage: $0 check [--restore] | locks [DIR] | update" >&2
        exit 2
        ;;
esac
