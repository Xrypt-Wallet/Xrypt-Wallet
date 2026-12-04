#!/usr/bin/env bash
# Holds the packs that a self-contained publish pulls from nuget.org, and that no packages.lock.json describes (the
# .NET runtime and apphost of each release platform, and the single-file analyzer tasks), to the hashes in
# tools/runtime-packs.sha512.
#
#   tools/runtime-packs.sh check [--restore]   fail when a pack in the NuGet cache is not the pinned one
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
set -euo pipefail
cd "$(dirname "$0")/.."
command -v openssl > /dev/null || { echo "::error::openssl is needed to hash the packs"; exit 1; }

PINS=tools/runtime-packs.sha512
PROJECT=src/Xrypt.App/Xrypt.App.csproj
RIDS="win-x64 linux-x64 osx-x64 osx-arm64"

restore() {
    # The publish restore, for which the project sets self-contained. It adds the single-file analyzer package to
    # packages.lock.json, which is not committed, so the lock files are restored afterward.
    local backup rc=0
    backup=$(mktemp -d)
    cp src/Xrypt.Engine/packages.lock.json "$backup/core.json"
    cp src/Xrypt.App/packages.lock.json "$backup/desktop.json"
    dotnet restore "$PROJECT" -p:_IsPublishing=true || rc=$?
    cp "$backup/core.json" src/Xrypt.Engine/packages.lock.json
    cp "$backup/desktop.json" src/Xrypt.App/packages.lock.json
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
        done
        [ "$seen" -gt 0 ] || { echo "::error::no runtime packs found in the NuGet cache"; failed=1; }
        [ "$failed" -eq 0 ] && echo "The runtime packs match $PINS ($seen of version $want checked, $skipped of other versions skipped)."
        exit "$failed"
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
        echo "usage: $0 check [--restore] | update" >&2
        exit 2
        ;;
esac
