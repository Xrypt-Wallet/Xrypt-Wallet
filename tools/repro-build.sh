#!/usr/bin/env bash
# Builds a release archive from a commit, inside a .NET SDK image named by its digest: the Linux and macOS tar.gz and the
# Windows zip. The release workflow builds its archives with this same script, so anyone can rebuild a published one and
# compare (tools/verify-reproducible.sh, RELEASE.md, Reproducible archives). Needs git and Docker.
#
#   tools/repro-build.sh [--rid RID] [--ref REF] [--output FILE] [--build-dir DIR] [--cpus N] [--fake-date OFFSET]
#
#   --rid RID          linux-x64 (when not given), osx-arm64 or win-x64. All of them are built on Linux.
#   --ref REF          the commit to build, HEAD when not given. Only committed files are built.
#   --output FILE      where the archive goes, release/Xrypt-v<version>-<rid>.tar.gz (.zip for win-x64) when not given
#   --build-dir DIR    where the sources sit inside the container (/src), to show that it does not matter
#   --cpus N           let the container use N processors, to show that the count does not matter
#   --fake-date OFFSET move the clock of the build, such as +3d, to show that the day does not matter. It installs
#                      libfaketime from the image's distribution, so a release build never uses it.
#
# DOCKER names the command to use when it is not "docker", such as "sudo docker".
#
# The container gets the committed files of one commit and nothing else: no .git folder, no output of an earlier build
# (both change the bytes of the program, see RELEASE.md), no environment of this computer. It runs
# tools/publish-release.sh, which holds the publish to the lock files and the pinned runtime packs, then
# tools/pack-release.sh.
set -euo pipefail

# The SDK that global.json names, in Microsoft's image, pinned by digest so a moved tag cannot change what builds a
# release. After raising the SDK in global.json, pull the new tag, read its digest (docker images --digests) and change
# this line, in one change with the runtime pack pins. A unit test holds the tag to global.json.
IMAGE=mcr.microsoft.com/dotnet/sdk:10.0.404-noble@sha256:cf3f65c82e25016f002204a1940137934f5a368b4fa7084b6b744b08a4832eff

fail() {
    echo "repro-build.sh: $*" >&2
    exit 1
}

# The part that runs inside the container, from the copy of this script in the commit being built.
inside() {
    [ $# -eq 2 ] || fail "--inside takes the platform and the archive to write"
    export CI=true LANG=C.UTF-8 LC_ALL=C.UTF-8 TZ=UTC0
    export DOTNET_CLI_TELEMETRY_OPTOUT=1 AVALONIA_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1
    umask 022
    cd "$(dirname "${BASH_SOURCE[0]}")/.."
    if [ -n "${XRYPT_FAKE_DATE:-}" ]; then
        apt-get update -qq > /dev/null
        apt-get install -y -qq --no-install-recommends faketime > /dev/null
        local lib=(/usr/lib/*/faketime/libfaketime.so.1)
        # The monotonic clock is moved too (libfaketime's default). Leaving it real makes .NET's timed waits end at once,
        # some of the time, and MSBuild then fails to start.
        export LD_PRELOAD=${lib[0]} FAKETIME=$XRYPT_FAKE_DATE
        echo "==> The clock of this build reads $(date -u +%Y-%m-%d)"
    fi
    bash tools/publish-release.sh "$1"
    unset LD_PRELOAD FAKETIME
    bash tools/pack-release.sh "$1" "release/$1" "$2"
}

if [ "${1:-}" = "--inside" ]; then
    shift
    inside "$@"
    exit
fi

rid=linux-x64
ref=HEAD
output=""
build_dir=/src
cpus=""
fake_date=""
while [ $# -gt 0 ]; do
    case "$1" in
        --rid | --ref | --output | --build-dir | --cpus | --fake-date)
            [ $# -ge 2 ] || fail "$1 needs a value"
            case "$1" in
                --rid) rid=$2 ;;
                --ref) ref=$2 ;;
                --output) output=$2 ;;
                --build-dir) build_dir=$2 ;;
                --cpus) cpus=$2 ;;
                --fake-date) fake_date=$2 ;;
            esac
            shift 2
            ;;
        *) fail "unknown argument $1 (see the header of this file)" ;;
    esac
done
case "$rid" in
    linux-x64 | osx-arm64) extension=tar.gz ;;
    win-x64) extension=zip ;;
    *) fail "--rid takes linux-x64, osx-arm64 or win-x64" ;;
esac
[[ "$build_dir" =~ ^(/[A-Za-z0-9_.-]+)+$ ]] || fail "--build-dir takes an absolute path of letters, digits, '.', '_' and '-'"
[[ -z "$cpus" || "$cpus" =~ ^[1-9][0-9]*$ ]] || fail "--cpus takes a number"

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
command -v git > /dev/null || fail "git is needed"
read -ra docker <<< "${DOCKER:-docker}"
command -v "${docker[0]}" > /dev/null || fail "${docker[0]} is needed"

commit=$(git -C "$root" rev-parse --verify --quiet "$ref^{commit}") || fail "$ref is not a commit of $root"
git -C "$root" cat-file -e "$commit:tools/repro-build.sh" 2> /dev/null ||
    fail "${commit:0:7} is older than tools/repro-build.sh. Check it out and follow its own RELEASE.md."
# The image and the SDK come from the commit being built, so an older tag is built with what it was released with.
image=$(git -C "$root" show "$commit:tools/repro-build.sh" | sed -n 's/^IMAGE=//p' | head -n 1)
sdk=$(git -C "$root" show "$commit:global.json" | sed -n 's/.*"version": *"\([^"]*\)".*/\1/p')
[[ "$image" == *":$sdk-noble@sha256:"* ]] ||
    fail "the image of ${commit:0:7} ($image) is not for the SDK $sdk of its global.json"
# The commit's own time, so that the archive's times do not depend on when it is built.
epoch=$(git -C "$root" log -1 --format=%ct "$commit")
version=$(git -C "$root" show "$commit:src/Xrypt.App/Xrypt.App.csproj" |
    sed -n 's:.*<ReleaseVersion>\(.*\)</ReleaseVersion>.*:\1:p' | head -n 1)
[ -n "$version" ] || fail "no <ReleaseVersion> in Xrypt.App.csproj of ${commit:0:7}"
[ -n "$output" ] || output="$root/release/Xrypt-v$version-$rid.$extension"
if [ "$ref" = HEAD ] && [ -n "$(git -C "$root" status --porcelain 2> /dev/null)" ]; then
    echo "Note: uncommitted changes are not part of this build. It builds the commit ${commit:0:7}."
fi

options=(--platform linux/amd64 -e "SOURCE_DATE_EPOCH=$epoch" -e "XRYPT_FAKE_DATE=$fake_date")
[ -z "$cpus" ] || options+=(--cpuset-cpus "0-$((cpus - 1))")

echo "==> Building ${commit:0:7} ($version) for $rid in $image"
container=$("${docker[@]}" create "${options[@]}" "$image" \
    bash "$build_dir/tools/repro-build.sh" --inside "$rid" /out/archive)
trap '"${docker[@]}" rm -f "$container" > /dev/null 2>&1' EXIT
# The committed files, with the line ends .gitattributes names, whatever this computer's git settings say.
git -C "$root" -c core.autocrlf=false -c core.eol=lf archive --format=tar --prefix="${build_dir#/}/" "$commit" |
    "${docker[@]}" cp - "$container:/"
"${docker[@]}" start --attach "$container"

mkdir -p "$(dirname "$output")"
"${docker[@]}" cp "$container:/out/archive" "$output"
echo
echo "Wrote $output"
echo "  SHA-256 $(sha256sum "$output" | cut -d' ' -f1)"
