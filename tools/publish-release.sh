#!/usr/bin/env bash
# Publishes Xrypt for one platform of a release, on Linux: one self-contained executable in release/<rid>, with the
# documents that travel with it. tools/repro-build.sh runs it inside the pinned SDK image for every release archive, and
# ./publish-linux.sh runs it for x64 Linux. The .NET SDK writes the Windows program (icon, version information, manifest)
# and the macOS one (with its ad hoc signature) on Linux as well. Run ./build.sh first, since a release runs the same
# unit tests before it publishes.
#
# Needs the .NET SDK named in global.json, openssl for the runtime pack check, and Perl for macOS.
#
# Three checks guard what goes into the executable:
#   - the restore before publishing is locked, so every NuGet package is the one in the committed packages.lock.json
#     files (the publish restore itself is not locked, and reuses what that restore put in the cache);
#   - the .NET runtime packs that the publish downloads, which no lock file can describe, must match the hashes in
#     tools/runtime-packs.sha512;
#   - the publish restore may add only the single-file analyzer tasks to the lock files, nothing else.
# The publish restore writes entries into the lock files of src/Xrypt.App and src/Xrypt.Engine that are not
# committed. The script puts those files back when it ends, whether it succeeded or not.
#
# Usage: tools/publish-release.sh <linux-x64|osx-arm64|win-x64>
set -euo pipefail
cd "$(dirname "$0")/.."
# Neither the .NET CLI nor Avalonia's build tasks send usage data from this build.
export DOTNET_CLI_TELEMETRY_OPTOUT=1 AVALONIA_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1

RID=${1:-}
case "$RID" in
    linux-x64 | osx-arm64) PROGRAM=Xrypt ;;
    win-x64) PROGRAM=Xrypt.exe ;;
    *) echo "usage: tools/publish-release.sh <linux-x64|osx-arm64|win-x64>" >&2; exit 2 ;;
esac
OUT=release/$RID
DOCS=(README.md SECURITY.md CHANGELOG.md LICENSE THIRD-PARTY-NOTICES.md) # the same list as release.yml
LOCKS=(src/Xrypt.App/packages.lock.json src/Xrypt.Engine/packages.lock.json)

command -v openssl > /dev/null || { echo "openssl is needed to check the runtime packs" >&2; exit 1; }
sdk=$(sed -n 's/.*"version": *"\([^"]*\)".*/\1/p' global.json)
if ! command -v dotnet > /dev/null || ! version=$(dotnet --version 2> /dev/null); then
    echo "The .NET SDK $sdk is needed (see global.json): https://dotnet.microsoft.com/download/dotnet/10.0" >&2
    exit 1
fi
echo "==> .NET SDK $version"

backup=$(mktemp -d)
for f in "${LOCKS[@]}"; do
    mkdir -p "$backup/$(dirname "$f")"
    cp "$f" "$backup/$f"
done
put_back_locks() {
    for f in "${LOCKS[@]}"; do cp "$backup/$f" "$f"; done
    rm -rf "$backup"
}
trap put_back_locks EXIT

echo "==> Restoring packages (locked: they must match the committed lock files)"
dotnet restore Xrypt.sln --locked-mode

echo "==> Publishing $RID (single file and self-contained, as set in src/Xrypt.App/Xrypt.App.csproj)"
rm -rf "$OUT"
dotnet publish src/Xrypt.App/Xrypt.App.csproj -c Release -r "$RID" -o "$OUT"

echo "==> Checking the runtime packs against tools/runtime-packs.sha512"
bash tools/runtime-packs.sh check
echo "==> Checking what the publish restore added to the lock files"
bash tools/runtime-packs.sh locks "$backup"

# A Release build leaves the Engine's symbol file in the output; a release does not ship one.
rm -f "$OUT"/*.pdb

install -m 0644 "${DOCS[@]}" "$OUT/"
chmod +x "$OUT/$PROGRAM"
if [ "$RID" = osx-arm64 ]; then
    echo "==> Checking the signature (a Mac with Apple Silicon starts no unsigned program)"
    bash tools/check-mac-signature.sh "$OUT/$PROGRAM"
fi
echo
echo "Published $OUT/$PROGRAM"
echo "  SHA-256 $(sha256sum "$OUT/$PROGRAM" | cut -d' ' -f1)"
echo "It runs without a .NET install. Keep the documents beside it: THIRD-PARTY-NOTICES.md holds the notices that the"
echo "licenses of the libraries built into Xrypt require."
