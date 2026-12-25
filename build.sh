#!/usr/bin/env bash
# Builds Xrypt and runs its unit tests the way CI does on every push:
#   1. a locked restore, so every NuGet package is the one recorded in the committed packages.lock.json files;
#   2. a Release build of the whole solution, where any warning fails the build (Directory.Build.props);
#   3. the unit tests, through tools/UnitRunner, which fails when a test fails or when it finds no tests.
#
# Needs the .NET SDK version named in global.json. Its rollForward is "disable", so no other version is used,
# not even a newer patch: the SDK decides which .NET runtime a release carries.
#
# Usage: ./build.sh
set -euo pipefail
cd "$(dirname "$0")"
# Neither the .NET CLI nor Avalonia's build tasks send usage data from this build.
export DOTNET_CLI_TELEMETRY_OPTOUT=1 AVALONIA_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1

sdk=$(sed -n 's/.*"version": *"\([^"]*\)".*/\1/p' global.json)
if ! command -v dotnet > /dev/null || ! version=$(dotnet --version 2> /dev/null); then
    echo "The .NET SDK $sdk is needed (see global.json): https://dotnet.microsoft.com/download/dotnet/10.0" >&2
    exit 1
fi
echo "==> .NET SDK $version"

echo "==> Restoring packages (locked: they must match the committed lock files)"
dotnet restore Xrypt.sln --locked-mode

echo "==> Building (Release, warnings are errors)"
dotnet build Xrypt.sln -c Release --no-restore

echo "==> Running the unit tests"
dotnet run -c Release --no-build --project tools/UnitRunner

cat << 'EOF'

Build OK.

Run the program:
  dotnet run -c Release --project src/Xrypt.App
It uses the same data folder as an installed Xrypt (~/.config/Xrypt on Linux, ~/Library/Application Support/Xrypt
on macOS), so on a computer that already has a vault, it opens that vault. Try changes on stagenet first
(STAGENET-TESTING.md).

Optional checks, which CI also runs on every push:
  # Every screen renders with no binding error, and the Receive QR code decodes to the address shown
  # (the QR check needs zbarimg, from the zbar-tools package):
  dotnet run -c Release --project tools/ScreenChecks -- ui-snapshots
  # The real monero-wallet-rpc against a private regtest chain (STAGENET-TESTING.md shows how to start one):
  XRYPT_WALLET_RPC=/path/to/monero-wallet-rpc XRYPT_DAEMON=http://127.0.0.1:18081 XRYPT_NETWORK=regtest \
    dotnet test tests/Xrypt.Chain.Tests -c Release

A single-file build: ./publish-linux.sh on Linux, publish-windows.ps1 on Windows (RELEASE.md says how to build the
bytes of a release).
EOF
