#!/usr/bin/env bash
# Restores, builds and runs the unit tests in one go. Requires the .NET 10 SDK.
set -euo pipefail
cd "$(dirname "$0")"
# Neither the .NET CLI nor Avalonia's build tasks send usage data from this build.
export DOTNET_CLI_TELEMETRY_OPTOUT=1 AVALONIA_TELEMETRY_OPTOUT=1

echo "==> dotnet --version"
dotnet --version

echo "==> Restoring packages"
dotnet restore Xrypt.sln --locked-mode # the packages must be the committed ones (refresh the lock files after a package change)

echo "==> Building (Release, warnings are errors)"
dotnet build Xrypt.sln -c Release --no-restore

echo "==> Running the unit tests"
dotnet run -c Release --no-build --project tools/UnitRunner

echo
echo "Build OK. Launch the app with:"
echo "  dotnet run --project src/Xrypt.App -c Release"
echo
echo "Optional checks:"
echo "  # Every screen renders with zero binding errors; the Receive QR decodes to the shown address"
echo "  # (needs zbarimg for the QR check):"
echo "  dotnet run -c Release --project tools/ScreenChecks -- ui-snapshots"
echo "  # Real monero-wallet-rpc against a private regtest chain (see STAGENET-TESTING.md):"
echo "  XRYPT_WALLET_RPC=/path/to/monero-wallet-rpc XRYPT_DAEMON=http://127.0.0.1:18081 XRYPT_NETWORK=regtest \\"
echo "    dotnet test tests/Xrypt.Chain.Tests -c Release"
