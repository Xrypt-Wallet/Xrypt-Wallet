#!/usr/bin/env bash
# Publishes a single-file, self-contained Linux release of Xrypt. Requires the .NET 10 SDK.
set -euo pipefail
cd "$(dirname "$0")"
# Neither the .NET CLI nor Avalonia's build tasks send usage data from this build.
export DOTNET_CLI_TELEMETRY_OPTOUT=1 AVALONIA_TELEMETRY_OPTOUT=1
RID="linux-x64"
OUT="release/$RID"
echo "==> Cleaning previous release"; rm -rf "$OUT"
echo "==> Restoring in locked mode (the packages must be the ones in the committed lock files)"
dotnet restore Xrypt.sln --locked-mode
echo "==> Publishing ($RID, single-file, self-contained)"
dotnet publish src/Xrypt.App/Xrypt.App.csproj \
    -c Release -r "$RID" \
    -p:PublishSingleFile=true -p:SelfContained=true \
    -o "$OUT"
# Publishing adds entries the lock files cannot describe (the SDK's own tasks for a self-contained build) to
# packages.lock.json. Do not commit them. The locked restore above is what holds the graph to the committed one.
chmod +x "$OUT/Xrypt" || true
echo; echo "Published $OUT/Xrypt"
