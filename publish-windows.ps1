# Publishes a single-file, self-contained Windows release of Xrypt. Requires the .NET 10 SDK.
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
# Neither the .NET CLI nor Avalonia's build tasks send usage data from this build.
$env:DOTNET_CLI_TELEMETRY_OPTOUT = "1"
$env:AVALONIA_TELEMETRY_OPTOUT = "1"

$rid = "win-x64"
$out = "release/$rid"

Write-Host "==> Cleaning previous release"
if (Test-Path $out) { Remove-Item -Recurse -Force $out }

Write-Host "==> Restoring in locked mode (the packages must be the ones in the committed lock files)"
dotnet restore Xrypt.sln --locked-mode
if ($LASTEXITCODE -ne 0) { throw "Restore failed (a package differs from the committed packages.lock.json files; refresh them with a force-evaluate restore after a package change)." }

Write-Host "==> Publishing ($rid, single-file, self-contained)"
dotnet publish src/Xrypt.App/Xrypt.App.csproj `
    -c Release -r $rid `
    -p:PublishSingleFile=true `
    -p:SelfContained=true `
    -o $out
if ($LASTEXITCODE -ne 0) { throw "Publish failed." }
# Publishing adds entries the lock files cannot describe (the SDK's own tasks for a self-contained build) to
# packages.lock.json. Do not commit them. The locked restore above is what holds the graph to the committed one.

Write-Host ""
Write-Host "Published:"
Write-Host "  $((Resolve-Path "$out/Xrypt.exe").Path)"
Write-Host ""
Write-Host "Ship only Xrypt.exe. It runs on Windows 10 and 11 (x64) without a .NET install; the .pdb files beside it are not part of a release."
