# Restores, builds and runs the unit tests in one go. Requires the .NET 10 SDK.
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
# Neither the .NET CLI nor Avalonia's build tasks send usage data from this build.
$env:DOTNET_CLI_TELEMETRY_OPTOUT = "1"
$env:AVALONIA_TELEMETRY_OPTOUT = "1"

Write-Host "==> dotnet --version"
dotnet --version

Write-Host "==> Restoring packages"
dotnet restore Xrypt.sln --locked-mode
if ($LASTEXITCODE -ne 0) { throw "Restore failed (a package differs from the committed packages.lock.json files; refresh them with a force-evaluate restore after a package change)." }

Write-Host "==> Building (Release, warnings are errors)"
dotnet build Xrypt.sln -c Release --no-restore
if ($LASTEXITCODE -ne 0) { throw "Build failed." }

Write-Host "==> Running the unit tests"
# The reflection runner is used instead of `dotnet test`, because some Windows security settings can block
# the VSTest host, and `dotnet test` then reports success with no tests discovered. The runner compiles
# the test sources in directly and exits non-zero on any failure or when it finds no tests.
dotnet run -c Release --no-build --project tools/UnitRunner
if ($LASTEXITCODE -ne 0) { throw "Unit tests failed." }

Write-Host ""
Write-Host "Build OK. Launch the app with:"
Write-Host "  dotnet run --project src/Xrypt.App -c Release"
Write-Host ""
Write-Host "Optional checks:"
Write-Host "  # Every screen renders with zero binding errors; the Receive QR decodes to the shown address"
Write-Host "  # (needs zbarimg for the QR check):"
Write-Host "  dotnet run -c Release --project tools/ScreenChecks -- ui-snapshots"
Write-Host "  # Real monero-wallet-rpc against a private regtest chain (see STAGENET-TESTING.md):"
Write-Host "  `$env:XRYPT_WALLET_RPC = 'C:\path\to\monero-wallet-rpc.exe'; `$env:XRYPT_DAEMON = 'http://127.0.0.1:18081'; `$env:XRYPT_NETWORK = 'regtest'"
Write-Host "  dotnet test tests/Xrypt.Chain.Tests -c Release"
