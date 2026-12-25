# Builds Xrypt and runs its unit tests the way CI does on every push:
#   1. a locked restore, so every NuGet package is the one recorded in the committed packages.lock.json files;
#   2. a Release build of the whole solution, where any warning fails the build (Directory.Build.props);
#   3. the unit tests, through tools\UnitRunner, which fails when a test fails or when it finds no tests.
#
# Needs the .NET SDK version named in global.json. Its rollForward is "disable", so no other version is used,
# not even a newer patch: the SDK decides which .NET runtime a release carries.
#
# Usage: .\build.ps1
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
# Neither the .NET CLI nor Avalonia's build tasks send usage data from this build.
$env:DOTNET_CLI_TELEMETRY_OPTOUT = "1"
$env:AVALONIA_TELEMETRY_OPTOUT = "1"
$env:DOTNET_NOLOGO = "1"

$sdk = (Get-Content global.json -Raw | ConvertFrom-Json).sdk.version
$version = $null
# Windows PowerShell turns a native program's error output into an exception here, hence the try.
try { $version = dotnet --version 2> $null } catch { $version = $null }
if ($LASTEXITCODE -ne 0 -or -not $version) {
    throw "The .NET SDK $sdk is needed (see global.json): https://dotnet.microsoft.com/download/dotnet/10.0"
}
Write-Host "==> .NET SDK $version"

Write-Host "==> Restoring packages (locked: they must match the committed lock files)"
dotnet restore Xrypt.sln --locked-mode
if ($LASTEXITCODE -ne 0) {
    throw "Restore failed. If a package differs from the committed packages.lock.json files, a package was changed: refresh the lock files with 'dotnet restore Xrypt.sln --force-evaluate' and review the change."
}

Write-Host "==> Building (Release, warnings are errors)"
dotnet build Xrypt.sln -c Release --no-restore
if ($LASTEXITCODE -ne 0) { throw "Build failed." }

Write-Host "==> Running the unit tests"
# The reflection runner is used instead of 'dotnet test', because some Windows security settings (Smart App Control,
# for one) can block the test host, and 'dotnet test' then reports success with no tests found. The runner compiles
# the test sources in directly and exits non-zero on any failure or when it finds no tests.
dotnet run -c Release --no-build --project tools/UnitRunner
if ($LASTEXITCODE -ne 0) { throw "Unit tests failed." }

Write-Host @'

Build OK.

Run the program:
  dotnet run -c Release --project src/Xrypt.App
It uses the same data folder as an installed Xrypt (%APPDATA%\Xrypt), so on a computer that already has a vault,
it opens that vault. Try changes on stagenet first (STAGENET-TESTING.md).

Optional checks, which CI also runs on every push:
  # Every screen renders with no binding error, and the Receive QR code decodes to the address shown
  # (the QR check needs zbarimg on the PATH):
  dotnet run -c Release --project tools/ScreenChecks -- ui-snapshots
  # The real monero-wallet-rpc against a private regtest chain (STAGENET-TESTING.md shows how to start one):
  $env:XRYPT_WALLET_RPC = 'C:\path\to\monero-wallet-rpc.exe'; $env:XRYPT_DAEMON = 'http://127.0.0.1:18081'; $env:XRYPT_NETWORK = 'regtest'
  dotnet test tests/Xrypt.Chain.Tests -c Release

A single-file build: .\publish-windows.ps1 (RELEASE.md says how to build the bytes of a release)
'@
