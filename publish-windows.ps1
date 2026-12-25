# Publishes Xrypt for x64 Windows on Windows: one self-contained executable, release\win-x64\Xrypt.exe, with the
# documents that travel with it. The result runs, but it is not the bytes of the released program, which is built on
# Linux; tools/repro-build.sh builds those. Run build.ps1 first, since a release runs the same unit tests before it
# publishes. tools\build-installers.ps1 builds the installers (Inno Setup and MSI) from a zip of the result.
#
# Needs the .NET SDK named in global.json, and Git for Windows, whose bash and openssl run tools/runtime-packs.sh.
#
# Three checks guard what goes into the executable:
#   - the restore before publishing is locked, so every NuGet package is the one in the committed packages.lock.json
#     files (the publish restore itself is not locked, and reuses what that restore put in the cache);
#   - the .NET runtime packs that the publish downloads, which no lock file can describe, must match the hashes in
#     tools\runtime-packs.sha512;
#   - the publish restore may add only the single-file analyzer tasks to the lock files, nothing else.
# The publish restore writes entries into the lock files of src\Xrypt.App and src\Xrypt.Engine that are not
# committed. The script puts those files back when it ends, whether it succeeded or not.
#
# Usage: .\publish-windows.ps1
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
# Neither the .NET CLI nor Avalonia's build tasks send usage data from this build.
$env:DOTNET_CLI_TELEMETRY_OPTOUT = "1"
$env:AVALONIA_TELEMETRY_OPTOUT = "1"
$env:DOTNET_NOLOGO = "1"

$rid = "win-x64"
$out = "release\$rid"
$docs = @("README.md", "SECURITY.md", "CHANGELOG.md", "LICENSE", "THIRD-PARTY-NOTICES.md") # the same list as release.yml
$locks = @("src\Xrypt.App\packages.lock.json", "src\Xrypt.Engine\packages.lock.json")

# Git Bash is found from git.exe, not as "bash" on the PATH: on Windows that can be WSL's bash, which would check
# WSL's NuGet cache instead of the one this publish uses.
$bash = $null
$git = Get-Command git.exe -ErrorAction SilentlyContinue
if ($git) {
    $dir = Split-Path $git.Source
    for ($i = 0; $i -lt 3 -and -not $bash; $i++) {
        $candidate = Join-Path $dir "bin\bash.exe"
        if (Test-Path $candidate) { $bash = $candidate }
        $dir = Split-Path $dir
    }
}
if (-not $bash) { throw "Git for Windows is needed: its bash runs tools/runtime-packs.sh, which checks the .NET runtime packs." }

$sdk = (Get-Content global.json -Raw | ConvertFrom-Json).sdk.version
$version = $null
# Windows PowerShell turns a native program's error output into an exception here, hence the try.
try { $version = dotnet --version 2> $null } catch { $version = $null }
if ($LASTEXITCODE -ne 0 -or -not $version) {
    throw "The .NET SDK $sdk is needed (see global.json): https://dotnet.microsoft.com/download/dotnet/10.0"
}
Write-Host "==> .NET SDK $version"

$backup = Join-Path ([IO.Path]::GetTempPath()) ("xrypt-locks-" + [Guid]::NewGuid().ToString("N"))
foreach ($f in $locks) {
    New-Item -ItemType Directory -Force -Path (Join-Path $backup (Split-Path $f)) | Out-Null
    Copy-Item $f (Join-Path $backup $f)
}
try {
    Write-Host "==> Restoring packages (locked: they must match the committed lock files)"
    dotnet restore Xrypt.sln --locked-mode
    if ($LASTEXITCODE -ne 0) {
        throw "Restore failed. If a package differs from the committed packages.lock.json files, a package was changed: refresh the lock files with 'dotnet restore Xrypt.sln --force-evaluate' and review the change."
    }

    Write-Host "==> Publishing $rid (single file and self-contained, as set in src\Xrypt.App\Xrypt.App.csproj)"
    if (Test-Path $out) { Remove-Item -Recurse -Force $out }
    dotnet publish src\Xrypt.App\Xrypt.App.csproj -c Release -r $rid -o $out
    if ($LASTEXITCODE -ne 0) { throw "Publish failed." }

    Write-Host "==> Checking the runtime packs against tools\runtime-packs.sha512"
    & $bash tools/runtime-packs.sh check
    if ($LASTEXITCODE -ne 0) { throw "A runtime pack in the NuGet cache is not the pinned one (see above). Do not use this build." }

    Write-Host "==> Checking what the publish restore added to the lock files"
    & $bash tools/runtime-packs.sh locks $backup
    if ($LASTEXITCODE -ne 0) { throw "The publish restore added a package to a lock file (see above). Do not use this build." }
}
finally {
    foreach ($f in $locks) { Copy-Item (Join-Path $backup $f) $f -Force }
    Remove-Item -Recurse -Force $backup
}

# The native libraries' debug symbols (libSkiaSharp.pdb, libHarfBuzzSharp.pdb) land beside the exe. A release does
# not ship them, and Xrypt.exe does not need them.
Remove-Item "$out\*.pdb"
Copy-Item $docs $out
$exe = (Resolve-Path "$out\Xrypt.exe").Path
Write-Host ""
Write-Host "Published $exe"
Write-Host "  SHA-256 $((Get-FileHash $exe -Algorithm SHA256).Hash.ToLowerInvariant())"
Write-Host "It runs on x64 Windows 10 and 11 without a .NET install, and it is unsigned, like the release. Keep the"
Write-Host "documents beside it: THIRD-PARTY-NOTICES.md holds the notices that the licenses of the libraries built into"
Write-Host "Xrypt require. Starting it opens the vault in %APPDATA%\Xrypt, like an installed Xrypt."
