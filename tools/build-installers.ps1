# Builds the two Windows installers, the setup program (Inno Setup) and the .msi (WiX Toolset 3), from the win-x64 zip of
# a release. The program inside them is the one in the zip; nothing is compiled here. The release workflow builds its
# installers with this same script, so anyone can build them again from the published zip and compare (RELEASE.md,
# Reproducible archives and installers).
#
#   tools\build-installers.ps1 -Zip <Xrypt-vX-win-x64.zip> -OutputDir <folder> [-Toolchain <file>] [-InstallMissing]
#                              [-InnoSetup <folder>] [-Wix <folder>]
#
#   -Toolchain FILE    also writes the versions of the tools there, as a Markdown list for the release notes
#   -InstallMissing    installs a missing tool with Chocolatey at the pinned version (for the workflows)
#   -InnoSetup, -Wix   the folders of ISCC.exe and candle.exe when they are not installed in the usual place
#
# Run it in a checkout of the release's tag. It needs git, Inno Setup and WiX; the release notes name the versions, and
# another version writes other bytes. What would differ between two builds is fixed here:
#   - the files get the time of the commit. Both tools store the local time, so the wall clock is the UTC one everywhere;
#   - the product code and the package code of the .msi, random otherwise, come from a hash of what goes into it. The same
#     content is the same product, and any other content is another one, as Windows Installer requires;
#   - the dates WiX writes into the .msi are the commit's, and the date in its container is cleared.
param(
    [Parameter(Mandatory = $true)] [string] $Zip,
    [Parameter(Mandatory = $true)] [string] $OutputDir,
    [string] $Toolchain,
    [switch] $InstallMissing,
    [string] $InnoSetup,
    [string] $Wix
)
$ErrorActionPreference = 'Stop'
$InnoPin = '6.7.1'
$WixPin = '3.14.1'
$files = @('CHANGELOG.md', 'LICENSE', 'README.md', 'SECURITY.md', 'THIRD-PARTY-NOTICES.md', 'Xrypt.exe')

$root = Split-Path $PSScriptRoot
$Zip = (Resolve-Path -LiteralPath $Zip).ProviderPath
$name = [IO.Path]::GetFileNameWithoutExtension($Zip)
if ($name -notmatch '^[0-9A-Za-z._-]+-win-x64$') { throw "$Zip is not named like a win-x64 release zip" }
New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null
$OutputDir = (Resolve-Path -LiteralPath $OutputDir).ProviderPath

# The release notes name the tools, so only a plain dotted number that is not all zeros is taken for a version, and never
# a blank version resource or other text.
function Test-PlainVersion([string] $v) { $v -match '^\d+(\.\d+){1,3}$' -and $v -notmatch '^[0.]+$' }

function Find-InnoSetup {
    # The ISCC.exe on PATH can be a Chocolatey shim, so the real one is taken from its folder.
    if ($InnoSetup) { return $InnoSetup }
    $dir = Join-Path ${env:ProgramFiles(x86)} 'Inno Setup 6'
    if (Test-Path (Join-Path $dir 'ISCC.exe')) { return $dir }
}

function Find-Wix {
    if ($Wix) { return $Wix }
    # The installer of WiX sets the variable WIX.
    $dirs = @($env:WIX) + @(Get-ChildItem ${env:ProgramFiles(x86)} -Directory -Filter 'WiX Toolset v3*' -ErrorAction SilentlyContinue |
        Sort-Object Name -Descending | ForEach-Object { $_.FullName })
    foreach ($dir in $dirs) {
        if ($dir -and (Test-Path (Join-Path $dir 'bin\candle.exe'))) { return (Join-Path $dir 'bin') }
    }
}

$innoDir = Find-InnoSetup
if (-not $innoDir -and $InstallMissing) {
    choco install innosetup --version $InnoPin -y --no-progress --require-checksums | Out-Host
    $innoDir = Find-InnoSetup
}
if (-not $innoDir) { throw "Inno Setup 6 is needed (the release notes name the version): https://jrsoftware.org/isdl.php" }
$wixDir = Find-Wix
if (-not $wixDir -and $InstallMissing) {
    choco install wixtoolset --version $WixPin -y --no-progress --require-checksums | Out-Host
    $wixDir = Find-Wix
}
if (-not $wixDir) { throw "WiX Toolset 3.14 is needed (the release notes name the version): https://github.com/wixtoolset/wix3/releases" }

$wixVersion = "$((Get-Item (Join-Path $wixDir 'candle.exe')).VersionInfo.ProductVersion)".Trim()
if (-not (Test-PlainVersion $wixVersion)) { throw "WiX at $wixDir reports no plain version ('$wixVersion')" }

# <ReleaseVersion> is the name the release goes by; <Version> is the fallback when it is absent.
$props = ([xml](Get-Content (Join-Path $root 'src\Xrypt.App\Xrypt.App.csproj'))).Project.PropertyGroup
$version = @($props.ReleaseVersion | Where-Object { $_ })[0]
if (-not $version) { $version = @($props.Version | Where-Object { $_ })[0] }
$numeric = @($props.FileVersion | Where-Object { $_ })[0]
if (-not $numeric) { $numeric = ($version -split '-')[0] }

$seconds = "$(git -C $root log -1 --format=%ct HEAD)".Trim()
if ($LASTEXITCODE -ne 0 -or $seconds -notmatch '^\d+$') { throw "The time of the commit could not be read from git" }
$time = [DateTimeOffset]::FromUnixTimeSeconds([long]$seconds)

$work = Join-Path ([IO.Path]::GetTempPath()) ('xrypt-installers-' + [Guid]::NewGuid().ToString('N'))
$source = Join-Path $work 'files'
New-Item -ItemType Directory -Force -Path $source | Out-Null
try {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [IO.Compression.ZipFile]::ExtractToDirectory($Zip, $source)
    $found = @(Get-ChildItem $source -Recurse | ForEach-Object { $_.Name }) # a folder counts as well, and none belongs there
    if (Compare-Object $files $found) { throw "$Zip does not hold exactly the files of a release: $($found -join ', ')" }
    # Windows turns a file time into local time with the offset of today, whatever the date is, and so does this.
    $stamp = $time.UtcDateTime - [TimeZoneInfo]::Local.GetUtcOffset([DateTime]::UtcNow)
    foreach ($file in $files) { [IO.File]::SetLastWriteTimeUtc((Join-Path $source $file), $stamp) }

    Write-Host "==> Setup program, with Inno Setup in $innoDir"
    $built = Join-Path $work 'built'
    $said = & (Join-Path $innoDir 'ISCC.exe') "/DAppVersion=$version" "/DAppNumericVersion=$numeric" "/DSourceDir=$source" `
        "/DOutputDir=$built" "/DOutputBaseName=$name-setup" (Join-Path $root 'installer\Xrypt.iss')
    if ($LASTEXITCODE -ne 0) { $said | Out-Host; throw "ISCC failed ($LASTEXITCODE)" }
    # The files of Inno Setup carry no version (0.0.0.0). The compiler says which one it is while it runs.
    $innoVersion = "$($said | Select-String '^Compiler engine version: Inno Setup (.+)$' | ForEach-Object { $_.Matches[0].Groups[1].Value })".Trim()
    if (-not (Test-PlainVersion $innoVersion)) { throw "Inno Setup in $innoDir names no plain version ('$innoVersion')" }
    Write-Host "Inno Setup $innoVersion"

    Write-Host "==> MSI package, with WiX Toolset $wixVersion in $wixDir"
    $sha = [Security.Cryptography.SHA256]::Create()
    $parts = @($files | ForEach-Object { Join-Path $source $_ }) +
        @('installer\Xrypt.wxs', 'installer\License.rtf', 'installer\art\msi-banner.bmp', 'installer\art\msi-dialog.bmp',
          'src\Xrypt.App\Assets\app.ico' | ForEach-Object { Join-Path $root $_ })
    $content = "$numeric`n$seconds`nWiX $wixVersion`n"
    foreach ($part in $parts) { $content += "$([BitConverter]::ToString($sha.ComputeHash([IO.File]::ReadAllBytes($part)))) $(Split-Path $part -Leaf)`n" }
    # A version 8 UUID (RFC 9562), whose value is up to its maker: here the hash of the purpose and the content.
    function Get-ContentGuid([string] $purpose) {
        $hash = $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes("Xrypt $purpose`n$content"))
        $hash[6] = ($hash[6] -band 0x0F) -bor 0x80
        $hash[8] = ($hash[8] -band 0x3F) -bor 0x80
        $hex = [BitConverter]::ToString($hash, 0, 16).Replace('-', '')
        '{' + (($hex.Substring(0, 8), $hex.Substring(8, 4), $hex.Substring(12, 4), $hex.Substring(16, 4), $hex.Substring(20)) -join '-') + '}'
    }
    $product = Get-ContentGuid 'product'
    $package = Get-ContentGuid 'package'

    $object = Join-Path $work 'Xrypt.wixobj'
    # Warning 1091 is about a package code set by hand, which could stay the same for another content. This one cannot.
    & (Join-Path $wixDir 'candle.exe') -nologo -sw1091 -arch x64 -ext (Join-Path $wixDir 'WixUtilExtension.dll') "-dVersion=$numeric" `
        "-dProductCode=$product" "-dPackageCode=$package" "-dSourceDir=$source" "-dRepoDir=$root" -out $object (Join-Path $root 'installer\Xrypt.wxs') | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "candle failed ($LASTEXITCODE)" }

    # WiX has no attribute for the created and last saved dates of a package (properties 12 and 13) and fills in the
    # current time when its object file does not hold them.
    $text = [IO.File]::ReadAllText($object)
    $table = '<table name="_SummaryInformation">'
    if ($text.IndexOf($table) -lt 0 -or $text.IndexOf($table) -ne $text.LastIndexOf($table)) { throw 'The WiX object file has no single summary table' }
    $date = $time.LocalDateTime.ToString('yyyy/MM/dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture)
    $rows = (12, 13 | ForEach-Object { "<row><field>$_</field><field>$date</field></row>" }) -join ''
    [IO.File]::WriteAllText($object, $text.Replace($table, $table + $rows))

    $msi = Join-Path $built "$name.msi"
    # -spdb leaves out the .wixpdb (the WiX debug database).
    & (Join-Path $wixDir 'light.exe') -nologo -spdb -ext (Join-Path $wixDir 'WixUIExtension.dll') -ext (Join-Path $wixDir 'WixUtilExtension.dll') `
        -cultures:en-us -out $msi $object | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "light failed ($LASTEXITCODE)" }

    # An .msi is a compound file, whose root entry holds the time it was written. Nothing reads it. The root is the first
    # entry of the directory; the header says how large a sector is and in which one the directory starts.
    $stream = [IO.File]::Open($msi, 'Open', 'ReadWrite')
    try {
        $header = New-Object byte[] 512
        if ($stream.Read($header, 0, 512) -ne 512 -or [BitConverter]::ToString($header, 0, 8) -ne 'D0-CF-11-E0-A1-B1-1A-E1') { throw "$msi is not a compound file" }
        $entry = ([long][BitConverter]::ToUInt32($header, 0x30) + 1) -shl [BitConverter]::ToUInt16($header, 0x1E)
        $stream.Position = $entry + 0x42
        if ($stream.ReadByte() -ne 5) { throw "The root entry of $msi is not where its header says" }
        $stream.Position = $entry + 0x64 # created and modified, 8 bytes each
        $stream.Write((New-Object byte[] 16), 0, 16)
    }
    finally { $stream.Dispose() }

    if ($Toolchain) {
        [IO.File]::WriteAllText($Toolchain, "- Inno Setup $innoVersion (pinned: $InnoPin)`n- WiX Toolset $wixVersion (pinned: $WixPin)`n")
    }
    foreach ($file in "$name-setup.exe", "$name.msi") {
        Move-Item -Force (Join-Path $built $file) (Join-Path $OutputDir $file)
        Write-Host "Wrote $(Join-Path $OutputDir $file)"
        Write-Host "  SHA-256 $((Get-FileHash (Join-Path $OutputDir $file) -Algorithm SHA256).Hash.ToLowerInvariant())"
    }
}
finally { Remove-Item $work -Recurse -Force -Confirm:$false -ErrorAction SilentlyContinue }
