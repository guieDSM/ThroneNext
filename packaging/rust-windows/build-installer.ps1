<#
.SYNOPSIS
    Builds the Inno Setup 6 installer (.exe) for the Rust Windows client.
.DESCRIPTION
    Locates ISCC.exe automatically (or accepts -IsccPath), stages clean binaries
    using the same rules as build-portable.ps1, injects metadata from
    package-config.json, compiles installer.iss and writes a .sha256 checksum.
#>
[CmdletBinding()]
param(
    [string]$UiExe,
    [string]$CoreExe,
    [string]$EnginesDir,
    [string]$ConfigPath = (Join-Path $PSScriptRoot 'package-config.json'),
    [string]$OutputDir,
    [string]$IsccPath,
    [switch]$AllowMissingEngines
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Find-Iscc {
    param([string]$Explicit)
    if ($Explicit) {
        if (-not (Test-Path -LiteralPath $Explicit -PathType Leaf)) {
            throw "Inno Setup compiler (ISCC.exe) not found at: $Explicit"
        }
        return (Resolve-Path -LiteralPath $Explicit).Path
    }
    $cmd = Get-Command -Name 'ISCC.exe', 'iscc' -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($cmd) { return $cmd.Source }
    $candidates = @()
    if (${env:ProgramFiles(x86)}) {
        $candidates += Join-Path ${env:ProgramFiles(x86)} 'Inno Setup 6\ISCC.exe'
    }
    if ($env:ProgramFiles) {
        $candidates += Join-Path $env:ProgramFiles 'Inno Setup 6\ISCC.exe'
    }
    if ($env:LOCALAPPDATA) {
        $candidates += Join-Path $env:LOCALAPPDATA 'Programs\Inno Setup 6\ISCC.exe'
    }
    foreach ($candidate in $candidates) {
        if (Test-Path -LiteralPath $candidate -PathType Leaf) {
            return (Resolve-Path -LiteralPath $candidate).Path
        }
    }
    return $null
}

$iscc = Find-Iscc -Explicit $IsccPath
if (-not $iscc) {
    throw @"
Inno Setup 6 (ISCC.exe) не найден / not found.
Установите Inno Setup 6 (например: winget install JRSoftware.InnoSetup или https://jrsoftware.org/isdl.php)
и повторите запуск, либо передайте путь явно через -IsccPath 'C:\path\to\ISCC.exe'.
"@
}

$configFull = (Resolve-Path -LiteralPath $ConfigPath).Path
$config = Get-Content -LiteralPath $configFull -Raw -Encoding UTF8 | ConvertFrom-Json
$repoRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))

if (-not $OutputDir) {
    $OutputDir = Join-Path ([IO.Path]::GetTempPath()) ("$($config.archivePrefix)-installer-" + [guid]::NewGuid().ToString('N'))
}
[IO.Directory]::CreateDirectory($OutputDir) | Out-Null
$outFull = (Resolve-Path -LiteralPath $OutputDir).Path

# Reuse build-portable.ps1 to produce a verified, clean bundle and unpack it into a temp stage.
$portableTemp = Join-Path ([IO.Path]::GetTempPath()) ("tn-inst-src-" + [guid]::NewGuid().ToString('N'))
$extractDir = Join-Path ([IO.Path]::GetTempPath()) ("tn-inst-stage-" + [guid]::NewGuid().ToString('N'))

try {
    $portableArgs = @{
        ConfigPath = $configFull
        OutputDir  = $portableTemp
    }
    if ($UiExe) { $portableArgs.UiExe = $UiExe }
    if ($CoreExe) { $portableArgs.CoreExe = $CoreExe }
    if ($EnginesDir) { $portableArgs.EnginesDir = $EnginesDir }
    if ($AllowMissingEngines) { $portableArgs.AllowMissingEngines = $true }

    $portable = & (Join-Path $PSScriptRoot 'build-portable.ps1') @portableArgs
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [IO.Compression.ZipFile]::ExtractToDirectory($portable.Archive, $extractDir)

    $bundleName = "$($config.archivePrefix)-$($config.version)-windows-x64"
    $stageDir = Join-Path $extractDir $bundleName
    if (-not (Test-Path -LiteralPath $stageDir -PathType Container)) {
        throw "Unexpected staged layout: missing $stageDir"
    }

    $iconDefine = ''
    if ($config.iconFile) {
        $iconPath = if ([IO.Path]::IsPathRooted($config.iconFile)) {
            $config.iconFile
        } else {
            Join-Path $repoRoot $config.iconFile
        }
        if (-not (Test-Path -LiteralPath $iconPath -PathType Leaf)) {
            throw "Configured icon file not found: $iconPath"
        }
        $iconDefine = (Resolve-Path -LiteralPath $iconPath).Path
    }

    $issPath = Join-Path $PSScriptRoot 'installer.iss'
    $defines = @(
        "/DProductName=$($config.productName)"
        "/DDisplayName=$($config.displayName)"
        "/DPublisher=$($config.publisher)"
        "/DAppVersion=$($config.version)"
        "/DVersionInfo=$($config.versionInfo)"
        "/DInstallDirName=$($config.installDirName)"
        "/DArchivePrefix=$($config.archivePrefix)"
        "/DInstallerMutex=$($config.installerMutex)"
        "/DInnoAppId=$($config.innoAppId)"
        "/DAutoStartValueName=$($config.autoStartValueName)"
        "/DHomepageUrl=$($config.homepageUrl)"
        "/DUiDataDirName=$($config.uiDataDirName)"
        "/DCoreDataDirName=$($config.coreDataDirName)"
        "/DUiExe=$($config.uiExe)"
        "/DCoreExe=$($config.coreExe)"
        "/DEnginesDir=$($config.enginesDir)"
        "/DIconFile=$iconDefine"
        "/DStageDir=$stageDir"
        "/DOutputDir=$outFull"
        $issPath
    )

    & $iscc @defines
    if ($LASTEXITCODE -ne 0) {
        throw "ISCC.exe failed with exit code $LASTEXITCODE"
    }

    $setupPath = Join-Path $outFull "$($config.archivePrefix)-$($config.version)-windows-x64-setup.exe"
    if (-not (Test-Path -LiteralPath $setupPath -PathType Leaf)) {
        throw "Expected installer executable not produced: $setupPath"
    }
    $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $setupPath).Hash.ToLowerInvariant()
    $hashPath = "$setupPath.sha256"
    $setupName = [IO.Path]::GetFileName($setupPath)
    [IO.File]::WriteAllText($hashPath, "$hash  $setupName`n", [Text.UTF8Encoding]::new($false))

    [PSCustomObject]@{
        Installer  = $setupPath
        Sha256File = $hashPath
        Sha256     = $hash
        SizeMiB    = [Math]::Round((Get-Item -LiteralPath $setupPath).Length / 1MB, 2)
    }
}
finally {
    $tempRoot = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\')
    foreach ($dir in @($portableTemp, $extractDir)) {
        if ($dir -and (Test-Path -LiteralPath $dir)) {
            $resolved = (Resolve-Path -LiteralPath $dir).Path
            $leaf = [IO.Path]::GetFileName($resolved)
            if ([IO.Path]::GetDirectoryName($resolved).TrimEnd('\') -eq $tempRoot -and
                $leaf -match '^tn-inst-(src|stage)-[a-f0-9]{32}$') {
                Remove-Item -LiteralPath $resolved -Recurse -Force
            }
        }
    }
}
