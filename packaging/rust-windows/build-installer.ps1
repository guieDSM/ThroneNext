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
    [string]$McpExe,
    [string]$EnginesDir,
    [string]$ConfigPath,
    [string]$OutputDir,
    [string]$IsccPath,
    [switch]$AllowMissingEngines
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not $ConfigPath) {
    $ConfigPath = Join-Path $PSScriptRoot 'package-config.json'
}

function Assert-RegularFile {
    param([Parameter(Mandatory = $true)][string]$Path, [string]$Label = 'file')
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "Required $Label not found: $Path"
    }
    $item = Get-Item -LiteralPath $Path -Force
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw "Refusing reparse point for ${Label}: $Path"
    }
    return $item.FullName
}

function Assert-RegularDirectory {
    param([Parameter(Mandatory = $true)][string]$Path, [string]$Label = 'directory')
    if (-not (Test-Path -LiteralPath $Path -PathType Container)) {
        throw "Required $Label not found: $Path"
    }
    $item = Get-Item -LiteralPath $Path -Force
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw "Refusing reparse point for ${Label}: $Path"
    }
    return $item.FullName
}

function Assert-SafeDefine {
    param([Parameter(Mandatory = $true)][string]$Name, [AllowEmptyString()][string]$Value)
    if ($Value -match '["\r\n]' -or $Value.EndsWith('\')) {
        throw "Unsafe value for Inno define '$Name' (contains quote, newline, or trailing backslash): '$Value'"
    }
}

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

$configFull = Assert-RegularFile -Path $ConfigPath -Label 'package config'
$config = Get-Content -LiteralPath $configFull -Raw -Encoding UTF8 | ConvertFrom-Json
$repoRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))

if (-not $OutputDir) {
    $OutputDir = Join-Path ([IO.Path]::GetTempPath()) ("$($config.archivePrefix)-installer-" + [guid]::NewGuid().ToString('N'))
}
[IO.Directory]::CreateDirectory($OutputDir) | Out-Null
$outFull = (Assert-RegularDirectory -Path $OutputDir -Label 'output directory').TrimEnd('\')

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
    if ($McpExe) { $portableArgs.McpExe = $McpExe }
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
        $iconDefine = (Assert-RegularFile -Path $iconPath -Label 'configured icon file').TrimEnd('\')
    }

    if ($config.innoAppId -notmatch '^\{\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}$') {
        throw "Invalid innoAppId (expected '{{GUID}' format for Inno Setup): '$($config.innoAppId)'"
    }

    $stageClean = $stageDir.TrimEnd('\')
    $mcpBinaryName = if ($config.PSObject.Properties['mcpBinary'] -and $config.mcpBinary) {
        [string]$config.mcpBinary
    } else {
        'throne-mcp.exe'
    }
    $definePairs = [ordered]@{
        ProductName        = [string]$config.productName
        DisplayName        = [string]$config.displayName
        Publisher          = [string]$config.publisher
        AppVersion         = [string]$config.version
        VersionInfo        = [string]$config.versionInfo
        InstallDirName     = [string]$config.installDirName
        ArchivePrefix      = [string]$config.archivePrefix
        InstallerMutex     = [string]$config.installerMutex
        InnoAppId          = [string]$config.innoAppId
        AutoStartValueName = [string]$config.autoStartValueName
        HomepageUrl        = [string]$config.homepageUrl
        UiDataDirName      = [string]$config.uiDataDirName
        CoreDataDirName    = [string]$config.coreDataDirName
        UiExe              = [string]$config.uiExe
        CoreExe            = [string]$config.coreExe
        McpExe             = $mcpBinaryName
        EnginesDir         = [string]$config.enginesDir
        IconFile           = $iconDefine
        StageDir           = $stageClean
        OutputDir          = $outFull
    }

    $issPath = Join-Path $PSScriptRoot 'installer.iss'
    $defines = New-Object System.Collections.Generic.List[string]
    foreach ($key in $definePairs.Keys) {
        Assert-SafeDefine -Name $key -Value $definePairs[$key]
        $defines.Add("/D$key=$($definePairs[$key])")
    }
    $defines.Add($issPath)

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
