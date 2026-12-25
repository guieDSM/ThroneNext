<#
.SYNOPSIS
    Builds a clean, reproducible portable Windows x64 zip for the Rust client.
.DESCRIPTION
    Stages throne-ui.exe, throne-core.exe, throne-mcp.exe, engines/, LICENSE,
    README-PORTABLE.txt and SHA256SUMS.txt into a temporary directory, verifies
    there are no reparse points or stray user data files, and packs them into a
    zip archive plus a companion .sha256 file.
#>
[CmdletBinding()]
param(
    [string]$UiExe,
    [string]$CoreExe,
    [string]$McpExe,
    [string]$EnginesDir,
    [string]$ConfigPath,
    [string]$OutputDir,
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

function Test-ForbiddenFileName {
    param(
        [string]$Name,
        [string]$RelativePath,
        [string]$EnginesDirName,
        [string]$RulesSubdir = 'rules'
    )
    $lower = $Name.ToLowerInvariant()
    $relNorm = if ($RelativePath) { $RelativePath.Replace('\', '/').ToLowerInvariant() } else { $lower }
    if ($lower.EndsWith('.srs')) {
        $allowedPrefix = "$($EnginesDirName.ToLowerInvariant())/$($RulesSubdir.ToLowerInvariant())/"
        if ($relNorm.StartsWith($allowedPrefix) -and -not $lower.StartsWith('managed-')) {
            return $false
        }
        return $true
    }
    $forbiddenExt = @('.db', '.db-wal', '.db-shm', '.sqlite', '.sqlite3', '.log', '.key', '.pem', '.pfx', '.p12', '.har', '.env')
    foreach ($ext in $forbiddenExt) {
        if ($lower.EndsWith($ext)) { return $true }
    }
    if ($lower -in @('ui.json', 'demo.json', 'storage.key', 'network.journal', 'config.json') -or $lower.EndsWith('-legacy.json')) {
        return $true
    }
    return $false
}

function Write-Utf8NoBom {
    param([string]$Path, [string]$Content)
    $encoding = [Text.UTF8Encoding]::new($false)
    $normalized = $Content -replace "`r`n", "`n"
    [IO.File]::WriteAllText($Path, $normalized, $encoding)
}

$repoRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$configFull = Assert-RegularFile -Path $ConfigPath -Label 'package config'
$config = Get-Content -LiteralPath $configFull -Raw -Encoding UTF8 | ConvertFrom-Json

if ([string]::IsNullOrWhiteSpace($config.archivePrefix) -or $config.archivePrefix -match '["\r\n\\/:*?<>|]') {
    throw "Invalid archivePrefix in package config: '$($config.archivePrefix)'"
}
if ([string]::IsNullOrWhiteSpace($config.enginesDir) -or $config.enginesDir -match '["\r\n\\/:*?<>|]' -or $config.enginesDir -in @('.', '..')) {
    throw "Invalid enginesDir in package config: '$($config.enginesDir)'"
}
$mcpBinaryName = if ($config.PSObject.Properties['mcpBinary'] -and $config.mcpBinary) {
    [string]$config.mcpBinary
} else {
    'throne-mcp.exe'
}
foreach ($exeField in @($config.uiExe, $config.coreExe, $mcpBinaryName)) {
    if ([string]::IsNullOrWhiteSpace($exeField) -or $exeField -match '["\r\n\\/:*?<>|]' -or $exeField -in @('.', '..')) {
        throw "Invalid executable name in package config: '$exeField'"
    }
}

if (-not $UiExe) {
    $UiExe = Join-Path (Join-Path (Join-Path $repoRoot 'rust-ui') 'target\release') $config.uiExe
}
if (-not $CoreExe) {
    $CoreExe = Join-Path (Join-Path (Join-Path $repoRoot 'rust-core') 'target\release') $config.coreExe
}
if (-not $McpExe) {
    $McpExe = Join-Path (Join-Path (Join-Path $repoRoot 'rust-core') 'target\release') $mcpBinaryName
}
if (-not $EnginesDir) {
    $candidate = Join-Path (Join-Path $repoRoot 'rust-core') 'target\engines'
    if (Test-Path -LiteralPath $candidate -PathType Container) {
        $EnginesDir = $candidate
    }
}
if (-not $OutputDir) {
    $OutputDir = Join-Path ([IO.Path]::GetTempPath()) ("$($config.archivePrefix)-portable-" + [guid]::NewGuid().ToString('N'))
}

$uiFull = Assert-RegularFile -Path $UiExe -Label 'UI executable'
$coreFull = Assert-RegularFile -Path $CoreExe -Label 'core executable'
$mcpFull = Assert-RegularFile -Path $McpExe -Label 'MCP server executable'
$licenseFull = Assert-RegularFile -Path (Join-Path $repoRoot $config.licenseFile) -Label 'license file'

if ($EnginesDir) {
    $EnginesDir = Assert-RegularDirectory -Path $EnginesDir -Label 'engines directory'
}

foreach ($required in $config.requiredEngineFiles) {
    $exists = $false
    if ($EnginesDir) {
        $exists = Test-Path -LiteralPath (Join-Path $EnginesDir $required) -PathType Leaf
    }
    if (-not $exists -and -not $AllowMissingEngines) {
        throw "Missing required engine binary '$required'. Provide -EnginesDir pointing to built binaries (see rust-core/scripts/build-engines.ps1), or pass -AllowMissingEngines for a test bundle."
    }
}

[IO.Directory]::CreateDirectory($OutputDir) | Out-Null
$outFull = Assert-RegularDirectory -Path $OutputDir -Label 'output directory'

$bundleName = "$($config.archivePrefix)-$($config.version)-windows-x64"
$zipPath = Join-Path $outFull "$bundleName-portable.zip"
$zipHashPath = "$zipPath.sha256"

$stagingRoot = Join-Path ([IO.Path]::GetTempPath()) ("tn-stage-" + [guid]::NewGuid().ToString('N'))
$stageDir = Join-Path $stagingRoot $bundleName
$enginesStage = Join-Path $stageDir $config.enginesDir

try {
    [IO.Directory]::CreateDirectory($enginesStage) | Out-Null

    Copy-Item -LiteralPath $uiFull -Destination (Join-Path $stageDir $config.uiExe) -Force
    Copy-Item -LiteralPath $coreFull -Destination (Join-Path $stageDir $config.coreExe) -Force
    Copy-Item -LiteralPath $mcpFull -Destination (Join-Path $stageDir $mcpBinaryName) -Force
    Copy-Item -LiteralPath $licenseFull -Destination (Join-Path $stageDir 'LICENSE') -Force

    $copiedEngines = @()
    $missingEngines = @()
    $allEngineNames = @($config.requiredEngineFiles) + @($config.optionalEngineFiles)
    foreach ($name in $allEngineNames) {
        $copied = $false
        if ($EnginesDir) {
            $src = Join-Path $EnginesDir $name
            if (Test-Path -LiteralPath $src -PathType Leaf) {
                $srcFull = Assert-RegularFile -Path $src -Label "engine file $name"
                Copy-Item -LiteralPath $srcFull -Destination (Join-Path $enginesStage $name) -Force
                $copiedEngines += $name
                $copied = $true
            }
        }
        if (-not $copied -and ($config.requiredEngineFiles -contains $name)) {
            $missingEngines += $name
        }
    }

    $rulesSubdir = if ($config.PSObject.Properties['bundledRulesSubdir'] -and $config.bundledRulesSubdir) {
        [string]$config.bundledRulesSubdir
    } else {
        'rules'
    }
    if ($rulesSubdir -match '["\r\n\\/:*?<>|]' -or $rulesSubdir -in @('.', '..')) {
        throw "Invalid bundledRulesSubdir in package config: '$rulesSubdir'"
    }
    $copiedRules = @()
    if ($EnginesDir) {
        $srcRulesDir = Join-Path $EnginesDir $rulesSubdir
        if (Test-Path -LiteralPath $srcRulesDir) {
            $srcRulesFull = Assert-RegularDirectory -Path $srcRulesDir -Label 'bundled rules directory'
            $dstRulesDir = Join-Path $enginesStage $rulesSubdir
            $ruleItems = Get-ChildItem -LiteralPath $srcRulesFull -File -Force | Sort-Object Name
            foreach ($ruleItem in $ruleItems) {
                if ($ruleItem.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                    throw "Refusing reparse point in bundled rules: $($ruleItem.FullName)"
                }
                $rName = $ruleItem.Name.ToLowerInvariant()
                if (-not $rName.EndsWith('.srs')) {
                    throw "Refusing non-SRS file in bundled rules directory: $($ruleItem.Name)"
                }
                if ($rName.StartsWith('managed-')) {
                    throw "Refusing managed-*.srs file in bundled rules directory: $($ruleItem.Name)"
                }
                [IO.Directory]::CreateDirectory($dstRulesDir) | Out-Null
                Copy-Item -LiteralPath $ruleItem.FullName -Destination (Join-Path $dstRulesDir $ruleItem.Name) -Force
                $copiedRules += "$rulesSubdir/$($ruleItem.Name)"
            }
        }
    }

    $enginesReadme = @"
$($config.displayName) — External Engine Directory
================================================

Place verified, compatible CLI engine binaries in this directory:
  Required: $($config.requiredEngineFiles -join ', ')
  Optional: $($config.optionalEngineFiles -join ', ')

Build them reproducibly from the repository using:
  .\rust-core\scripts\build-engines.ps1

Status in this archive:
  Included: $(if ($copiedEngines.Count -gt 0) { $copiedEngines -join ', ' } else { '(none)' })
  Bundled rules: $(if ($copiedRules.Count -gt 0) { $copiedRules -join ', ' } else { '(none)' })
  Missing required: $(if ($missingEngines.Count -gt 0) { $missingEngines -join ', ' } else { '(none)' })
"@
    Write-Utf8NoBom -Path (Join-Path $enginesStage 'README.txt') -Content $enginesReadme

    $portableReadme = @"
$($config.displayName) $($config.version) — Portable (Windows x64)
================================================================

Launch with the bundled core (cmd.exe):
  .\$($config.uiExe) --core "%CD%\$($config.coreExe)" --engine-dir "%CD%\$($config.enginesDir)"

Or in PowerShell:
  .\$($config.uiExe) --core "`$PWD\$($config.coreExe)" --engine-dir "`$PWD\$($config.enginesDir)"

For a fully self-contained portable data folder next to the app, add:
  --data-dir "%CD%\data"   (PowerShell: --data-dir "`$PWD\data")

Optional local MCP server (stdio JSON-RPC 2.0 for AI agents):
  .\$mcpBinaryName --mode themes --data-dir "%CD%\data"
  Modes: read-only | themes | full

Note: launching $($config.uiExe) without --core opens demo mode in memory.
Never mix databases from an active installation without closing the old client first.

Integrity:
  Verify all files using SHA256SUMS.txt (Get-FileHash -Algorithm SHA256).
"@
    Write-Utf8NoBom -Path (Join-Path $stageDir 'README-PORTABLE.txt') -Content $portableReadme

    # Sanity check: ensure no forbidden user data / secrets / reparse points leaked into staging.
    $stagedFiles = Get-ChildItem -LiteralPath $stageDir -Recurse -File -Force | Sort-Object FullName
    $sumLines = New-Object System.Collections.Generic.List[string]
    foreach ($file in $stagedFiles) {
        if ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw "Unexpected reparse point in staging: $($file.FullName)"
        }
        $relative = $file.FullName.Substring($stageDir.Length + 1).Replace('\', '/')
        if (Test-ForbiddenFileName -Name $file.Name -RelativePath $relative -EnginesDirName $config.enginesDir -RulesSubdir $rulesSubdir) {
            throw "Forbidden file detected in staging directory: $relative"
        }
        $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $file.FullName).Hash.ToLowerInvariant()
        $sumLines.Add("$hash  $relative")
    }
    Write-Utf8NoBom -Path (Join-Path $stageDir 'SHA256SUMS.txt') -Content (($sumLines -join "`n") + "`n")

    if (Test-Path -LiteralPath $zipPath) {
        Remove-Item -LiteralPath $zipPath -Force
    }
    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $archive = [IO.Compression.ZipFile]::Open($zipPath, [IO.Compression.ZipArchiveMode]::Create)
    try {
        $allPackaged = Get-ChildItem -LiteralPath $stageDir -Recurse -File -Force | Sort-Object FullName
        foreach ($file in $allPackaged) {
            $entryRel = $file.FullName.Substring($stagingRoot.Length + 1).Replace('\', '/')
            [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile(
                $archive,
                $file.FullName,
                $entryRel,
                [IO.Compression.CompressionLevel]::Optimal
            )
        }
    }
    finally {
        $archive.Dispose()
    }

    $zipHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $zipPath).Hash.ToLowerInvariant()
    $zipFileName = [IO.Path]::GetFileName($zipPath)
    Write-Utf8NoBom -Path $zipHashPath -Content "$zipHash  $zipFileName`n"

    $sizeBytes = (Get-Item -LiteralPath $zipPath).Length
    [PSCustomObject]@{
        Archive        = $zipPath
        Sha256File     = $zipHashPath
        Sha256         = $zipHash
        SizeMiB        = [Math]::Round($sizeBytes / 1MB, 2)
        IncludedFiles  = $stagedFiles.Count + 1
        EnginesMissing = ($missingEngines -join ', ')
    }
}
finally {
    if (Test-Path -LiteralPath $stagingRoot) {
        $resolvedStage = (Resolve-Path -LiteralPath $stagingRoot).Path
        $tempRoot = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\')
        if ([IO.Path]::GetDirectoryName($resolvedStage).TrimEnd('\') -eq $tempRoot -and
            [IO.Path]::GetFileName($resolvedStage) -match '^tn-stage-[a-f0-9]{32}$') {
            Remove-Item -LiteralPath $resolvedStage -Recurse -Force
        }
    }
}
