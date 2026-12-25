<#
.SYNOPSIS
    Extracts and rebrands the clean Rust stack (rust-core/, rust-ui/, docs/,
    packaging/rust-windows/) into a standalone project directory.
.DESCRIPTION
    Runs in -DryRun mode by default. Pass -Apply to copy files and apply
    rebranding transformations. Preserves legacy ThroneNext/Nekoray import logic,
    vault AAD compatibility, and share-link/route wire formats.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$AppName,
    [Parameter(Mandatory = $true)][string]$CratePrefix,
    [string]$Publisher,
    [string]$License = 'GPL-3.0-only',
    [Parameter(Mandatory = $true)][string]$TargetDir,
    [string]$HomepageUrl,
    [string]$IconPng,
    [string]$IconIco,
    [string]$RepoRoot,
    [switch]$Apply,
    [switch]$DryRun,
    [switch]$RegenerateLockfile
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not $RepoRoot) {
    $RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
}

# Default to dry-run unless -Apply is explicitly supplied.
if (-not $Apply) {
    $DryRun = $true
} elseif ($DryRun) {
    throw 'Specify either -Apply or -DryRun, not both.'
}

if ([string]::IsNullOrWhiteSpace($AppName) -or $AppName -match '["\r\n\\/:*?<>|]') {
    throw "Invalid -AppName: '$AppName'"
}
if ($CratePrefix -notmatch '^[a-z][a-z0-9-]{1,30}$' -or $CratePrefix.EndsWith('-')) {
    throw "Invalid -CratePrefix '$CratePrefix': use lowercase ASCII letters, digits, hyphens (start with letter)."
}
if (-not $Publisher) { $Publisher = $AppName }
if (-not $HomepageUrl) { $HomepageUrl = "https://github.com/$Publisher/$AppName" }

$crateIdent = $CratePrefix.Replace('-', '_')
$upperPrefix = $crateIdent.ToUpperInvariant()
$root = [IO.Path]::GetFullPath($RepoRoot).TrimEnd('\', '/')
$target = [IO.Path]::GetFullPath($TargetDir).TrimEnd('\', '/')

if ($target.Equals($root, [StringComparison]::OrdinalIgnoreCase) -or
    $target.StartsWith("$root\", [StringComparison]::OrdinalIgnoreCase)) {
    throw "TargetDir must be outside the source repository: $target"
}

if ($IconPng -and -not (Test-Path -LiteralPath $IconPng -PathType Leaf)) {
    throw "IconPng not found: $IconPng"
}
if ($IconIco -and -not (Test-Path -LiteralPath $IconIco -PathType Leaf)) {
    throw "IconIco not found: $IconIco"
}

if ((Test-Path -LiteralPath $target) -and @(Get-ChildItem -LiteralPath $target -Force).Count -gt 0) {
    throw "TargetDir already exists and is not empty: $target"
}

$includeDirs = @('rust-core', 'rust-ui', 'docs', 'packaging\rust-windows')
$includeFiles = @('LICENSE', '.github\workflows\rust-ci.yml')
$excludedDirNames = @('target', '.git', 'node_modules')
$excludedExts = @('.db', '.db-wal', '.db-shm', '.sqlite', '.sqlite3', '.log', '.key', '.pem', '.pfx', '.p12', '.env')

function Write-Utf8NoBom {
    param([string]$Path, [string]$Content)
    [IO.File]::WriteAllText($Path, $Content, [Text.UTF8Encoding]::new($false))
}

function Copy-CleanTree {
    param([string]$SrcDir, [string]$DstDir)
    $srcItem = Get-Item -LiteralPath $SrcDir -Force
    if ($srcItem.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw "Refusing reparse point directory: $SrcDir"
    }
    $srcFull = [IO.Path]::GetFullPath($SrcDir).TrimEnd('\', '/')
    $items = Get-ChildItem -LiteralPath $srcFull -Recurse -File -Force
    $copied = 0
    foreach ($item in $items) {
        $rel = $item.FullName.Substring($srcFull.Length + 1)
        $parts = $rel -split '[\\/]'
        $skip = $false
        $dirParts = if ($parts.Length -gt 1) { $parts[0..($parts.Length - 2)] } else { @() }
        foreach ($part in $dirParts) {
            if ($excludedDirNames -contains $part) { $skip = $true; break }
        }
        if ($skip) { continue }
        # Check the file and every intermediate directory for reparse points.
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw "Refusing reparse point file: $($item.FullName)"
        }
        $checkPath = $srcFull
        foreach ($part in $dirParts) {
            $checkPath = Join-Path $checkPath $part
            $dItem = Get-Item -LiteralPath $checkPath -Force
            if ($dItem.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                throw "Refusing reparse point directory: $checkPath"
            }
        }
        $lowerName = $item.Name.ToLowerInvariant()
        if ($excludedExts | Where-Object { $lowerName.EndsWith($_) }) { continue }
        if ($lowerName -in @('ui.json', 'demo.json', 'storage.key', 'network.journal')) { continue }

        $destFile = Join-Path $DstDir $rel
        if (-not $DryRun) {
            $destParent = [IO.Path]::GetDirectoryName($destFile)
            [IO.Directory]::CreateDirectory($destParent) | Out-Null
            Copy-Item -LiteralPath $item.FullName -Destination $destFile -Force
        }
        $copied++
    }
    return $copied
}

$planSummary = [ordered]@{
    Mode        = if ($DryRun) { 'DRY-RUN (no files written)' } else { 'APPLY' }
    Source      = $root
    Target      = $target
    AppName     = $AppName
    CratePrefix = $CratePrefix
    CrateIdent  = $crateIdent
    Publisher   = $Publisher
    License     = $License
    HomepageUrl = $HomepageUrl
    IconPng     = if ($IconPng) { $IconPng } else { '(placeholder copy + REBRAND-TODO.md)' }
    IconIco     = if ($IconIco) { $IconIco } else { '(unset)' }
}
Write-Output '=== Standalone Extraction Plan ==='
foreach ($k in $planSummary.Keys) {
    Write-Output ("  {0,-12}: {1}" -f $k, $planSummary[$k])
}

$totalCopied = 0
foreach ($relDir in $includeDirs) {
    $src = Join-Path $root $relDir
    if (-not (Test-Path -LiteralPath $src -PathType Container)) { continue }
    $dst = Join-Path $target $relDir
    $count = Copy-CleanTree -SrcDir $src -DstDir $dst
    Write-Output ("  [copy] {0,-24} -> {1,4} files" -f $relDir, $count)
    $totalCopied += $count
}
foreach ($relFile in $includeFiles) {
    $src = Join-Path $root $relFile
    if (-not (Test-Path -LiteralPath $src -PathType Leaf)) { continue }
    $dst = Join-Path $target $relFile
    if (-not $DryRun) {
        [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($dst)) | Out-Null
        Copy-Item -LiteralPath $src -Destination $dst -Force
    }
    Write-Output ("  [copy] {0,-24} ->    1 file" -f $relFile)
    $totalCopied++
}

if ($DryRun) {
    Write-Output ""
    Write-Output "Dry-run complete ($totalCopied files would be copied). Re-run with -Apply to write."
    return
}

# 1. Rename workspace crate directories under rust-core/crates/
$cratesDir = Join-Path $target 'rust-core\crates'
$crateRenames = @()
foreach ($dir in @(Get-ChildItem -LiteralPath $cratesDir -Directory | Where-Object { $_.Name -like 'throne-*' } | Sort-Object Name)) {
    $newName = $dir.Name -replace '^throne-', "$CratePrefix-"
    $newPath = Join-Path $cratesDir $newName
    Move-Item -LiteralPath $dir.FullName -Destination $newPath
    $crateRenames += [PSCustomObject]@{ Old = $dir.Name; New = $newName }
}
Write-Output ("  [rename] {0} crate directories under rust-core/crates/" -f $crateRenames.Count)

# 2. Replace crate/binary/brand identifiers cleanly while preserving wire/AAD/legacy migration literals.
$crateSuffixPattern = 'vault|model|routing|config|subscription|net|storage|sys|engine|ipc|mcp|core|ui'
$codeFiles = Get-ChildItem -LiteralPath $target -Recurse -File -Force | Where-Object {
    $_.Extension.ToLowerInvariant() -in @('.rs', '.toml', '.ps1', '.lock', '.yml', '.yaml', '.iss') -and
    $_.FullName -notmatch '[\\/]docs[\\/]'
}

# Pre-save sensitive compatibility literals with unique tokens, rebrand, then restore tokens.
$preserveRules = @(
    @{ Pattern = 'throne://route/'; Token = '__KEEP_URI_ROUTE__' },
    @{ Pattern = 'throne://add/'; Token = '__KEEP_URI_ADD__' },
    @{ Pattern = 'throne://addsub/'; Token = '__KEEP_URI_ADDSUB__' },
    @{ Pattern = 'throne://remoteroute/'; Token = '__KEEP_URI_REMOTEROUTE__' },
    @{ Pattern = 'throne-route-profile'; Token = '__KEEP_ROUTE_KIND__' },
    @{ Pattern = 'throne-route\.json'; Token = '__KEEP_ROUTE_EXT__' },
    @{ Pattern = 'throne-adblocksingbox\.srs'; Token = '__KEEP_ADBLOCK_SRS__' },
    @{ Pattern = 'throne-adblocksingbox'; Token = '__KEEP_ADBLOCK_TAG__' },
    @{ Pattern = 'x-throne-capture'; Token = '__KEEP_CAPTURE_HDR_LC__' },
    @{ Pattern = 'X-Throne-Capture'; Token = '__KEEP_CAPTURE_HDR__' },
    @{ Pattern = '"throne/1/'; Token = '__KEEP_VAULT_AAD__' },
    @{ Pattern = '"throne"'; Token = '__KEEP_STR_THRONE__' },
    @{ Pattern = '\bSelectorMode::Throne\b'; Token = '__KEEP_SEL_THRONE__' }
)

$editedCount = 0
foreach ($file in $codeFiles) {
    $rel = $file.FullName.Substring($target.Length + 1).Replace('\', '/')
    $content = [IO.File]::ReadAllText($file.FullName, [Text.UTF8Encoding]::new($false))
    $original = $content

    # Protect compatibility literals
    $saved = @()
    foreach ($rule in $preserveRules) {
        if ($rule.Pattern -eq '"throne/1/' -and $rel -notmatch 'vault/src/lib\.rs$') { continue }
        if ($rule.Pattern -eq '"throne"' -and $rel -notmatch 'storage/src/(lib\.rs|migration)|subscription/src/link\.rs$|model/src/profile\.rs$') { continue }
        $content = [regex]::Replace($content, $rule.Pattern, {
            param($m)
            $script:savedToken = $m.Value
            return $rule.Token
        })
        if ($content.Contains($rule.Token)) {
            $saved += @{ Token = $rule.Token; Value = $script:savedToken }
        }
    }

    # Special case: SelectorMode enum definition in model/src/profile.rs
    if ($rel -match 'model/src/profile\.rs$') {
        $content = [regex]::Replace($content, '(?m)^(\s*)Throne,', '$1__KEEP_ENUM_THRONE__,')
    }

    # Crate names, paths, Cargo.lock names, binary names
    $content = [regex]::Replace($content, "throne-($crateSuffixPattern)\b", "$CratePrefix-`$1")
    $content = [regex]::Replace($content, "throne_($crateSuffixPattern)\b", "${crateIdent}_`$1")

    # Package licenses in Cargo.toml
    if ($file.Name -eq 'Cargo.toml') {
        $content = [regex]::Replace($content, '(?m)^license\s*=\s*"[^"]*"', "license = `"$License`"")
    }

    # Brand strings, paths, mutexes, session markers, window titles
    $content = $content.Replace('ThroneNext-UI', "$AppName-UI")
    $content = $content.Replace('ThroneNext/1', "$AppName/1")
    $content = $content.Replace('ThroneNextRustInstaller', "${AppName}Installer")
    $content = $content.Replace('https://github.com/ThroneNext/ThroneNext', $HomepageUrl)
    $content = $content.Replace('ThroneNext Core', "$AppName Core")
    $content = $content.Replace('ThroneNext', $AppName)
    $content = $content.Replace('Local\Throne.SystemProxyOwnership.v2', "Local\$AppName.SystemProxyOwnership.v2")
    $content = $content.Replace('.throne-session', ".$CratePrefix-session")
    $content = $content.Replace('.throne-system-proxy.lock', ".$CratePrefix-system-proxy.lock")
    $content = $content.Replace('assets/throne.png', "assets/$CratePrefix.png")
    $content = $content.Replace('throne.log', "$CratePrefix.log")
    $content = $content.Replace('throne.txt', "$CratePrefix.txt")
    $content = $content.Replace('throne-legacy.json', "$CratePrefix-legacy.json")
    $content = $content.Replace('for the Throne desktop client', "for the $AppName desktop client")
    $content = $content.Replace('THRONE_TEST_', "${upperPrefix}_TEST_")
    $content = $content.Replace('THRONE-E2E-', "${upperPrefix}-E2E-")
    $content = $content.Replace('THRONE-LONGPATH-E2E-', "${upperPrefix}-LONGPATH-E2E-")
    $content = $content.Replace('ThroneTestWindow', "${AppName}TestWindow")
    $content = $content.Replace('Measure-ThroneIdle', "Measure-${AppName}Idle")
    $content = $content.Replace('"thronenext"', "`"$crateIdent`"")
    $content = $content.Replace('\"thronenext\"', "\`"$crateIdent\`"")
    $content = $content.Replace('throne_theme_runtime', "${crateIdent}_theme_runtime")
    $content = $content.Replace('throne://status', "${CratePrefix}://status")
    $content = $content.Replace('throne://diagnostics', "${CratePrefix}://diagnostics")
    $content = $content.Replace('throne://theme/', "${CratePrefix}://theme/")
    $content = $content.Replace('throne://themes', "${CratePrefix}://themes")
    $content = $content.Replace('throne://logs/', "${CratePrefix}://logs/")
    $content = $content.Replace('fn mcp_with_real_throne_core_', "fn mcp_with_real_${crateIdent}_core_")

    # Restore protected compatibility literals
    if ($rel -match 'model/src/profile\.rs$') {
        $content = $content.Replace('__KEEP_ENUM_THRONE__,', 'Throne,')
    }
    foreach ($entry in $saved) {
        $content = $content.Replace($entry.Token, $entry.Value)
    }

    if ($content -ne $original) {
        Write-Utf8NoBom -Path $file.FullName -Content $content
        $editedCount++
    }
}
Write-Output ("  [rebrand] updated {0} source/config files" -f $editedCount)

# 2b. Regenerate Cargo.lock offline so alphabetical package ordering matches the new prefix under --locked.
$cargoCmd = Get-Command -Name 'cargo' -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
if ($cargoCmd -or $RegenerateLockfile) {
    if (-not $cargoCmd) {
        throw 'cargo not found in PATH for -RegenerateLockfile.'
    }
    foreach ($ws in @('rust-core', 'rust-ui')) {
        $wsPath = Join-Path $target $ws
        if (Test-Path -LiteralPath (Join-Path $wsPath 'Cargo.toml') -PathType Leaf) {
            Push-Location $wsPath
            try {
                & $cargoCmd.Source generate-lockfile --offline
                if ($LASTEXITCODE -ne 0) {
                    throw "cargo generate-lockfile --offline failed in $ws (exit $LASTEXITCODE)"
                }
                Write-Output "  [lockfile] regenerated $ws/Cargo.lock offline"
            }
            finally {
                Pop-Location
            }
        }
    }
} else {
    Write-Warning 'cargo not found in PATH; Cargo.lock ordering was not regenerated. Run `cargo generate-lockfile --offline` in rust-core and rust-ui before `cargo build --locked`.'
}

# 3. Update packaging/rust-windows/package-config.json with fresh Inno GUID
$pkgCfgPath = Join-Path $target 'packaging\rust-windows\package-config.json'
if (Test-Path -LiteralPath $pkgCfgPath -PathType Leaf) {
    $cfg = Get-Content -LiteralPath $pkgCfgPath -Raw -Encoding UTF8 | ConvertFrom-Json
    $newGuid = [guid]::NewGuid().ToString().ToUpperInvariant()
    $cfg.productName = $AppName
    $cfg.displayName = $AppName
    $cfg.publisher = $Publisher
    $cfg.appId = "$AppName-UI"
    $cfg.installDirName = $AppName
    $cfg.archivePrefix = $AppName
    $cfg.installerMutex = "${AppName}Installer"
    $cfg.innoAppId = "{{$newGuid}"
    $cfg.autoStartValueName = $AppName
    $cfg.homepageUrl = $HomepageUrl
    $cfg.uiDataDirName = "$AppName-UI"
    $cfg.coreDataDirName = $AppName
    $cfg.uiExe = "$CratePrefix-ui.exe"
    $cfg.coreExe = "$CratePrefix-core.exe"
    if ($cfg.PSObject.Properties['mcpBinary']) {
        $cfg.mcpBinary = "$CratePrefix-mcp.exe"
    }
    if ($IconIco) {
        $assetsDir = Join-Path $target 'rust-ui\assets'
        [IO.Directory]::CreateDirectory($assetsDir) | Out-Null
        Copy-Item -LiteralPath $IconIco -Destination (Join-Path $assetsDir "$CratePrefix.ico") -Force
        $cfg.iconFile = "rust-ui/assets/$CratePrefix.ico"
    }
    $cfgJson = ($cfg | ConvertTo-Json -Depth 4) -replace "`r`n", "`n"
    Write-Utf8NoBom -Path $pkgCfgPath -Content ($cfgJson + "`n")
    Write-Output "  [package] updated package-config.json (new innoAppId={$newGuid})"
}

# 4. Replace or rename rust-ui/assets/throne.png
$oldIcon = Join-Path $target 'rust-ui\assets\throne.png'
$newIcon = Join-Path $target "rust-ui\assets\$CratePrefix.png"
$iconReplaced = $false
if ($IconPng) {
    if (Test-Path -LiteralPath $oldIcon) { Remove-Item -LiteralPath $oldIcon -Force }
    Copy-Item -LiteralPath $IconPng -Destination $newIcon -Force
    $iconReplaced = $true
    Write-Output "  [icon] installed custom PNG -> rust-ui/assets/$CratePrefix.png"
} elseif (Test-Path -LiteralPath $oldIcon) {
    Move-Item -LiteralPath $oldIcon -Destination $newIcon -Force
    Write-Warning "No -IconPng supplied; legacy artwork renamed to rust-ui/assets/$CratePrefix.png as a temporary placeholder. Replace before release!"
}

# 5. Write REBRAND-TODO.md checklist for the owner
$todo = @"
# Post-extraction Checklist — $AppName

Extracted from ThroneNext into standalone layout (`rust-core/`, `rust-ui/`, `docs/`, `packaging/rust-windows/`).

- [ ] Replace `rust-ui/assets/$CratePrefix.png` with an original logo/icon ($(if ($iconReplaced) { 'custom PNG already copied — verify sizes' } else { 'REQUIRED: currently temporary placeholder copy' })).
- [ ] Provide/verify `rust-ui/assets/$CratePrefix.ico` for Windows installer `iconFile` in `packaging/rust-windows/package-config.json` ($(if ($IconIco) { 'custom ICO already copied' } else { 'not yet provided' })).
- [ ] Review `LICENSE` file in repository root to ensure it matches `$License`.
- [ ] Review `docs/` markdown references and update branding/screenshots.
- [ ] Review legacy compatibility literals deliberately preserved:
  - Vault AAD prefix (`"throne/1/..."`) and storage `key_check` (`"throne"`).
  - One-way migration converter (`migration.rs`, `migration/convert.rs`).
  - Share URI schemes (`throne://route/`, `throne://add/`, `throne://addsub/`, `throne://remoteroute/`).
  - `SelectorMode::Throne` wire enum value and `X-Throne-Capture` Chrome extension header.
- [ ] Run `git init`, verify `cargo check` / `cargo test` in both `rust-core/` and `rust-ui/`, and make the initial commit.
"@
Write-Utf8NoBom -Path (Join-Path $target 'REBRAND-TODO.md') -Content ($todo -replace "`r`n", "`n")

Write-Output ""
Write-Output "Extraction complete -> $target ($totalCopied files copied)."
