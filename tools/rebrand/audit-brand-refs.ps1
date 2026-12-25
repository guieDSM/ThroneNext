<#
.SYNOPSIS
    Audits all brand references (throne, ThroneNext, nekoray, nekobox, neko)
    across rust-core/, rust-ui/, docs/, and packaging/rust-windows/.
.DESCRIPTION
    Classifies each hit into one of three categories:
      - must-rename           (crates, binaries, window titles, storage dirs, packaging, icon)
      - keep-legacy-migration (one-way legacy import, vault AAD, share URI schemes, wire compat)
      - docs-reference        (markdown documentation and design notes)
    Prints a summary table to the console and optionally exports detailed JSON.
#>
[CmdletBinding()]
param(
    [string]$RepoRoot,
    [string]$JsonOut
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not $RepoRoot) {
    $RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
}

$root = [IO.Path]::GetFullPath($RepoRoot).TrimEnd('\', '/')
$scanDirs = @('rust-core', 'rust-ui', 'docs', 'packaging\rust-windows')
$scanFiles = @('.github\workflows\rust-ci.yml')
$textExts = @('.rs', '.toml', '.json', '.iss', '.ps1', '.md', '.yml', '.yaml', '.txt', '.sh')
$pattern = '(?i)(throne|nekoray|nekobox|neko)'

function Get-BrandCategory {
    param([string]$RelPath, [string]$Line)
    $p = $RelPath.Replace('\', '/')

    # 1. Documentation files
    if ($p.StartsWith('docs/') -or $p.EndsWith('.md')) {
        return 'docs-reference'
    }

    # 2. Legacy migration, vault AAD, wire/URI compatibility, and Chrome capture protocol
    if ($p -match 'migration\.rs$|migration/convert\.rs$|tests/migration\.rs$|tests/compatibility\.rs$') {
        if ($Line -match 'use\s+[a-z0-9_]+_(model|routing|config|storage|core|ipc|vault|sys|engine|net|subscription)|[a-z0-9_]+_(config|routing|model)::') {
            return 'must-rename'
        }
        return 'keep-legacy-migration'
    }
    if ($Line -match '(?i)throne://(route|add|addsub|remoteroute)/|throne-route-profile|throne-adblocksingbox|throne\.db|nekoray|nekobox|neko') {
        return 'keep-legacy-migration'
    }
    if ($p -match 'vault/src/lib\.rs$' -and $Line -match '"throne/1/') {
        return 'keep-legacy-migration'
    }
    if ($p -match 'storage/src/(lib|snapshot)\.rs$' -and $Line -match '"key_check"|"throne"') {
        return 'keep-legacy-migration'
    }
    if ($p -match 'storage/src/selector\.rs$' -and $Line -match 'The Throne') {
        return 'keep-legacy-migration'
    }
    if ($p -match 'storage/tests/(layout|selector)\.rs$' -and $Line -match 'throne_stats\.db|"throne"') {
        return 'keep-legacy-migration'
    }
    if ($p -match 'routing/src/share\.rs$' -and $Line -match 'eq_ignore_ascii_case\("throne"\)') {
        return 'keep-legacy-migration'
    }
    if ($p -match 'subscription/(src/lib|tests/formats)\.rs$' -and $Line -match '"throne[:"]') {
        return 'keep-legacy-migration'
    }
    if ($Line -match 'SelectorMode::Throne' -or ($p -match 'model/src/profile\.rs$' -and $Line -match '^\s*Throne,')) {
        return 'keep-legacy-migration'
    }
    if ($p -match 'net/src/capture\.rs$' -and $Line -match '(?i)x-throne-capture') {
        return 'keep-legacy-migration'
    }
    if ($p -match 'rust-ui/src/app/transfer\.rs$' -and $Line -match 'throne-route|fn\s+subscription|strip_scheme') {
        return 'keep-legacy-migration'
    }
    if ($p -match 'rust-ui/src/files\.rs$' -and $Line -match 'throne-route\.json') {
        return 'keep-legacy-migration'
    }
    if ($p -match 'subscription/src/link\.rs$' -and $Line -match '"throne"') {
        return 'keep-legacy-migration'
    }
    if ($p -match 'rust-ui/src/core_client/demo_data\.rs$' -and $Line -match 'throne://') {
        return 'keep-legacy-migration'
    }
    if ($p -match 'rust-ui/tests/(e2e_flows|adversarial_ui)\.rs$' -and $Line -match 'throne-route-profile|throne://(route|add|addsub|remoteroute)/|throne-route\.json') {
        return 'keep-legacy-migration'
    }
    if ($p -match 'rust-ui/src/app/route_import\.rs$' -and $Line -match 'throne://') {
        return 'keep-legacy-migration'
    }
    if ($p -match 'rust-ui/src/app/settings/tls\.rs$' -and $Line -match 'Throne (fragmentation|engine)') {
        return 'keep-legacy-migration'
    }
    if ($p -match '(config/src/(build|xray)|engine/src/probe)\.rs$' -and $Line -match '"throne"') {
        return 'keep-legacy-migration'
    }
    if ($p -match 'core/tests/selector\.rs$' -and $Line -match '"throne"') {
        return 'keep-legacy-migration'
    }
    if ($p -match 'rust-ui/src/core_client/mock\.rs$' -and $Line -match 'throne://') {
        return 'keep-legacy-migration'
    }

    # 3. Everything else in code/config/packaging must be renamed
    return 'must-rename'
}

$records = New-Object System.Collections.Generic.List[object]

$targetFiles = New-Object System.Collections.Generic.List[IO.FileInfo]
foreach ($dir in $scanDirs) {
    $full = Join-Path $root $dir
    if (-not (Test-Path -LiteralPath $full -PathType Container)) { continue }
    $files = Get-ChildItem -LiteralPath $full -Recurse -File -Force | Where-Object {
        $_.FullName -notmatch '[\\/]target[\\/]' -and
        $_.Name -ne 'Cargo.lock' -and
        ($textExts -contains $_.Extension.ToLowerInvariant())
    }
    foreach ($file in $files) {
        $targetFiles.Add($file)
    }
}
foreach ($relFile in $scanFiles) {
    $full = Join-Path $root $relFile
    if (Test-Path -LiteralPath $full -PathType Leaf) {
        $targetFiles.Add((Get-Item -LiteralPath $full -Force))
    }
}

foreach ($file in $targetFiles) {
    $rel = $file.FullName.Substring($root.Length + 1).Replace('\', '/')
    $matches = Select-String -LiteralPath $file.FullName -Pattern $pattern -Encoding UTF8 -ErrorAction SilentlyContinue
    foreach ($m in $matches) {
        $trimmed = $m.Line.Trim()
        $category = Get-BrandCategory -RelPath $rel -Line $trimmed
        $records.Add([PSCustomObject]@{
            Category = $category
            File     = $rel
            Line     = $m.LineNumber
            Text     = $trimmed
        })
    }
}

$byCategory = @{}
foreach ($cat in @('must-rename', 'keep-legacy-migration', 'docs-reference')) {
    $byCategory[$cat] = @($records | Where-Object { $_.Category -eq $cat })
}

Write-Output "Brand reference audit: $root"
Write-Output ("  {0,-24} {1,6} hits across {2,4} files" -f 'must-rename', $byCategory['must-rename'].Count, (@($byCategory['must-rename'] | Select-Object -ExpandProperty File -Unique)).Count)
Write-Output ("  {0,-24} {1,6} hits across {2,4} files" -f 'keep-legacy-migration', $byCategory['keep-legacy-migration'].Count, (@($byCategory['keep-legacy-migration'] | Select-Object -ExpandProperty File -Unique)).Count)
Write-Output ("  {0,-24} {1,6} hits across {2,4} files" -f 'docs-reference', $byCategory['docs-reference'].Count, (@($byCategory['docs-reference'] | Select-Object -ExpandProperty File -Unique)).Count)
Write-Output ("  {0,-24} {1,6} hits total" -f 'TOTAL', $records.Count)

Write-Output ""
Write-Output "Top files in must-rename:"
$byCategory['must-rename'] | Group-Object File | Sort-Object Count -Descending | Select-Object -First 15 | ForEach-Object {
    Write-Output ("  {0,4}  {1}" -f $_.Count, $_.Name)
}

if ($JsonOut) {
    $outPath = [IO.Path]::GetFullPath($JsonOut)
    $parent = [IO.Path]::GetDirectoryName($outPath)
    if ($parent) { [IO.Directory]::CreateDirectory($parent) | Out-Null }
    $payload = [PSCustomObject]@{
        repoRoot = $root
        generatedAt = (Get-Date).ToUniversalTime().ToString('o')
        summary = [PSCustomObject]@{
            mustRename          = $byCategory['must-rename'].Count
            keepLegacyMigration = $byCategory['keep-legacy-migration'].Count
            docsReference       = $byCategory['docs-reference'].Count
            total               = $records.Count
        }
        items = $records
    }
    $json = $payload | ConvertTo-Json -Depth 5
    [IO.File]::WriteAllText($outPath, $json, [Text.UTF8Encoding]::new($false))
    Write-Output ""
    Write-Output "JSON report written to: $outPath"
}
