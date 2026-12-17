param(
    [Parameter(Mandatory)] [string] $TargetDir,
    [string] $LegacyDir = '',
    [string] $Mode = 'fresh'
)

$ErrorActionPreference = 'SilentlyContinue'

function Test-ExeLocked([string]$dir) {
    if (-not $dir) { return $false }
    $exe = Join-Path $dir 'Throne.exe'
    if (-not (Test-Path -LiteralPath $exe)) { return $false }
    try {
        $s = [IO.File]::Open($exe, [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
        $s.Close()
        return $false
    } catch {
        return $true
    }
}

function Stop-InDir([string]$dir) {
    if (-not $dir -or -not (Test-Path -LiteralPath $dir)) { return }
    $norm = [IO.Path]::GetFullPath($dir).TrimEnd('\') + '\'
    foreach ($p in (Get-Process -Name 'Throne', 'ThroneCore' -ErrorAction SilentlyContinue)) {
        try {
            $pp = $p.Path
            if ($pp -and $pp.StartsWith($norm, [StringComparison]::OrdinalIgnoreCase)) {
                Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
            }
        } catch {}
    }
}

if (Test-ExeLocked $TargetDir) {
    Stop-InDir $TargetDir
    Start-Sleep -Milliseconds 700
}
if ($LegacyDir -and ($LegacyDir -ne $TargetDir) -and (Test-ExeLocked $LegacyDir)) {
    Stop-InDir $LegacyDir
    Start-Sleep -Milliseconds 700
}
if (Test-ExeLocked $TargetDir) {
    exit 2
}

# Preserve existing config when migrating from a protected or separate legacy folder.
if ($LegacyDir -and ($LegacyDir -ne $TargetDir)) {
    $dstConfig = Join-Path $TargetDir 'config'
    $dstDb = Join-Path $dstConfig 'throne.db'
    $hasNonEmptyDst = (Test-Path -LiteralPath $dstDb) -and ((Get-Item -LiteralPath $dstDb).Length -gt 80000)

    if (-not $hasNonEmptyDst) {
        $srcCandidates = @(
            (Join-Path $LegacyDir 'config'),
            (Join-Path $env:APPDATA 'Throne\config')
        )
        foreach ($srcConfig in $srcCandidates) {
            $srcDb = Join-Path $srcConfig 'throne.db'
            if ((Test-Path -LiteralPath $srcDb) -and ((Get-Item -LiteralPath $srcDb).Length -gt 4096)) {
                if (-not (Test-Path -LiteralPath $dstConfig)) {
                    New-Item -ItemType Directory -Path $dstConfig -Force | Out-Null
                }
                Copy-Item -Path (Join-Path $srcConfig '*') -Destination $dstConfig -Recurse -Force -ErrorAction SilentlyContinue
                break
            }
        }
    }
}

exit 0
