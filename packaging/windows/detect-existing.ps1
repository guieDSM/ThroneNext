param(
    [Parameter(Mandatory)] [string] $OutIni
)

$ErrorActionPreference = 'SilentlyContinue'

function Clean-ExePath([string]$raw) {
    if (-not $raw) { return '' }
    $s = $raw.Trim()
    if ($s.StartsWith('"')) {
        $end = $s.IndexOf('"', 1)
        if ($end -gt 1) { $s = $s.Substring(1, $end - 1) }
    } elseif ($s.Contains(',')) {
        $s = $s.Split(',')[0].Trim()
    }
    if ($s -match '\.(exe|vbs)$') {
        return $s
    }
    return ''
}

function Can-WriteDir([string]$dir) {
    if (-not $dir -or -not (Test-Path -LiteralPath $dir)) { return $false }
    try {
        $probe = Join-Path $dir ('.throne_probe_' + [Guid]::NewGuid().ToString('N'))
        $fs = [IO.File]::Open($probe, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write)
        $fs.Close()
        Remove-Item -LiteralPath $probe -Force -ErrorAction SilentlyContinue
        return $true
    } catch {
        return $false
    }
}

$defaultInstallDir = Join-Path $env:LOCALAPPDATA 'Programs\ThroneNext'
$installDir = $defaultInstallDir
$mode = 'fresh'
$legacyDir = ''
$portableVbs = ''

# 1. Existing Throne Next uninstall registry entry (supports old v2026.09.29 without InstallLocation).
$nextKey = Get-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\ThroneNext'
if ($nextKey) {
    $cand = [string]$nextKey.InstallLocation
    if (-not $cand) {
        $exe = Clean-ExePath ([string]$nextKey.DisplayIcon)
        if (-not $exe) { $exe = Clean-ExePath ([string]$nextKey.UninstallString) }
        if ($exe) { $cand = Split-Path -Path $exe -Parent }
    }
    if ($cand -and (Test-Path -LiteralPath $cand)) {
        $installDir = $cand
        $mode = 'upgrade-next'
    }
}

# 2. Check Desktop / Start Menu shortcuts (handles portable ThroneNext-Portable-*.zip and legacy shortcuts).
if ($mode -eq 'fresh') {
    $wsh = New-Object -ComObject WScript.Shell
    $searchDirs = @(
        [Environment]::GetFolderPath('Desktop'),
        [Environment]::GetFolderPath('Programs'),
        [Environment]::GetFolderPath('CommonDesktopDirectory')
    ) | Where-Object { $_ -and (Test-Path -LiteralPath $_) }

    $shortcutTargets = @()
    foreach ($root in $searchDirs) {
        foreach ($lnk in (Get-ChildItem -LiteralPath $root -Filter '*Throne*.lnk' -Recurse -ErrorAction SilentlyContinue)) {
            try {
                $sc = $wsh.CreateShortcut($lnk.FullName)
                $shortcutTargets += [PSCustomObject]@{
                    Target = [string]$sc.TargetPath
                    Args   = [string]$sc.Arguments
                }
            } catch {}
        }
    }

    foreach ($st in $shortcutTargets) {
        if ($st.Target -match 'wscript\.exe$' -and $st.Args -match '"?([^"]*Throne Next\.vbs)"?') {
            $vbsPath = $Matches[1]
            if (Test-Path -LiteralPath $vbsPath) {
                $pRoot = Split-Path -Path $vbsPath -Parent
                $pApp = Join-Path $pRoot 'app'
                $pData = Join-Path $pRoot 'data'
                if ((Test-Path -LiteralPath (Join-Path $pApp 'Throne.exe')) -and (Test-Path -LiteralPath $pData)) {
                    $installDir = $pApp
                    $mode = 'portable-app'
                    $portableVbs = $vbsPath
                    break
                }
            }
        }
        if ($st.Target -match 'Throne\.exe$' -and (Test-Path -LiteralPath $st.Target)) {
            $exeDir = Split-Path -Path $st.Target -Parent
            $parentDir = Split-Path -Path $exeDir -Parent
            $maybeVbs = Join-Path $parentDir 'Throne Next.vbs'
            if ((Split-Path -Path $exeDir -Leaf) -ieq 'app' -and (Test-Path -LiteralPath $maybeVbs) -and (Test-Path -LiteralPath (Join-Path $parentDir 'data'))) {
                $installDir = $exeDir
                $mode = 'portable-app'
                $portableVbs = $maybeVbs
                break
            }
            $legacyDir = $exeDir
            if (Can-WriteDir $exeDir) {
                $installDir = $exeDir
                $mode = 'upgrade-legacy'
            } else {
                $installDir = $defaultInstallDir
                $mode = 'migrate-legacy'
            }
            break
        }
    }
}

# 3. Check upstream Throne registry keys or standard legacy install paths.
if ($mode -eq 'fresh') {
    $legacyCandidates = @()
    foreach ($rp in @(
        'HKCU:\Software\Throne',
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\Throne',
        'HKLM:\Software\Throne',
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\Throne'
    )) {
        $props = Get-ItemProperty -Path $rp
        if ($props) {
            foreach ($val in @($props.InstallPath, $props.InstallLocation)) {
                if ($val) { $legacyCandidates += [string]$val }
            }
            $ico = Clean-ExePath ([string]$props.DisplayIcon)
            if ($ico) { $legacyCandidates += (Split-Path -Path $ico -Parent) }
        }
    }
    $legacyCandidates += (Join-Path $env:LOCALAPPDATA 'Throne')
    $legacyCandidates += 'C:\Program Files\Throne'

    foreach ($cand in ($legacyCandidates | Select-Object -Unique)) {
        if ($cand -and (Test-Path -LiteralPath (Join-Path $cand 'Throne.exe'))) {
            $legacyDir = $cand
            if (Can-WriteDir $cand) {
                $installDir = $cand
                $mode = 'upgrade-legacy'
            } else {
                $installDir = $defaultInstallDir
                $mode = 'migrate-legacy'
            }
            break
        }
    }
}

$lines = @(
    '[Detect]',
    "InstallDir=$installDir",
    "Mode=$mode",
    "LegacyDir=$legacyDir",
    "PortableVbs=$portableVbs"
)
[System.IO.File]::WriteAllLines($OutIni, $lines, [System.Text.Encoding]::Unicode)
