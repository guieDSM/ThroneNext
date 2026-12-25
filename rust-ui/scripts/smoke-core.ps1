# Exercise the packaged window, private child process and graceful shutdown.
# Only the new per-run directory is writable by the test core.
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Core,
    [string]$Executable = (Join-Path $PSScriptRoot '../target/release/throne-ui.exe'),
    [string]$WorkDir
)
$ErrorActionPreference = 'Stop'
$exe = (Resolve-Path -LiteralPath $Executable).Path
$peer = (Resolve-Path -LiteralPath $Core).Path
if ($WorkDir) {
    $target = [IO.Path]::GetFullPath($WorkDir).TrimEnd('\')
} else {
    $candidate = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../target')).TrimEnd('\')
    if (($candidate.Length + 72) -gt 240) {
        $target = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\')
    } else {
        $target = $candidate
    }
}
[IO.Directory]::CreateDirectory($target) | Out-Null
$workspace = Join-Path $target ('ui-test-' + [guid]::NewGuid().ToString('N'))
$state = Join-Path $workspace 'private state'
$engines = Join-Path $workspace 'no engines'
New-Item -ItemType Directory -Path $workspace | Out-Null
$window = $null
$daemon = $null
try {
    New-Item -ItemType Directory -Path $state | Out-Null
    New-Item -ItemType Directory -Path $engines | Out-Null
    $arguments = '--no-tray --no-save --lang en --core "{0}" --data-dir "{1}" --engine-dir "{2}"' -f $peer, $state, $engines
    $window = Start-Process -FilePath $exe -WindowStyle Hidden -ArgumentList $arguments -PassThru
    $timer = [Diagnostics.Stopwatch]::StartNew()
    do {
        Start-Sleep -Milliseconds 250
        $window.Refresh()
        if ($window.HasExited) { throw 'Window exited during startup' }
        if (!$daemon) {
            $children = Get-CimInstance -ClassName Win32_Process -Filter "ParentProcessId=$($window.Id)"
            $process = $children | Where-Object Name -EQ ([IO.Path]::GetFileName($peer)) | Select-Object -First 1
            if ($process) {
                $daemon = Get-Process -Id $process.ProcessId
                $null = $daemon.Handle
            }
        }
        $ready = $window.MainWindowHandle -ne 0 -and $daemon -and (Test-Path -LiteralPath (Join-Path $state 'core-v1/core.db') -PathType Leaf)
    } until ($ready -or $timer.Elapsed.TotalSeconds -gt 25)
    if (!$ready) {
        throw "Startup failed. Window $($window.MainWindowHandle), child $($daemon.Id), database $(Test-Path -LiteralPath (Join-Path $state 'core-v1/core.db'))"
    }
    Start-Sleep -Milliseconds 1500
    if ($daemon.HasExited) { throw 'Core disconnected during startup' }
    if (!$window.CloseMainWindow()) { throw 'Could not request normal window close' }
    if (!$window.WaitForExit(30000)) { throw 'Window did not close' }
    if (!$daemon.WaitForExit(5000)) { throw 'Core not reaped after window close' }
    if ($window.ExitCode -ne 0 -or $daemon.ExitCode -ne 0) {
        throw "Unclean exit. UI $($window.ExitCode), core $($daemon.ExitCode)"
    }
    Write-Output 'Window and private core started and exited cleanly'
}
finally {
    if ($window) {
        if (!$window.HasExited) { $window.Kill(); $window.WaitForExit() }
        $window.Dispose()
    }
    if ($daemon) {
        $null = $daemon.WaitForExit(5000)
        $daemon.Dispose()
    }
    $resolved = (Resolve-Path -LiteralPath $workspace).Path
    if ([IO.Path]::GetDirectoryName($resolved) -eq $target -and
        [IO.Path]::GetFileName($resolved) -match '^ui-test-[a-f0-9]{32}$' -and
        !((Get-Item -LiteralPath $resolved).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        Remove-Item -LiteralPath $resolved -Recurse -Force
    }
}
