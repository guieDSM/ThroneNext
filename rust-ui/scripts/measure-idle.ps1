# Run on an interactive Windows desktop. The test sends window messages only
# to its own disposable --mock process. Never pass a production core here.
[CmdletBinding()]
param(
    [ValidateRange(2, 300)][int]$Seconds = 10,
    [string]$Executable = (Join-Path $PSScriptRoot '../target/release/throne-ui.exe')
)
$ErrorActionPreference = 'Stop'
if (-not ('ThroneTestWindow' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Text;
using System.Runtime.InteropServices;
using System.Collections.Generic;

public class ThroneTestWindow {
    public IntPtr Handle;
    public string ClassName;
    public string Title;
    public bool Visible;

    delegate bool EnumCallback(IntPtr h, IntPtr param);
    [DllImport("user32")] static extern bool EnumWindows(EnumCallback callback, IntPtr param);
    [DllImport("user32")] static extern int GetWindowThreadProcessId(IntPtr h, out int id);
    [DllImport("user32",CharSet=CharSet.Unicode)] static extern int GetClassName(IntPtr h,StringBuilder s,int len);
    [DllImport("user32",CharSet=CharSet.Unicode)] static extern int GetWindowText(IntPtr h,StringBuilder s,int len);
    [DllImport("user32")] static extern bool IsWindowVisible(IntPtr h);
    [DllImport("user32")] static extern bool PostMessage(IntPtr h,int msg,IntPtr w,IntPtr l);

    public static ThroneTestWindow[] ForProcess(int pid) {
        var list = new List<ThroneTestWindow>();
        EnumWindows((h,p) => {
            int id;
            GetWindowThreadProcessId(h,out id);
            if (id == pid) {
                var c=new StringBuilder(200);
                var t=new StringBuilder(200);
                GetClassName(h,c,200);
                GetWindowText(h,t,200);
                list.Add(new ThroneTestWindow {
                    Handle=h,ClassName=c.ToString(),Title=t.ToString(),Visible=IsWindowVisible(h)
                });
            }
            return true;
        },IntPtr.Zero);
        return list.ToArray();
    }
    public bool Send(int pid,int msg,int data) {
        int id;
        GetWindowThreadProcessId(Handle,out id);
        return id==pid && PostMessage(Handle,msg,IntPtr.Zero,(IntPtr)data);
    }
}
'@
}

function Measure-ThroneIdle($Process, $State) {
    if ($Process.HasExited) { throw 'Process exited before measurement' }
    $Process.Refresh()
    $cpu = $Process.TotalProcessorTime.TotalMilliseconds
    $watch = [Diagnostics.Stopwatch]::StartNew()
    Start-Sleep -Seconds $Seconds
    $Process.Refresh()
    $delta = $Process.TotalProcessorTime.TotalMilliseconds - $cpu
    $elapsed = $watch.Elapsed.TotalSeconds
    [PSCustomObject]@{
        State = $State
        Seconds = [Math]::Round($elapsed, 2)
        CpuMs = [Math]::Round($delta, 3)
        OneCorePercent = [Math]::Round($delta / 10 / $elapsed, 3)
        WorkingMiB = [Math]::Round($Process.WorkingSet64 / 1MB, 2)
        PrivateMiB = [Math]::Round($Process.PrivateMemorySize64 / 1MB, 2)
        Threads = $Process.Threads.Count
    }
}

$exe = (Resolve-Path -LiteralPath $Executable).Path
$process = Start-Process -WindowStyle Hidden -FilePath $exe -ArgumentList '--mock --no-save --lang en' -PassThru
try {
    $timer = [Diagnostics.Stopwatch]::StartNew()
    do {
        Start-Sleep -Milliseconds 200
        $windows = [ThroneTestWindow]::ForProcess($process.Id)
        $window = $windows | Where-Object Title -Like 'ThroneNext*' | Select-Object -First 1
        $tray = $windows | Where-Object ClassName -EQ 'tray_icon_app' | Select-Object -First 1
    } until (($window.Visible -and $tray) -or $timer.Elapsed.TotalSeconds -gt 10 -or $process.HasExited)
    if (!$window.Visible -or !$tray) {
        $windows | Format-Table
        throw 'Missing window or tray'
    }
    Start-Sleep -Seconds 2
    Measure-ThroneIdle $process 'home'
    if (!$window.Send($process.Id, 16, 0)) { throw 'WM_CLOSE failed' }
    Start-Sleep -Milliseconds 1200
    $after = [ThroneTestWindow]::ForProcess($process.Id) | Where-Object Handle -EQ $window.Handle
    if ($process.HasExited -or !$after -or $after.Visible) { throw 'Failed to hide the window' }
    Measure-ThroneIdle $process 'tray'
    # tray-icon 0.28.0 uses 6002 for WM_USER_TRAYICON and 514 for WM_LBUTTONUP.
    if (!$tray.Send($process.Id, 6002, 514)) { throw 'Tray event failed' }
    Start-Sleep -Milliseconds 1400
    $after = [ThroneTestWindow]::ForProcess($process.Id) | Where-Object Handle -EQ $window.Handle
    if (!$after.Visible -or $process.HasExited) { throw 'Failed to restore the window' }
    Write-Output 'Tray restore passed'
}
finally {
    if (!$process.HasExited) {
        $process.Kill()
        $process.WaitForExit()
    }
    $process.Dispose()
}
