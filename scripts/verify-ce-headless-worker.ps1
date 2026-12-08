[CmdletBinding()]
param(
    [string]$Worker = (Join-Path $PSScriptRoot '..\.tmp-ce-audit\ce75-headless-runtime\universaltrainer-ce-worker-x86_64.exe'),
    [string]$Helper = (Join-Path $PSScriptRoot '..\target\x86_64-pc-windows-msvc\release\helper-target.exe'),
    [string]$Probe = (Join-Path $PSScriptRoot '..\.tmp-ce-audit\ce75-headless-runtime\rust-target\x86_64-pc-windows-msvc\release\ce-typed-probe.exe'),
    [string]$ProbeOutput = (Join-Path $PSScriptRoot '..\.tmp-ce-audit\ce75-headless-runtime\ce-typed-probe-result.json'),
    [string]$Output = (Join-Path $PSScriptRoot '..\.tmp-ce-audit\ce75-headless-runtime\headless-window-probe.json'),
    [int]$PollMilliseconds = 50,
    [int]$TimeoutSeconds = 180
)

$ErrorActionPreference = 'Stop'

function Assert-File([string]$Path, [string]$Label) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "$Label not found: $Path"
    }
}

Add-Type @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;

public static class CeHeadlessWindowProbe
{
    private delegate bool EnumWindowsProc(IntPtr window, IntPtr parameter);

    [DllImport("user32.dll")]
    private static extern bool EnumWindows(EnumWindowsProc callback, IntPtr parameter);

    [DllImport("user32.dll")]
    private static extern bool IsWindowVisible(IntPtr window);

    [DllImport("user32.dll")]
    private static extern uint GetWindowThreadProcessId(IntPtr window, out uint processId);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int GetWindowText(IntPtr window, char[] text, int maxCount);

    public static string[] GetVisibleTopLevelWindows(uint expectedProcessId)
    {
        var windows = new List<string>();
        EnumWindows((window, parameter) =>
        {
            uint processId;
            GetWindowThreadProcessId(window, out processId);
            if (processId != expectedProcessId || !IsWindowVisible(window))
                return true;

            var titleBuffer = new char[512];
            var titleLength = GetWindowText(window, titleBuffer, titleBuffer.Length);
            var title = titleLength > 0 ? new string(titleBuffer, 0, titleLength) : string.Empty;
            windows.Add(string.Format("0x{0:X}: {1}", window.ToInt64(), title));
            return true;
        }, IntPtr.Zero);
        return windows.ToArray();
    }
}
'@

Assert-File $Worker 'worker'
Assert-File $Helper 'helper-target'
Assert-File $Probe 'typed probe'

$workerPath = [System.IO.Path]::GetFullPath($Worker)
$workerName = [System.IO.Path]::GetFileName($workerPath)
$probePath = [System.IO.Path]::GetFullPath($Probe)
$probeWorkingDirectory = [System.IO.Path]::GetDirectoryName($probePath)
$probeOutputPath = [System.IO.Path]::GetFullPath($ProbeOutput)
$outputPath = [System.IO.Path]::GetFullPath($Output)
$outputDirectory = [System.IO.Path]::GetDirectoryName($outputPath)
New-Item -ItemType Directory -Force -Path $outputDirectory | Out-Null

function Get-WorkerSnapshots {
    $processes = @(Get-CimInstance -ClassName Win32_Process -Filter "Name = '$workerName'" |
        Where-Object { $_.ExecutablePath -and ([System.IO.Path]::GetFullPath($_.ExecutablePath) -eq $workerPath) })
    $snapshots = @()
    foreach ($process in $processes) {
        $windows = @([CeHeadlessWindowProbe]::GetVisibleTopLevelWindows([uint32]$process.ProcessId))
        $snapshots += [pscustomobject]@{
            pid = [uint32]$process.ProcessId
            visibleTopLevelWindows = $windows
            visibleTopLevelWindowCount = $windows.Count
        }
    }
    return $snapshots
}

$preexisting = @(Get-WorkerSnapshots)
if ($preexisting.Count -gt 0) {
    throw "worker already running before probe: $($preexisting.pid -join ',')"
}

$samples = [System.Collections.Generic.List[object]]::new()
$startedAt = [DateTimeOffset]::UtcNow
$probeArguments = @(
    '--ce', $workerPath,
    '--helper', [System.IO.Path]::GetFullPath($Helper),
    '--output', $probeOutputPath
)
$probeProcess = Start-Process -FilePath $probePath -ArgumentList $probeArguments -WorkingDirectory $probeWorkingDirectory -WindowStyle Hidden -PassThru
$stopwatch = [System.Diagnostics.Stopwatch]::StartNew()

try {
    while (-not $probeProcess.HasExited) {
        $current = @(Get-WorkerSnapshots)
        $samples.Add([pscustomobject]@{
            timestamp = [DateTimeOffset]::UtcNow.ToString('o')
            processes = $current
        })
        if ($stopwatch.Elapsed.TotalSeconds -ge $TimeoutSeconds) {
            throw "typed probe exceeded timeout ${TimeoutSeconds}s"
        }
        Start-Sleep -Milliseconds $PollMilliseconds
        $probeProcess.Refresh()
    }
    $probeProcess.Refresh()
    $exitCode = $probeProcess.ExitCode
    $samples.Add([pscustomobject]@{
        timestamp = [DateTimeOffset]::UtcNow.ToString('o')
        processes = @(Get-WorkerSnapshots)
    })
    Start-Sleep -Milliseconds 250
    $samples.Add([pscustomobject]@{
        timestamp = [DateTimeOffset]::UtcNow.ToString('o')
        processes = @(Get-WorkerSnapshots)
    })
} catch {
    $exitCode = if ($probeProcess.HasExited) { $probeProcess.ExitCode } else { $null }
    $samples.Add([pscustomobject]@{
        timestamp = [DateTimeOffset]::UtcNow.ToString('o')
        processes = @(Get-WorkerSnapshots)
    })
    throw
}

$workerObservations = @($samples | ForEach-Object { $_.processes } | Where-Object { $_ })
$observedPids = @($workerObservations | Select-Object -ExpandProperty pid -Unique)
$windowViolations = @($workerObservations | Where-Object { $_.visibleTopLevelWindowCount -ne 0 })
$probeReportExists = Test-Path -LiteralPath $probeOutputPath -PathType Leaf
$status = if ($exitCode -eq 0 -and $probeReportExists -and $observedPids.Count -gt 0 -and $windowViolations.Count -eq 0) { 'PASS' } else { 'FAIL' }
$report = [pscustomobject]@{
    v = 1
    id = 'ut-ce75-headless-ui-20260911'
    status = $status
    worker = $workerPath
    workerName = $workerName
    observedWorkerPids = $observedPids
    probe = $probePath
    probeExitCode = $exitCode
    probeReport = $probeOutputPath
    startedAt = $startedAt.ToString('o')
    finishedAt = [DateTimeOffset]::UtcNow.ToString('o')
    pollMilliseconds = $PollMilliseconds
    timeoutSeconds = $TimeoutSeconds
    visibleTopLevelWindowViolations = $windowViolations
    samples = $samples
}
$json = $report | ConvertTo-Json -Depth 12
[System.IO.File]::WriteAllText($outputPath, "$json`r`n", [System.Text.UTF8Encoding]::new($false))
$json
if ($status -ne 'PASS') {
    exit 1
}
