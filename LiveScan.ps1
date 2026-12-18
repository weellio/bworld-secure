<#
.SYNOPSIS
  One live check: asks a list of devices directly and compares each answer with the inventory.
.DESCRIPTION
  The page starts this script. It reads the list from data\livescan-job.json and writes its progress and results to data\livescan.json.
  It only reads from the devices: the Windows build, the installed updates, the installed programs and whether a restart is waiting.
  It runs nothing on a device.
#>
. (Join-Path $PSScriptRoot 'lib\Common.ps1')
. (Join-Path $PSScriptRoot 'lib\Tracking.ps1')
. (Join-Path $PSScriptRoot 'lib\Query.ps1')
. (Join-Path $PSScriptRoot 'lib\LiveScan.ps1')

$ErrorActionPreference = 'Stop'
Start-VdLog 'live' | Out-Null
$started = Get-VdIsoNow
$results = New-Object System.Collections.ArrayList
$state = @{ state = 'running'; pid = $PID; started = $started; finished = ''; total = 0; done = 0; title = ''; by = ''; demo = $false; error = ''; results = @() }
function Save-State { $state.results = $results.ToArray(); $state.done = $results.Count; Write-VdJsonFile $script:VdLivePath $state }

$pool = $null
try {
    $job = Read-VdJsonFile $script:VdLiveJobPath
    if (-not $job) { throw 'The list of devices for the live check is missing.' }
    $m = Get-VdQueryModel
    if (-not $m) { throw 'There are no results to compare with.' }
    $names = @(foreach ($n in $job['names']) { $s = [string]$n; if ((Test-VdLiveName $s) -and $m.nameIdx.ContainsKey($s)) { $s } })
    $state.total = $names.Count; $state.title = [string]$job['title']; $state.by = [string]$job['by']; $state.demo = [bool]$m.demo
    $threads = 30; try { $threads = [Math]::Max(1, [Math]::Min(64, [int]$job['threads'])) } catch { $threads = 30 }
    Save-State
    Write-VdLog "Live check: $($names.Count) devices, $threads at once$(if ($m.demo) { ' (demo data: the answers are made up)' })"
    $stopped = $false
    $lastSave = [DateTime]::UtcNow

    if ($m.demo) {
        foreach ($n in $names) {
            if (Test-Path $script:VdLiveStopPath) { $stopped = $true; break }
            $i = [int]$m.nameIdx[$n]
            [void]$results.Add((Compare-VdLiveDevice $m $i (New-VdLiveDemoFacts $m $i)))
            Start-Sleep -Milliseconds 12
            if (([DateTime]::UtcNow - $lastSave).TotalMilliseconds -gt 700) { Save-State; $lastSave = [DateTime]::UtcNow }
        }
    } else {
        $pool = [RunspaceFactory]::CreateRunspacePool(1, $threads)
        $pool.Open()
        $work = New-Object System.Collections.ArrayList
        foreach ($n in $names) {
            $i = [int]$m.nameIdx[$n]
            $dv = $m.devs[$i]
            # Only Windows devices answer WMI.
            if ($dv['pl'] -and [string]$dv['pl'] -ne 'Windows') {
                [void]$results.Add((Compare-VdLiveDevice $m $i @{ n = $n; status = 'skip'; why = 'Only Windows devices can be checked live.'; ip = ''; ms = 0; os = ''; boot = ''; kbs = @(); apps = @() }))
                continue
            }
            $ps = [PowerShell]::Create()
            $ps.RunspacePool = $pool
            [void]$ps.AddScript($script:VdLiveProbe.ToString()).AddArgument($n).AddArgument([string[]]@(Get-VdLiveWanted $m $i)).AddArgument(20)
            [void]$work.Add(@{ ps = $ps; handle = $ps.BeginInvoke(); n = $n; i = $i; at = [DateTime]::UtcNow; started = $null })
        }
        while ($work.Count) {
            if (Test-Path $script:VdLiveStopPath) { $stopped = $true; break }
            $now = [DateTime]::UtcNow
            foreach ($w in @($work)) {
                $facts = $null
                if ($w.handle.IsCompleted) {
                    try { $facts = @($w.ps.EndInvoke($w.handle))[0] } catch { $facts = $null }
                    if (-not $facts) { $facts = @{ n = $w.n; status = 'error'; why = 'The read failed.'; ip = ''; ms = 0; os = ''; boot = ''; kbs = @(); apps = @() } }
                } elseif ($w.ps.InvocationStateInfo.State -eq 'Running') {
                    # A device that hangs must not hold up the rest. The clock starts when its turn starts.
                    if (-not $w.started) { $w.started = $now }
                    elseif (($now - $w.started).TotalSeconds -gt 240) {
                        try { [void]$w.ps.BeginStop($null, $null) } catch { }
                        $facts = @{ n = $w.n; status = 'error'; why = 'The device did not finish answering within 4 minutes.'; ip = ''; ms = 240000; os = ''; boot = ''; kbs = @(); apps = @() }
                    }
                }
                if ($facts) {
                    [void]$results.Add((Compare-VdLiveDevice $m $w.i $facts))
                    if ($w.handle.IsCompleted) { try { $w.ps.Dispose() } catch { } }
                    $work.Remove($w)
                }
            }
            if (($now - $lastSave).TotalMilliseconds -gt 1000) { Save-State; $lastSave = $now }
            Start-Sleep -Milliseconds 150
        }
        if ($stopped) { foreach ($w in $work) { try { [void]$w.ps.BeginStop($null, $null) } catch { } } }
    }
    $state.state = if ($stopped) { 'stopped' } else { 'done' }
    $state.finished = Get-VdIsoNow
    Save-State
    $by = @{}; foreach ($r in $results) { $by[$r.res] = 1 + [int]$by[$r.res] }
    $on = @{}; foreach ($r in $results) { if ($r.state) { $on[$r.state] = 1 + [int]$on[$r.state] } }
    Write-VdLog "Live check, on the devices: fixed $([int]$on['fixed']), still vulnerable $([int]$on['bad']), restart needed $([int]$on['reboot'])."
    Write-VdLog "Live check $($state.state): $($results.Count) of $($names.Count) devices. Same as the inventory $([int]$by['same']), inventory is old $([int]$by['old']), missed $([int]$by['missed']), no answer $([int]$by['noanswer']), could not compare $([int]$by['na'])."
} catch {
    $state.state = 'failed'; $state.error = $_.Exception.Message; $state.finished = Get-VdIsoNow
    try { Save-State } catch { }
    Write-VdLog "Live check failed: $($_.Exception.Message)" 'ERROR'
} finally {
    foreach ($f in $script:VdLiveJobPath, $script:VdLiveStopPath) { try { if (Test-Path $f) { Remove-Item $f -Force } } catch { } }
    # Do not wait for threads that still hang on a device.
    if ($pool) { try { [void]$pool.BeginClose($null, $null) } catch { } }
}
[Environment]::Exit(0)
