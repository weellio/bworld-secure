<#
.SYNOPSIS
  One run of custom checks: asks a list of devices your own questions and saves the answers.
.DESCRIPTION
  The page starts this script. It reads the list and the checks from data\livechecks\job.json.
  It writes its progress to data\livechecks\run-<set>\run.json, and one file with the full answer for each device.
  It only reads from the devices: registry values, files, services, WMI classes, the event log and the end of text log files.
  It runs nothing on a device and changes nothing.
#>
. (Join-Path $PSScriptRoot 'lib\Common.ps1')
. (Join-Path $PSScriptRoot 'lib\Tracking.ps1')
. (Join-Path $PSScriptRoot 'lib\Query.ps1')
. (Join-Path $PSScriptRoot 'lib\LiveScan.ps1')
. (Join-Path $PSScriptRoot 'lib\LiveChecks.ps1')

$ErrorActionPreference = 'Stop'
Start-VdLog 'checks' | Out-Null
$rows = New-Object System.Collections.ArrayList
$state = @{ state = 'running'; pid = $PID; started = (Get-VdIsoNow); finished = ''; total = 0; done = 0; set = @{ id = ''; name = ''; checks = @() }; by = ''; demo = $false; error = ''; rows = @() }
$runFile = ''
function Save-State { if ($runFile) { $state.rows = $rows.ToArray(); $state.done = $rows.Count; Write-VdJsonFile $runFile $state } }

$pool = $null
try {
    $job = Read-VdJsonFile $script:VdCheckJobPath
    if (-not $job) { throw 'The list of devices for the custom checks is missing.' }
    $setId = [string]$job['set']['id']
    if (-not (Test-VdCheckSetId $setId)) { throw 'The check set of this run has no usable ID.' }
    $dir = Get-VdCheckRunDir $setId
    if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    $runFile = Join-Path $dir 'run.json'
    # Every check is made safe again here, so a changed job file cannot ask for anything else.
    $checks = @(foreach ($c in $job['set']['checks']) { if ($c) { ConvertTo-VdCheck $c } })
    $state.set = @{ id = $setId; name = (Get-VdCheckText $job['set']['name'] 60); checks = $checks }
    $names = @(foreach ($n in $job['names']) { $s = [string]$n; if (Test-VdLiveName $s) { $s } })
    $m = $null; try { $m = Get-VdQueryModel } catch { $m = $null }
    $demo = [bool]($m -and $m.demo)
    $state.total = $names.Count; $state.by = [string]$job['by']; $state.demo = $demo
    $threads = 30; try { $threads = [Math]::Max(1, [Math]::Min(64, [int]$job['threads'])) } catch { $threads = 30 }
    Save-State
    Write-VdLog "Custom checks '$($state.set.name)', started by $($state.by): $($checks.Count) checks, $($names.Count) devices, $threads at once$(if ($demo) { ' (demo data: the answers are made up)' })"
    foreach ($c in $checks) { Write-VdLog "  Check: $($c.t), $($c.label)" }
    $stopped = $false
    $lastSave = [DateTime]::UtcNow
    $keep = {
        param($Facts)
        $x = ConvertTo-VdCheckRow $checks $Facts
        [void]$rows.Add($x.row)
        if (@($x.detail.checks).Count) { Write-VdJsonFile (Get-VdCheckDetailPath $setId ([string]$Facts.n)) $x.detail }
    }

    if ($demo) {
        foreach ($n in $names) {
            if (Test-Path $script:VdCheckStopPath) { $stopped = $true; break }
            & $keep (New-VdCheckDemoFacts $n $checks)
            Start-Sleep -Milliseconds 12
            if (([DateTime]::UtcNow - $lastSave).TotalMilliseconds -gt 700) { Save-State; $lastSave = [DateTime]::UtcNow }
        }
    } else {
        $pool = [RunspaceFactory]::CreateRunspacePool(1, $threads)
        $pool.Open()
        $work = New-Object System.Collections.ArrayList
        foreach ($n in $names) {
            # Only Windows devices answer WMI. A name that is not in the results is asked anyway.
            if ($m -and $m.nameIdx.ContainsKey($n)) {
                $dv = $m.devs[[int]$m.nameIdx[$n]]
                if ($dv['pl'] -and [string]$dv['pl'] -ne 'Windows') { & $keep @{ n = $n; status = 'skip'; why = 'Only Windows devices can be checked live.'; ip = ''; ms = 0; os = ''; checks = @() }; continue }
            }
            $ps = [PowerShell]::Create()
            $ps.RunspacePool = $pool
            [void]$ps.AddScript($script:VdCheckProbe.ToString()).AddArgument($n).AddArgument([object[]]$checks).AddArgument(20)
            [void]$work.Add(@{ ps = $ps; handle = $ps.BeginInvoke(); n = $n; started = $null })
        }
        while ($work.Count) {
            if (Test-Path $script:VdCheckStopPath) { $stopped = $true; break }
            $now = [DateTime]::UtcNow
            foreach ($w in @($work)) {
                $facts = $null
                if ($w.handle.IsCompleted) {
                    try { $facts = @($w.ps.EndInvoke($w.handle))[0] } catch { $facts = $null }
                    if (-not $facts) { $facts = @{ n = $w.n; status = 'error'; why = 'The read failed.'; ip = ''; ms = 0; os = ''; checks = @() } }
                } elseif ($w.ps.InvocationStateInfo.State -eq 'Running') {
                    # A device that hangs must not hold up the rest. The clock starts when its turn starts.
                    if (-not $w.started) { $w.started = $now }
                    elseif (($now - $w.started).TotalSeconds -gt 300) {
                        try { [void]$w.ps.BeginStop($null, $null) } catch { }
                        $facts = @{ n = $w.n; status = 'error'; why = 'The device did not finish answering within 5 minutes.'; ip = ''; ms = 300000; os = ''; checks = @() }
                    }
                }
                if ($facts) {
                    & $keep $facts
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
    $by = @{}; foreach ($r in $rows) { $by[$r.status] = 1 + [int]$by[$r.status] }
    $failed = @($rows | Where-Object { $_.fail -gt 0 }).Count
    Write-VdLog "Custom checks $($state.state): $($rows.Count) of $($names.Count) devices. Answered $([int]$by['ok']), offline $([int]$by['offline']), not in DNS $([int]$by['notfound']), no access $([int]$by['noaccess']), WMI blocked $([int]$by['nowmi']), error $([int]$by['error']). Devices that failed a check: $failed."
} catch {
    $state.state = 'failed'; $state.error = $_.Exception.Message; $state.finished = Get-VdIsoNow
    try { Save-State } catch { }
    Write-VdLog "Custom checks failed: $($_.Exception.Message)" 'ERROR'
} finally {
    foreach ($f in $script:VdCheckJobPath, $script:VdCheckStopPath) { try { if (Test-Path $f) { Remove-Item $f -Force } } catch { } }
    # Do not wait for threads that still hang on a device.
    if ($pool) { try { [void]$pool.BeginClose($null, $null) } catch { } }
}
[Environment]::Exit(0)
