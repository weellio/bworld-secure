<#
.SYNOPSIS
  One run of custom checks: asks a list of devices your own questions and saves the answers.
.DESCRIPTION
  The page starts this script. It reads the list and the checks from data\livechecks\job.json.
  It writes its progress to data\livechecks\run-<set>\run.json, and one file with the full answer for each device.
  It only reads from the devices: registry values, files, services, WMI classes, the event log and the end of text log files.
  It runs nothing on a device and changes nothing.
  The set "wmihealth" is the WMI health test: four small reads, each timed, with a hard limit for each device.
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

$given = 0
try {
    $job = Read-VdJsonFile $script:VdCheckJobPath
    if (-not $job) { throw 'The list of devices for the custom checks is missing.' }
    $setId = [string]$job['set']['id']
    if (-not (Test-VdCheckSetId $setId)) { throw 'The check set of this run has no usable ID.' }
    $health = ($setId -eq 'wmihealth')
    $dir = Get-VdCheckRunDir $setId
    if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    $runFile = Join-Path $dir 'run.json'
    # Every check is made safe again here, so a changed job file cannot ask for anything else.
    $checks = if ($health) { @(Get-VdHealthSteps) } else { @(foreach ($c in $job['set']['checks']) { if ($c) { ConvertTo-VdCheck $c } }) }
    $state.set = @{ id = $setId; name = $(if ($health) { 'WMI health test' } else { Get-VdCheckText $job['set']['name'] 60 }); checks = $checks }
    $names = @(foreach ($n in $job['names']) { $s = [string]$n; if (Test-VdLiveName $s) { $s } })
    $m = $null; try { $m = Get-VdQueryModel } catch { $m = $null }
    $demo = [bool]($m -and $m.demo)
    $state.total = $names.Count; $state.by = [string]$job['by']; $state.demo = $demo
    $threads = 30; try { $threads = [Math]::Max(1, [Math]::Min(64, [int]$job['threads'])) } catch { $threads = 30 }
    # The longest wait for one device. The health test is short on purpose. A check set can hold slow reads, such as a large event log.
    $limit = 300
    if ($health) { $limit = 30; try { $limit = [Math]::Max(10, [Math]::Min(300, [int]$job['limit'])) } catch { $limit = 30 } }
    $again = [bool]$job['again']
    $hung = Get-VdCheckHung
    $flags = @{ hung = $false }
    Save-State
    Write-VdLog "Custom checks '$($state.set.name)', started by $($state.by): $($checks.Count) checks, $($names.Count) devices, $threads at once, $limit seconds at most for one device$(if ($demo) { ' (demo data: the answers are made up)' })"
    foreach ($c in $checks) { Write-VdLog "  Check: $($c.t), $($c.label)" }
    $lastSave = [DateTime]::UtcNow

    # Keeps the answer of one device. $Hang is set when the device did not finish within the limit.
    $keep = {
        param($Name, $Facts, $Hang)
        $key = $Name.ToLowerInvariant()
        if ($health) {
            if ($Hang) { $Facts = @{ n = $Name; status = 'ok'; why = ''; ip = ''; os = ''; ms = 1000 * [int]$Hang.sec; ping = $true; rpc = $true; steps = @($Hang.steps); hang = $true; hangStep = [string]$Hang.step } }
            elseif (-not $Facts) { $Facts = @{ n = $Name; status = 'error'; why = 'The test failed.'; ip = ''; os = ''; ms = 0; steps = @() } }
            $x = ConvertTo-VdHealthRow $Facts $limit
            if ($Facts.hang) { $hung[$key] = @{ n = $Name; at = (Get-VdIsoNow); step = [string]$x.row.pstep }; $flags.hung = $true }
            elseif ($x.row.health -eq 'Healthy' -and $hung.ContainsKey($key)) { $hung.Remove($key); $flags.hung = $true }
        } else {
            if ($Hang) {
                $Facts = @{ n = $Name; status = 'stuck'; why = "The device did not finish answering within $([int]$Hang.sec) seconds.$(if ($Hang.step) { " It was on: $($Hang.step)." }) It is left out of the next runs."; ip = ''; ms = 1000 * [int]$Hang.sec; os = ''; checks = @() }
                $hung[$key] = @{ n = $Name; at = (Get-VdIsoNow); step = [string]$Hang.step }; $flags.hung = $true
            } elseif (-not $Facts) { $Facts = @{ n = $Name; status = 'error'; why = 'The read failed.'; ip = ''; ms = 0; os = ''; checks = @() } }
            elseif ($Facts.status -eq 'ok' -and $hung.ContainsKey($key)) { $hung.Remove($key); $flags.hung = $true }
            $x = ConvertTo-VdCheckRow $checks $Facts
        }
        [void]$rows.Add($x.row)
        if (@($x.detail.checks).Count) { Write-VdJsonFile (Get-VdCheckDetailPath $setId $Name) $x.detail }
    }

    # Devices that hung in an earlier run are not asked, unless this run asks them again.
    $ask = New-Object System.Collections.ArrayList
    foreach ($n in $names) {
        $h = $hung[$n.ToLowerInvariant()]
        if ($h -and -not $again) {
            [void]$rows.Add(@{ n = $n; status = 'hung'; why = "Not asked. WMI on this device did not answer on $(([string]$h.at).Substring(0, [Math]::Min(10, ([string]$h.at).Length)))$(if ($h.step) { ", at: $($h.step)" }). Tick 'Ask devices that hung before' to ask it again."; ip = ''; ms = 0; os = ''; c = @(); fail = 0 })
            continue
        }
        [void]$ask.Add($n)
    }
    $stopped = $false
    if ($demo) {
        foreach ($n in $ask) {
            if (Test-Path $script:VdCheckStopPath) { $stopped = $true; break }
            if ($health) { & $keep $n (New-VdHealthDemoFacts $n) $null } else { & $keep $n (New-VdCheckDemoFacts $n $checks) $null }
            Start-Sleep -Milliseconds 12
            if (([DateTime]::UtcNow - $lastSave).TotalMilliseconds -gt 700) { Save-State; $lastSave = [DateTime]::UtcNow }
        }
    } else {
        $jobs = New-Object System.Collections.ArrayList
        foreach ($n in $ask) {
            # Only Windows devices answer WMI. A name that is not in the results is asked anyway.
            if ($m -and $m.nameIdx.ContainsKey($n)) {
                $dv = $m.devs[[int]$m.nameIdx[$n]]
                if ($dv['pl'] -and [string]$dv['pl'] -ne 'Windows') { [void]$rows.Add(@{ n = $n; status = 'skip'; why = 'Only Windows devices can be checked live.'; ip = ''; ms = 0; os = ''; c = @(); fail = 0 }); continue }
            }
            if ($health) { [void]$jobs.Add(@{ n = $n; args = @($n, [Math]::Max(5, [int]($limit / 3))) }) }
            else { [void]$jobs.Add(@{ n = $n; args = @($n, [object[]]$checks, 20) }) }
        }
        $probe = if ($health) { $script:VdHealthProbe.ToString() } else { $script:VdCheckProbe.ToString() }
        $res = Invoke-VdProbePool -Jobs $jobs -Script $probe -Threads $threads -LimitSec $limit -StopPath $script:VdCheckStopPath -Functions @('Get-VdWmiError') `
            -OnDone { param($j, $facts, $hang) & $keep ([string]$j.n) $facts $hang } -OnTick { Save-State }
        $stopped = [bool]$res.stopped; $given = [int]$res.given
    }
    if ($flags.hung) { Save-VdCheckHung $hung }
    $state.state = if ($stopped) { 'stopped' } else { 'done' }
    $state.finished = Get-VdIsoNow
    Save-State
    $by = @{}; foreach ($r in $rows) { $by[$r.status] = 1 + [int]$by[$r.status] }
    $failed = @($rows | Where-Object { $_.fail -gt 0 }).Count
    Write-VdLog "Custom checks $($state.state): $($rows.Count) of $($names.Count) devices. Answered $([int]$by['ok']), offline $([int]$by['offline']), not in DNS $([int]$by['notfound']), no access $([int]$by['noaccess']), WMI blocked $([int]$by['nowmi']), error $([int]$by['error']), not asked because they hung before $([int]$by['hung']). Devices that failed a check: $failed. Devices given up after $limit seconds: $given."
} catch {
    $state.state = 'failed'; $state.error = $_.Exception.Message; $state.finished = Get-VdIsoNow
    try { Save-State } catch { }
    Write-VdLog "Custom checks failed: $($_.Exception.Message)" 'ERROR'
} finally {
    foreach ($f in $script:VdCheckJobPath, $script:VdCheckStopPath) { try { if (Test-Path $f) { Remove-Item $f -Force } } catch { } }
}
# A thread that hangs inside Windows can also hold up a normal exit. Everything is saved, so end at once.
if ($given) { [Diagnostics.Process]::GetCurrentProcess().Kill() }
[Environment]::Exit(0)
