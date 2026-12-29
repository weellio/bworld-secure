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
. (Join-Path $PSScriptRoot 'lib\LiveChecks.ps1')

$ErrorActionPreference = 'Stop'
Start-VdLog 'live' | Out-Null
$started = Get-VdIsoNow
$results = New-Object System.Collections.ArrayList
$state = @{ state = 'running'; pid = $PID; started = $started; finished = ''; total = 0; done = 0; title = ''; by = ''; demo = $false; error = ''; results = @() }
function Save-State { $state.results = $results.ToArray(); $state.done = $results.Count; Write-VdJsonFile $script:VdLivePath $state }

$given = 0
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

    # Devices where WMI hung in an earlier run are not asked, unless this check asks them again.
    # The list is shared with the custom checks and the WMI health test.
    $again = [bool]$job['again']
    $hung = Get-VdCheckHung
    $flags = @{ hung = $false }
    $ask = New-Object System.Collections.ArrayList
    foreach ($n in $names) {
        $h = $hung[$n.ToLowerInvariant()]
        if ($h -and -not $again) {
            $day = ([string]$h.at).Substring(0, [Math]::Min(10, ([string]$h.at).Length))
            [void]$results.Add((Compare-VdLiveDevice $m ([int]$m.nameIdx[$n]) @{ n = $n; status = 'hung'; why = "Not asked. WMI on this device did not answer on $day$(if ($h.step) { ", at: $($h.step)" }). Select 'Ask them now' above the list to ask it again."; ip = ''; ms = 0; os = ''; boot = ''; kbs = @(); apps = @() }))
            continue
        }
        [void]$ask.Add($n)
    }

    if ($m.demo) {
        foreach ($n in $ask) {
            if (Test-Path $script:VdLiveStopPath) { $stopped = $true; break }
            $i = [int]$m.nameIdx[$n]
            $df = New-VdLiveDemoFacts $m $i
            if ($df.status -eq 'ok' -and $hung.ContainsKey($n.ToLowerInvariant())) { $hung.Remove($n.ToLowerInvariant()); $flags.hung = $true }
            [void]$results.Add((Compare-VdLiveDevice $m $i $df))
            Start-Sleep -Milliseconds 12
            if (([DateTime]::UtcNow - $lastSave).TotalMilliseconds -gt 700) { Save-State; $lastSave = [DateTime]::UtcNow }
        }
    } else {
        $jobs = New-Object System.Collections.ArrayList
        foreach ($n in $ask) {
            $i = [int]$m.nameIdx[$n]
            $dv = $m.devs[$i]
            # Only Windows devices answer WMI.
            if ($dv['pl'] -and [string]$dv['pl'] -ne 'Windows') {
                [void]$results.Add((Compare-VdLiveDevice $m $i @{ n = $n; status = 'skip'; why = 'Only Windows devices can be checked live.'; ip = ''; ms = 0; os = ''; boot = ''; kbs = @(); apps = @() }))
                continue
            }
            [void]$jobs.Add(@{ n = $n; i = $i; args = @($n, [string[]]@(Get-VdLiveWanted $m $i), 20) })
        }
        # A device that hangs must not hold up the rest: after 4 minutes it is given up, and its place in the pool is filled again.
        $res = Invoke-VdProbePool -Jobs $jobs -Script $script:VdLiveProbe.ToString() -Threads $threads -LimitSec 240 -StopPath $script:VdLiveStopPath -OnTick { Save-State } -OnDone {
            param($j, $facts, $hang)
            $key = ([string]$j.n).ToLowerInvariant()
            if ($hang) {
                $facts = @{ n = $j.n; status = 'stuck'; why = 'The device did not finish answering within 4 minutes. It is left out of the next runs.'; ip = ''; ms = 240000; os = ''; boot = ''; kbs = @(); apps = @() }
                $hung[$key] = @{ n = [string]$j.n; at = (Get-VdIsoNow); step = 'Live check' }; $flags.hung = $true
            }
            elseif ($facts -and $facts.status -eq 'ok' -and $hung.ContainsKey($key)) { $hung.Remove($key); $flags.hung = $true }
            if (-not $hang -and -not $facts) { $facts = @{ n = $j.n; status = 'error'; why = 'The read failed.'; ip = ''; ms = 0; os = ''; boot = ''; kbs = @(); apps = @() } }
            [void]$results.Add((Compare-VdLiveDevice $m ([int]$j.i) $facts))
        }
        $stopped = [bool]$res.stopped; $given = [int]$res.given
    }
    if ($flags.hung) { Save-VdCheckHung $hung }
    $state.state = if ($stopped) { 'stopped' } else { 'done' }
    $state.finished = Get-VdIsoNow
    Save-State
    $notAsked = @($results | Where-Object { $_.status -eq 'hung' }).Count
    Write-VdLog "Live check: not asked because WMI hung before $notAsked, given up after 4 minutes $given."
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
}
# A thread that hangs inside Windows can also hold up a normal exit. Everything is saved, so end at once.
if ($given) { [Diagnostics.Process]::GetCurrentProcess().Kill() }
[Environment]::Exit(0)
