# Alerts: what changed between runs, kept as a list, and sent on to a SIEM when that is switched on.
# Dot-source after Common.ps1. Windows PowerShell 5.1 compatible.
# data\events.json (demo: events-demo.json)             = list of alerts, newest first
# data\events-state.json (demo: events-state-demo.json) = what the last run saw, to compare with

$script:VdSevRank = @{ Info = 0; Low = 1; Medium = 2; High = 3; Critical = 4 }

function Get-VdEventsPath([bool]$Demo) { return (Join-Path $script:VdData $(if ($Demo) { 'events-demo.json' } else { 'events.json' })) }
function Get-VdEvents([bool]$Demo) {
    $l = Read-VdJsonFile (Get-VdEventsPath $Demo)
    if (-not $l) { return @() }
    return @($l)
}

function New-VdEvent([string]$Kind, [string]$Sev, [string]$Title, [hashtable]$More, [string]$At) {
    $e = @{ id = [guid]::NewGuid().ToString('N').Substring(0, 12); at = $(if ($At) { $At } else { Get-VdIsoNow }); kind = $Kind; sev = $Sev; title = $Title }
    if ($More) { foreach ($k in $More.Keys) { if ($null -ne $More[$k] -and "$($More[$k])" -ne '') { $e[$k] = $More[$k] } } }
    return $e
}

# Watched devices: name patterns with * and ?, separated by commas or new lines.
function ConvertTo-VdWatchPatterns([string]$Text) {
    $out = New-Object System.Collections.ArrayList
    foreach ($p in ([string]$Text -split '[,;\r\n]+')) {
        $p = $p.Trim()
        if ($p -and $p -match '^[A-Za-z0-9*?._-]{1,64}$' -and $out.Count -lt 50) { [void]$out.Add($p) }
    }
    return $out.ToArray()
}
function Test-VdWatchText([string]$Text) {
    foreach ($p in ([string]$Text -split '[,;\r\n]+')) {
        $p = $p.Trim()
        if ($p -and $p -notmatch '^[A-Za-z0-9*?._-]{1,64}$') { return "Watched devices: '$p' is not a name pattern. Use letters, numbers, . _ - and the wildcards * and ?." }
    }
    if (@(ConvertTo-VdWatchPatterns $Text).Count -ge 50 -and @(([string]$Text -split '[,;\r\n]+') | Where-Object { $_.Trim() }).Count -gt 50) { return 'Watched devices: use 50 patterns at most.' }
    return $null
}
function Test-VdWatched([string]$Name, $Patterns) {
    foreach ($p in @($Patterns)) { if ($Name -like $p) { return $true } }
    return $false
}

function Save-VdEvents($List, [bool]$Demo, [int]$KeepDays) {
    if ($KeepDays -lt 1) { $KeepDays = 90 }
    $cut = (Get-Date).ToUniversalTime().AddDays(-$KeepDays).ToString('yyyy-MM-ddTHH:mm:ssZ')
    $keep = @(@($List) | Where-Object { $_ -and [string]$_['at'] -ge $cut } | Sort-Object { [string]$_['at'] } -Descending | Select-Object -First 5000)
    Write-VdJsonFile (Get-VdEventsPath $Demo) $keep
}

# Compares this run with the last one and returns the new alerts. Also saves them.
# $WatchKev = @{ device name = @(known exploited CVEs on it) } for watched devices only.
# $Due = @{ cve = 1 } for CVEs past their due date.
function Update-VdEvents($Vout, $Sum, [hashtable]$FleetCves, [hashtable]$FleetKev, [scriptblock]$CountFn, [hashtable]$WatchKev, [hashtable]$Due, [string[]]$BadSources, $Cfg, [bool]$Demo) {
    $statePath = Join-Path $script:VdData $(if ($Demo) { 'events-state-demo.json' } else { 'events-state.json' })
    $prev = Read-VdJsonFile $statePath
    $new = New-Object System.Collections.ArrayList
    $epssMin = [int]$Cfg.Alerts.EpssPct / 100.0
    $title = { param($cve) $t = [string]$Vout[$cve].t; if ($t.Length -gt 140) { $t = $t.Substring(0, 137) + '...' }; if ($t) { "$cve, $t" } else { $cve } }

    if (-not $prev -or -not $prev['cves']) {
        if ($Demo) { foreach ($e in (New-VdDemoEvents $Vout $Sum $FleetCves $FleetKev $CountFn $WatchKev)) { [void]$new.Add($e) } }
        else { [void]$new.Add((New-VdEvent 'start' 'Info' 'Alerts start with this run. The next run reports what changed.' $null)) }
    } else {
        $pc = $prev['cves']
        $other = 0
        foreach ($cve in $FleetCves.Keys) {
            $v = $Vout[$cve]; if (-not $v) { continue }
            $isKev = $FleetKev.ContainsKey($cve)
            if (-not $pc.ContainsKey($cve)) {
                $n = (& $CountFn $cve)
                if ($isKev) { [void]$new.Add((New-VdEvent 'kev-new' 'Critical' ('New known exploited vulnerability: ' + (& $title $cve)) @{ cve = $cve; n = $n })) }
                elseif ([string]$v.sev -eq 'Critical') { [void]$new.Add((New-VdEvent 'cve-new' 'High' ('New critical vulnerability: ' + (& $title $cve)) @{ cve = $cve; n = $n })) }
                elseif ($epssMin -gt 0 -and $null -ne $v.epss -and [double]$v.epss -ge $epssMin) { [void]$new.Add((New-VdEvent 'cve-new' 'High' ('New vulnerability that is likely to be exploited: ' + (& $title $cve)) @{ cve = $cve; n = $n })) }
                else { $other++ }
            } elseif ($isKev -and [int]$pc[$cve] -eq 0) {
                [void]$new.Add((New-VdEvent 'kev-added' 'Critical' ('Now known exploited: ' + (& $title $cve)) @{ cve = $cve; n = (& $CountFn $cve) }))
            }
        }
        if ($other) { [void]$new.Add((New-VdEvent 'cve-new' 'Low' "$other other new vulnerabilit$(if ($other -eq 1) { 'y' } else { 'ies' }) on your devices" @{ n = $other })) }
        $fixed = 0
        foreach ($cve in $pc.Keys) {
            if ($FleetCves.ContainsKey($cve)) { continue }
            if ([int]$pc[$cve] -eq 1) { [void]$new.Add((New-VdEvent 'cve-fixed' 'Info' "Known exploited vulnerability fixed on every device: $cve" @{ cve = $cve })) } else { $fixed++ }
        }
        if ($fixed) { [void]$new.Add((New-VdEvent 'cve-fixed' 'Info' "$fixed other vulnerabilit$(if ($fixed -eq 1) { 'y' } else { 'ies' }) fixed on every device" @{ n = $fixed })) }

        $spike = [int]$Cfg.Alerts.SpikeDevices
        if ($spike -gt 0 -and $null -ne $prev['kevDevices']) {
            $d = [int]$Sum.kevDevices - [int]$prev['kevDevices']
            if ($d -ge $spike) { [void]$new.Add((New-VdEvent 'spike' 'High' "Devices with a known exploited vulnerability rose by $d, from $([int]$prev['kevDevices']) to $([int]$Sum.kevDevices)" @{ n = $d })) }
        }

        $pw = $prev['watch']
        foreach ($dev in $WatchKev.Keys) {
            $now = @($WatchKev[$dev])
            if (-not $pw -or -not $pw.ContainsKey($dev)) {
                if ($now.Count) { [void]$new.Add((New-VdEvent 'watch' 'High' "Watched device $dev has $($now.Count) known exploited vulnerabilit$(if ($now.Count -eq 1) { 'y' } else { 'ies' })" @{ dev = $dev; n = $now.Count })) }
                continue
            }
            $had = @{}; foreach ($c in @($pw[$dev])) { $had[[string]$c] = 1 }
            $add = @($now | Where-Object { -not $had.ContainsKey([string]$_) })
            if ($add.Count -eq 1) { [void]$new.Add((New-VdEvent 'watch' 'Critical' "Watched device $dev has a new known exploited vulnerability: $($add[0])" @{ dev = $dev; cve = [string]$add[0]; n = 1 })) }
            elseif ($add.Count -gt 1) { [void]$new.Add((New-VdEvent 'watch' 'Critical' "Watched device $dev has $($add.Count) new known exploited vulnerabilities: $((@($add | Select-Object -First 5) -join ', '))$(if ($add.Count -gt 5) { ' and more' })" @{ dev = $dev; n = $add.Count })) }
        }

        if ($prev['due']) {
            $late = 0
            foreach ($cve in $Due.Keys) {
                if ($prev['due'].ContainsKey($cve)) { continue }
                if ($FleetKev.ContainsKey($cve)) { [void]$new.Add((New-VdEvent 'past-due' 'High' ('Known exploited vulnerability is past its due date: ' + (& $title $cve)) @{ cve = $cve; n = (& $CountFn $cve) })) } else { $late++ }
            }
            if ($late) { [void]$new.Add((New-VdEvent 'past-due' 'Medium' "$late other vulnerabilit$(if ($late -eq 1) { 'y' } else { 'ies' }) passed the due date" @{ n = $late })) }
        }
    }
    foreach ($b in @($BadSources)) { if ($b) { [void]$new.Add((New-VdEvent 'source' 'High' $b $null)) } }

    $cves = @{}; foreach ($cve in $FleetCves.Keys) { $cves[$cve] = $(if ($FleetKev.ContainsKey($cve)) { 1 } else { 0 }) }
    $watch = @{}; foreach ($dev in $WatchKev.Keys) { $watch[$dev] = @($WatchKev[$dev]) }
    Write-VdJsonFile $statePath @{ cves = $cves; kevDevices = [int]$Sum.kevDevices; watch = $watch; due = $Due; at = (Get-VdIsoNow) }

    $all = New-Object System.Collections.ArrayList
    foreach ($e in $new) { [void]$all.Add($e) }
    foreach ($e in (Get-VdEvents $Demo)) { [void]$all.Add($e) }
    Save-VdEvents $all $Demo ([int]$Cfg.Alerts.KeepDays)
    return , $new.ToArray()
}

# One alert outside a normal run end, for example a failed run.
function Add-VdEvent([string]$Kind, [string]$Sev, [string]$Title, [bool]$Demo, [int]$KeepDays) {
    $e = New-VdEvent $Kind $Sev $Title $null
    $all = New-Object System.Collections.ArrayList
    [void]$all.Add($e)
    foreach ($x in (Get-VdEvents $Demo)) { [void]$all.Add($x) }
    Save-VdEvents $all $Demo $KeepDays
    return $e
}

# Several alerts at once, from another part of the run.
function Add-VdEvents($Events, [bool]$Demo, [int]$KeepDays) {
    if (-not @($Events).Count) { return }
    $all = New-Object System.Collections.ArrayList
    foreach ($e in @($Events)) { [void]$all.Add($e) }
    foreach ($x in (Get-VdEvents $Demo)) { [void]$all.Add($x) }
    Save-VdEvents $all $Demo $KeepDays
}

# Marks alerts as handled, or not handled. $Ids = alert ids.
function Set-VdEventAck([string[]]$Ids, [bool]$Ack, [bool]$Demo, [int]$KeepDays) {
    $want = @{}; foreach ($i in @($Ids)) { if ($i -match '^[0-9a-f]{12}$') { $want[$i] = 1 } }
    $list = @(Get-VdEvents $Demo); $n = 0
    $who = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    foreach ($e in $list) {
        if (-not $want.ContainsKey([string]$e['id'])) { continue }
        if ($Ack -and -not $e['ack']) { $e['ack'] = $true; $e['ackBy'] = $who; $e['ackAt'] = (Get-VdIsoNow); $n++ }
        elseif (-not $Ack -and $e['ack']) { $e.Remove('ack'); $e.Remove('ackBy'); $e.Remove('ackAt'); $n++ }
    }
    if ($n) { Save-VdEvents $list $Demo $KeepDays }
    return $n
}

# Sample alerts for the first demo run, so the Alerts page is not empty.
function New-VdDemoEvents($Vout, $Sum, [hashtable]$FleetCves, [hashtable]$FleetKev, [scriptblock]$CountFn, [hashtable]$WatchKev) {
    $out = New-Object System.Collections.ArrayList
    $ago = { param([double]$h) (Get-Date).ToUniversalTime().AddHours(-$h).ToString('yyyy-MM-ddTHH:mm:ssZ') }
    $t = { param($cve) $s = [string]$Vout[$cve].t; if ($s.Length -gt 140) { $s = $s.Substring(0, 137) + '...' }; if ($s) { "$cve, $s" } else { $cve } }
    $kevs = @($FleetKev.Keys | Where-Object { $Vout[$_] } | Sort-Object -Descending | Select-Object -First 4)
    $crit = @($FleetCves.Keys | Where-Object { -not $FleetKev.ContainsKey($_) -and $Vout[$_] -and [string]$Vout[$_].sev -eq 'Critical' } | Sort-Object -Descending | Select-Object -First 3)
    $h = 1
    foreach ($cve in ($kevs | Select-Object -First 2)) { [void]$out.Add((New-VdEvent 'kev-new' 'Critical' ('New known exploited vulnerability: ' + (& $t $cve)) @{ cve = $cve; n = (& $CountFn $cve) } (& $ago $h))); $h += 2 }
    foreach ($dev in (@($WatchKev.Keys | Sort-Object) | Select-Object -First 2)) {
        $n = @($WatchKev[$dev]).Count
        if ($n) { [void]$out.Add((New-VdEvent 'watch' 'High' "Watched device $dev has $n known exploited vulnerabilit$(if ($n -eq 1) { 'y' } else { 'ies' })" @{ dev = $dev; n = $n } (& $ago 3))) }
    }
    foreach ($cve in $crit) { [void]$out.Add((New-VdEvent 'cve-new' 'High' ('New critical vulnerability: ' + (& $t $cve)) @{ cve = $cve; n = (& $CountFn $cve) } (& $ago (26 + $h)))); $h += 5 }
    [void]$out.Add((New-VdEvent 'cve-new' 'Low' '37 other new vulnerabilities on your devices' @{ n = 37 } (& $ago 27)))
    $kd = [int]$Sum.kevDevices; $up = [Math]::Max(3, [int]($kd * 0.06))
    [void]$out.Add((New-VdEvent 'spike' 'High' "Devices with a known exploited vulnerability rose by $up, from $([Math]::Max(0, $kd - $up)) to $kd" @{ n = $up } (& $ago 27)))
    if ($kevs.Count -ge 3) { [void]$out.Add((New-VdEvent 'kev-added' 'Critical' ('Now known exploited: ' + (& $t $kevs[2])) @{ cve = $kevs[2]; n = (& $CountFn $kevs[2]) } (& $ago 50))) }
    if ($kevs.Count -ge 4) { [void]$out.Add((New-VdEvent 'past-due' 'High' ('Known exploited vulnerability is past its due date: ' + (& $t $kevs[3])) @{ cve = $kevs[3]; n = (& $CountFn $kevs[3]) } (& $ago 74))) }
    [void]$out.Add((New-VdEvent 'past-due' 'Medium' '14 other vulnerabilities passed the due date' @{ n = 14 } (& $ago 74)))
    [void]$out.Add((New-VdEvent 'cve-fixed' 'Info' '58 other vulnerabilities fixed on every device' @{ n = 58 } (& $ago 98)))
    [void]$out.Add((New-VdEvent 'source' 'High' 'Intune was not read: the sign-in to Microsoft Graph timed out.' $null (& $ago 146)))
    return , $out.ToArray()
}

# ---------------------------------------------------------------- send alerts to a SIEM (syslog)
function ConvertTo-VdCefText([string]$S, [bool]$Extension) {
    $S = ($S -replace '[\r\n]+', ' ') -replace '\\', '\\'
    if ($Extension) { return ($S -replace '=', '\=') }
    return ($S -replace '\|', '\|')
}
# One syslog line (RFC 3164 header) for one alert. Format = CEF or JSON.
function ConvertTo-VdSyslogLine($E, [string]$Format) {
    $sev = [string]$E['sev']
    $pri = 16 * 8 + $(switch ($sev) { 'Critical' { 2 } 'High' { 3 } 'Medium' { 4 } 'Low' { 5 } default { 6 } })
    $inv = [Globalization.CultureInfo]::InvariantCulture
    $when = [datetime]::UtcNow
    try { $when = [datetime]::Parse([string]$E['at'], $inv, [Globalization.DateTimeStyles]::AdjustToUniversal) } catch { }
    $local = $when.ToLocalTime()
    $head = '<{0}>{1} {2,2} {3} {4}' -f $pri, $local.ToString('MMM', $inv), $local.Day, $local.ToString('HH:mm:ss', $inv), $env:COMPUTERNAME
    if ($Format -eq 'JSON') {
        $o = [ordered]@{ id = [string]$E['id']; time = [string]$E['at']; kind = [string]$E['kind']; severity = $sev; title = [string]$E['title'] }
        if ($E['cve']) { $o['cve'] = [string]$E['cve'] }
        if ($E['dev']) { $o['device'] = [string]$E['dev'] }
        if ($null -ne $E['n']) { $o['count'] = [int]$E['n'] }
        return "$head BworldSecure: $(ConvertTo-VdJson $o)"
    }
    $num = $(switch ($sev) { 'Critical' { 10 } 'High' { 8 } 'Medium' { 5 } 'Low' { 3 } default { 1 } })
    $ms = [long]($when - [datetime]'1970-01-01').TotalMilliseconds
    $ext = "rt=$ms externalId=$(ConvertTo-VdCefText ([string]$E['id']) $true)"
    if ($E['cve']) { $ext += " cs1Label=CVE cs1=$(ConvertTo-VdCefText ([string]$E['cve']) $true)" }
    if ($E['dev']) { $ext += " dhost=$(ConvertTo-VdCefText ([string]$E['dev']) $true)" }
    if ($null -ne $E['n']) { $ext += " cnt=$([int]$E['n'])" }
    $ext += " msg=$(ConvertTo-VdCefText ([string]$E['title']) $true)"
    return "$head CEF:0|Bworld|Bworld Secure|$($script:VdVersion)|$(ConvertTo-VdCefText ([string]$E['kind']) $false)|$(ConvertTo-VdCefText ([string]$E['title']) $false)|$num|$ext"
}

function Send-VdSyslog($Cfg, [string[]]$Lines) {
    $server = ([string]$Cfg.Siem.Server).Trim(); $port = [int]$Cfg.Siem.Port
    if (-not $server) { throw 'Fill in the SIEM server.' }
    $enc = New-Object Text.UTF8Encoding($false)
    if ([string]$Cfg.Siem.Protocol -eq 'TCP') {
        $tcp = New-Object System.Net.Sockets.TcpClient
        try {
            $ar = $tcp.BeginConnect($server, $port, $null, $null)
            if (-not $ar.AsyncWaitHandle.WaitOne(8000)) { throw "No answer from $server on TCP port $port in 8 seconds." }
            $tcp.EndConnect($ar)
            $st = $tcp.GetStream(); $st.WriteTimeout = 8000
            foreach ($l in $Lines) { $b = $enc.GetBytes($l + "`n"); $st.Write($b, 0, $b.Length) }
            $st.Flush()
        } finally { $tcp.Close() }
    } else {
        $udp = New-Object System.Net.Sockets.UdpClient
        try { foreach ($l in $Lines) { $b = $enc.GetBytes($l); if ($b.Length -gt 1400) { $b = $b[0..1399] }; [void]$udp.Send($b, $b.Length, $server, $port) } }
        finally { $udp.Close() }
    }
}

# Appends alerts to data\alerts.jsonl, one JSON object per line, for a SIEM agent that reads files.
function Write-VdAlertFile($Events) {
    $path = Join-Path $script:VdData 'alerts.jsonl'
    if ((Test-Path $path) -and (Get-Item $path).Length -gt 5MB) {
        $old = "$path.1"
        if (Test-Path $old) { Remove-Item $old -Force }
        Move-Item $path $old -Force
    }
    $sb = New-Object Text.StringBuilder
    foreach ($e in @($Events)) {
        $o = [ordered]@{ id = [string]$e['id']; time = [string]$e['at']; kind = [string]$e['kind']; severity = [string]$e['sev']; title = [string]$e['title'] }
        if ($e['cve']) { $o['cve'] = [string]$e['cve'] }
        if ($e['dev']) { $o['device'] = [string]$e['dev'] }
        if ($null -ne $e['n']) { $o['count'] = [int]$e['n'] }
        [void]$sb.Append((ConvertTo-VdJson $o)).Append("`r`n")
    }
    [IO.File]::AppendAllText($path, $sb.ToString(), (New-Object Text.UTF8Encoding($false)))
    return $path
}

# Sends the new alerts of a run on. Returns one line for the run log.
function Send-VdSiemEvents($Cfg, $Events) {
    $min = [int]$script:VdSevRank[[string]$Cfg.Siem.MinSeverity]
    $pick = @(@($Events) | Where-Object { [int]$script:VdSevRank[[string]$_['sev']] -ge $min })
    if (-not $pick.Count) { return 'no alert at or above the lowest severity to send' }
    $done = @()
    if ($Cfg.Siem.WriteFile) { [void](Write-VdAlertFile $pick); $done += "$($pick.Count) written to data\alerts.jsonl" }
    if ($Cfg.Siem.Enabled) {
        $lines = @($pick | Sort-Object { [string]$_['at'] } | ForEach-Object { ConvertTo-VdSyslogLine $_ ([string]$Cfg.Siem.Format) })
        Send-VdSyslog $Cfg $lines
        $done += "$($lines.Count) sent to $(([string]$Cfg.Siem.Server).Trim()) port $([int]$Cfg.Siem.Port) ($($Cfg.Siem.Protocol), $($Cfg.Siem.Format))"
    }
    return ($done -join '; ')
}

function Send-VdSiemTest($Cfg) {
    if (-not $Cfg.Siem.Enabled -and -not $Cfg.Siem.WriteFile) { throw 'Switch on Send alerts by syslog or Write alerts to a file first.' }
    $e = New-VdEvent 'test' 'Low' 'Test alert from Bworld Secure. No action needed.' $null
    $done = @()
    if ($Cfg.Siem.WriteFile) { $done += "Written to $(Write-VdAlertFile @($e))." }
    if ($Cfg.Siem.Enabled) {
        Send-VdSyslog $Cfg @((ConvertTo-VdSyslogLine $e ([string]$Cfg.Siem.Format)))
        $done += "Sent to $(([string]$Cfg.Siem.Server).Trim()) port $([int]$Cfg.Siem.Port) by $($Cfg.Siem.Protocol). $(if ([string]$Cfg.Siem.Protocol -eq 'UDP') { 'UDP gives no answer, so search your SIEM for the test alert.' } else { 'The SIEM accepted the connection.' })"
    }
    return ($done -join ' ')
}
