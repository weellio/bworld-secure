# Tracking between runs: how long each CVE has been open, accepted risks, data checks and the daily email.
# Dot-source after Common.ps1. Windows PowerShell 5.1 compatible.

# ---------------------------------------------------------------- age: open since, closed, days to fix
# data\age.json (demo: age-demo.json) = @{ start; open = @{ cve = date }; closed = @{ cve = @(first, closed) }; info = @{ cve = @(severity, CISA due date, title) } }
# A CVE seen on the first run counts from its publish date, because it was already there.
# A CVE seen later counts from the run that first found it.
function Update-VdAge([hashtable]$FleetCves, [hashtable]$Published, [bool]$Demo, [hashtable]$Info) {
    $path = Join-Path $script:VdData $(if ($Demo) { 'age-demo.json' } else { 'age.json' })
    $today = (Get-Date).ToString('yyyy-MM-dd')
    $st = Read-VdJsonFile $path
    $first = -not $st
    if ($first) { $st = @{ start = $today; open = @{}; closed = @{} } }
    $open = $st['open']; $closed = $st['closed']
    if (-not $open) { $open = @{} }; if (-not $closed) { $closed = @{} }
    foreach ($cve in $FleetCves.Keys) {
        if ($open.ContainsKey($cve)) { continue }
        $since = $today
        if ($first) { $p = [string]$Published[$cve]; if ($p -match '^\d{4}-\d{2}-\d{2}') { $p = $p.Substring(0, 10); if ($p -lt $today) { $since = $p } } }
        $open[$cve] = $since
        if ($closed.ContainsKey($cve)) { $closed.Remove($cve) }
    }
    foreach ($cve in @($open.Keys)) {
        if ($FleetCves.ContainsKey($cve)) { continue }
        $closed[$cve] = @([string]$open[$cve], $today)
        $open.Remove($cve)
    }
    $cut = (Get-Date).AddDays(-365).ToString('yyyy-MM-dd')
    foreach ($cve in @($closed.Keys)) { if ([string]$closed[$cve][1] -lt $cut) { $closed.Remove($cve) } }
    $st['open'] = $open; $st['closed'] = $closed
    # What each CVE was. A fixed CVE leaves the results, so the evidence export reads its severity and title from here.
    $inf = $st['info']; if (-not $inf) { $inf = @{} }
    if ($Info) { foreach ($cve in $FleetCves.Keys) { if ($Info.ContainsKey($cve)) { $inf[$cve] = $Info[$cve] } } }
    foreach ($cve in @($inf.Keys)) { if (-not $open.ContainsKey($cve) -and -not $closed.ContainsKey($cve)) { $inf.Remove($cve) } }
    $st['info'] = $inf
    Write-VdJsonFile $path $st

    # Average days from first found to fixed, for CVEs closed in the last 90 days.
    $c90 = (Get-Date).AddDays(-90).ToString('yyyy-MM-dd'); $n = 0; $sum = 0
    foreach ($cve in $closed.Keys) {
        $f = [string]$closed[$cve][0]; $c = [string]$closed[$cve][1]
        if ($c -lt $c90 -or $f -lt [string]$st['start']) { continue }
        try { $sum += ([datetime]::ParseExact($c, 'yyyy-MM-dd', $null) - [datetime]::ParseExact($f, 'yyyy-MM-dd', $null)).TotalDays; $n++ } catch { }
    }
    # CVEs fixed in the last 30 days, for the "what changed" box: @(cve, first found, fixed).
    $c30 = (Get-Date).AddDays(-30).ToString('yyyy-MM-dd'); $fixed = New-Object System.Collections.ArrayList
    foreach ($cve in $closed.Keys) { if ([string]$closed[$cve][1] -ge $c30) { [void]$fixed.Add(@([string]$cve, [string]$closed[$cve][0], [string]$closed[$cve][1])) } }
    return @{ open = $open; start = [string]$st['start']; closed90 = $n; mttr = $(if ($n) { [Math]::Round($sum / $n, 1) } else { $null }); fixed = $fixed.ToArray() }
}

# ---------------------------------------------------------------- accepted risks
# data\accepted.json = list of @{ id; kind = 'cve' | 'device'; key; reason; by; created; until }
$script:VdAcceptedPath = Join-Path $script:VdData 'accepted.json'
function Get-VdAccepted {
    $l = Read-VdJsonFile $script:VdAcceptedPath
    if (-not $l) { return @() }
    return @($l)
}
function Save-VdAccepted($List) { Write-VdJsonFile $script:VdAcceptedPath @($List) }

# data\accepted-log.json = every change to the accepted risks: @{ at; action = 'add' | 'date' | 'remove'; kind; key; until; from; by; reason }
$script:VdAcceptedLogPath = Join-Path $script:VdData 'accepted-log.json'
function Get-VdAcceptedLog {
    $l = Read-VdJsonFile $script:VdAcceptedLogPath
    if (-not $l) { return @() }
    return @($l)
}
function Add-VdAcceptedLog([string]$Action, $Item, [string]$By, [string]$From) {
    $list = New-Object System.Collections.ArrayList
    foreach ($x in Get-VdAcceptedLog) { [void]$list.Add($x) }
    [void]$list.Add(@{ at = (Get-Date).ToString('yyyy-MM-dd HH:mm'); action = $Action; kind = [string]$Item['kind']; key = [string]$Item['key']
            until = [string]$Item['until']; from = $From; by = $By; reason = [string]$Item['reason'] })
    while ($list.Count -gt 2000) { $list.RemoveAt(0) }
    Write-VdJsonFile $script:VdAcceptedLogPath @($list)
}
function Get-VdRunAccount { return [Security.Principal.WindowsIdentity]::GetCurrent().Name }
function Test-VdAcceptedUntil([string]$Until) {
    $u = [datetime]::MinValue
    if (-not [datetime]::TryParseExact($Until, 'yyyy-MM-dd', $null, 'None', [ref]$u)) { throw 'Pick an end date.' }
    $days = ($u - (Get-Date).Date).TotalDays
    if ($days -lt 1 -or $days -gt 366) { throw 'The end date must be between tomorrow and one year from today.' }
}

function Add-VdAccepted([string]$Kind, [string]$Key, [string]$Reason, [string]$Until, [string]$By) {
    if ($Kind -notin 'cve', 'device') { throw 'Pick a CVE or a device.' }
    $Key = $Key.Trim(); $Reason = $Reason.Trim()
    if ($Kind -eq 'cve') { $Key = $Key.ToUpperInvariant() }
    if ($Kind -eq 'cve' -and $Key -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{2,40}$') { throw 'That is not a CVE ID.' }
    if ($Kind -eq 'device' -and ($Key.Length -lt 1 -or $Key.Length -gt 100)) { throw 'That is not a device name.' }
    if ($Reason.Length -lt 5) { throw 'Write a reason of at least 5 characters.' }
    if ($Reason.Length -gt 500) { $Reason = $Reason.Substring(0, 500) }
    Test-VdAcceptedUntil $Until
    if (-not $By) { $By = Get-VdRunAccount }
    $list = New-Object System.Collections.ArrayList
    foreach ($a in Get-VdAccepted) { if (-not ($a['kind'] -eq $Kind -and ([string]$a['key']).ToLowerInvariant() -eq $Key.ToLowerInvariant())) { [void]$list.Add($a) } }
    $item = @{ id = [guid]::NewGuid().ToString('N').Substring(0, 12); kind = $Kind; key = $Key; reason = $Reason
        by = $By; created = (Get-Date).ToString('yyyy-MM-dd'); until = $Until }
    [void]$list.Add($item)
    Save-VdAccepted $list
    Add-VdAcceptedLog 'add' $item $By ''
    Write-VdLog "Accepted risk added: $Kind $Key until $Until by $($item.by)"
    return $item
}
function Remove-VdAccepted([string]$Id, [string]$By) {
    $list = @(Get-VdAccepted)
    $keep = @($list | Where-Object { $_['id'] -ne $Id })
    if ($keep.Count -eq $list.Count) { throw 'That accepted risk was not found.' }
    if (-not $By) { $By = Get-VdRunAccount }
    $gone = @($list | Where-Object { $_['id'] -eq $Id })[0]
    Save-VdAccepted $keep
    Add-VdAcceptedLog 'remove' $gone $By ''
    Write-VdLog "Accepted risk removed: $($gone['kind']) $($gone['key']) by $By"
}
# A new end date for an accepted risk. The old date, the new date and the person go in the log.
function Set-VdAcceptedUntil([string]$Id, [string]$Until, [string]$By) {
    Test-VdAcceptedUntil $Until
    $list = @(Get-VdAccepted); $hit = $null
    foreach ($a in $list) { if ($a['id'] -eq $Id) { $hit = $a } }
    if (-not $hit) { throw 'That accepted risk was not found.' }
    $from = [string]$hit['until']
    if ($from -eq $Until) { throw 'That is the end date it has now.' }
    if (-not $By) { $By = Get-VdRunAccount }
    $hit['until'] = $Until; $hit['changed'] = (Get-Date).ToString('yyyy-MM-dd'); $hit['changedBy'] = $By
    Save-VdAccepted $list
    Add-VdAcceptedLog 'date' $hit $By $from
    Write-VdLog "Accepted risk end date changed: $($hit['kind']) $($hit['key']) from $from to $Until by $By"
    return $hit
}

# ---------------------------------------------------------------- evidence for one month
# What was found, what was fixed and which risks were accepted in one month. Read from the files above; nothing is asked again.
function Get-VdEvidence([string]$Month, [bool]$Demo) {
    if ($Month -notmatch '^\d{4}-(0[1-9]|1[0-2])$') { throw 'Pick a month.' }
    $from = "$Month-01"
    $to = ([datetime]::ParseExact($from, 'yyyy-MM-dd', $null)).AddMonths(1).AddDays(-1).ToString('yyyy-MM-dd')
    $st = Read-VdJsonFile (Join-Path $script:VdData $(if ($Demo) { 'age-demo.json' } else { 'age.json' }))
    $fixed = New-Object System.Collections.ArrayList; $found = New-Object System.Collections.ArrayList; $openEnd = 0; $start = ''
    if ($st) {
        $start = [string]$st['start']
        $inf = $st['info']; if (-not $inf) { $inf = @{} }
        $row = {
            param($cve, $first, $done)
            $i = @($inf[$cve])
            return @{ id = [string]$cve; first = $first; fixed = $done; sev = $(if ($i.Count -gt 0) { [string]$i[0] } else { '' })
                kevDue = $(if ($i.Count -gt 1) { [string]$i[1] } else { '' }); t = $(if ($i.Count -gt 2) { [string]$i[2] } else { '' }) }
        }
        $closed = $st['closed']; if (-not $closed) { $closed = @{} }
        $open = $st['open']; if (-not $open) { $open = @{} }
        foreach ($cve in $closed.Keys) {
            $f = [string]$closed[$cve][0]; $c = [string]$closed[$cve][1]
            if ($c -ge $from -and $c -le $to) { [void]$fixed.Add((& $row $cve $f $c)) }
            if ($f -ge $from -and $f -le $to) { [void]$found.Add((& $row $cve $f $c)) }
            if ($f -le $to -and $c -gt $to) { $openEnd++ }
        }
        foreach ($cve in $open.Keys) {
            $f = [string]$open[$cve]
            if ($f -ge $from -and $f -le $to) { [void]$found.Add((& $row $cve $f '')) }
            if ($f -le $to) { $openEnd++ }
        }
    }
    $log = @(Get-VdAcceptedLog | Where-Object { $d = ([string]$_['at']); $d.Length -ge 10 -and $d.Substring(0, 10) -ge $from -and $d.Substring(0, 10) -le $to })
    return @{ ok = $true; month = $Month; from = $from; to = $to; start = $start; openAtEnd = $openEnd
        fixed = $fixed.ToArray(); found = $found.ToArray(); log = $log; accepted = @(Get-VdAccepted) }
}
# The accepted-risk changes for one CVE or one device.
function Get-VdEvidenceFor([string]$Kind, [string]$Key) {
    $k = $Key.Trim().ToLowerInvariant()
    return @{ ok = $true; log = @(Get-VdAcceptedLog | Where-Object { $_['kind'] -eq $Kind -and ([string]$_['key']).ToLowerInvariant() -eq $k }) }
}

# ---------------------------------------------------------------- fixes you follow
# data\fixes.json = @{ last = @{ date; a = @{ key = @(devices, devices with a known exploited CVE) } }; lastDemo = the same for demo data
#   follow = list of @{ key; label; by; since; start; startKev; demo; done; pts = list of @{ d; n; k } } }
# A key names one Fix first action: 'os|Windows 11', 'osu|Windows 10' (unsupported version) or 'p|google chrome'.
$script:VdFixesPath = Join-Path $script:VdData 'fixes.json'
function Get-VdFixes {
    $f = Read-VdJsonFile $script:VdFixesPath
    if (-not $f) { $f = @{} }
    return $f
}
function Get-VdFollowed([bool]$Demo) {
    $f = Get-VdFixes
    return @(@($f['follow']) | Where-Object { $_ -and $_['key'] -and ([bool]$_['demo'] -eq $Demo) })
}
function Get-VdFixKey($G) {
    $prod = if ($G.prod) { [string]$G.prod } else { [string]$G.l }
    if ($G.k -eq 'os') { if ($G.st -eq 'unsupported') { return "osu|$prod" } else { return "os|$prod" } }
    if ($G.k -eq 'dfd' -and $prod -match '^windows') { return "os|$prod" }
    return 'p|' + $prod.ToLowerInvariant()
}
# Devices per Fix first action, as the page counts them with no filter set: devices in view, without accepted risks.
#   Groups = the software and system groups; GDevs = group id -> device indexes in view; Names = device index -> name
# Returns key -> @(devices, devices with a known exploited CVE).
function Get-VdFixCounts($Groups, [hashtable]$GDevs, $Names, [hashtable]$KevMap, [hashtable]$AccCve, [hashtable]$AccDev) {
    $all = @{}; $kevd = @{}
    foreach ($g in $Groups) {
        $devs = $GDevs[$g.id]
        if (-not $devs -or -not $devs.Count) { continue }
        $any = $false; $hk = $false
        foreach ($c in $g.c.Keys) {
            if ($AccCve -and $AccCve.ContainsKey(([string]$c).ToUpperInvariant())) { continue }
            $any = $true
            if ($KevMap -and $KevMap.ContainsKey($c)) { $hk = $true; break }
        }
        if (-not $any) { continue }
        $key = Get-VdFixKey $g
        if (-not $all.ContainsKey($key)) { $all[$key] = @{}; $kevd[$key] = @{} }
        foreach ($di in $devs) {
            if ($AccDev -and $AccDev.Count -and $AccDev.ContainsKey(([string]$Names[$di]).ToLowerInvariant())) { continue }
            $all[$key][$di] = 1
            if ($hk) { $kevd[$key][$di] = 1 }
        }
    }
    $out = @{}
    foreach ($key in $all.Keys) { if ($all[$key].Count) { $out[$key] = @([int]$all[$key].Count, [int]$kevd[$key].Count) } }
    return $out
}
# After a run: keeps the counts of this run, and adds one point to each fix you follow.
function Update-VdFixCounts([hashtable]$Counts, [bool]$Demo) {
    $f = Get-VdFixes
    $today = (Get-Date).ToString('yyyy-MM-dd')
    $f[$(if ($Demo) { 'lastDemo' } else { 'last' })] = @{ date = $today; a = $Counts }
    $list = New-Object System.Collections.ArrayList
    foreach ($x in @($f['follow'])) {
        if (-not $x -or -not $x['key']) { continue }
        if ([bool]$x['demo'] -eq $Demo) {
            $c = $Counts[[string]$x['key']]
            $n = if ($c) { [int]$c[0] } else { 0 }; $k = if ($c) { [int]$c[1] } else { 0 }
            $pts = New-Object System.Collections.ArrayList
            foreach ($p in @($x['pts'])) { if ($p -and [string]$p['d'] -ne $today) { [void]$pts.Add($p) } }
            [void]$pts.Add(@{ d = $today; n = $n; k = $k })
            while ($pts.Count -gt 400) { $pts.RemoveAt(0) }
            $x['pts'] = $pts.ToArray()
            if ($n -eq 0) { if (-not $x['done']) { $x['done'] = $today } } elseif ($x['done']) { $x.Remove('done') }
        }
        [void]$list.Add($x)
    }
    $f['follow'] = $list.ToArray()
    Write-VdJsonFile $script:VdFixesPath $f
    return @(Get-VdFollowed $Demo)
}
function Add-VdFollowed([string]$Key, [string]$Label, [string]$By, [bool]$Demo) {
    $Key = $Key.Trim(); $Label = $Label.Trim()
    if ($Key -notmatch '^(os|osu|p)\|.{1,200}$') { throw 'Pick a fix on Fix first.' }
    if (-not $Label) { throw 'Pick a fix on Fix first.' }
    if ($Label.Length -gt 200) { $Label = $Label.Substring(0, 200) }
    $f = Get-VdFixes
    $last = $f[$(if ($Demo) { 'lastDemo' } else { 'last' })]
    if (-not $last -or -not $last['a']) { throw 'Run a collection first. The count of each fix is kept from the next run on.' }
    $c = $last['a'][$Key]
    if (-not $c) { throw 'That fix is not in the results of the last run.' }
    $mine = @(Get-VdFollowed $Demo)
    if (@($mine | Where-Object { $_['key'] -eq $Key }).Count) { throw 'You follow this fix already.' }
    if ($mine.Count -ge 50) { throw 'You follow 50 fixes. Stop following one first.' }
    if (-not $By) { $By = Get-VdRunAccount }
    $item = @{ key = $Key; label = $Label; by = $By; since = (Get-Date).ToString('yyyy-MM-dd'); start = [int]$c[0]; startKev = [int]$c[1]; demo = $Demo
        pts = @(@{ d = [string]$last['date']; n = [int]$c[0]; k = [int]$c[1] }) }
    $list = New-Object System.Collections.ArrayList
    foreach ($x in @($f['follow'])) { if ($x -and $x['key']) { [void]$list.Add($x) } }
    [void]$list.Add($item)
    $f['follow'] = $list.ToArray()
    Write-VdJsonFile $script:VdFixesPath $f
    Write-VdLog "Fix followed: $Key by $By"
    return $item
}
function Remove-VdFollowed([string]$Key, [bool]$Demo, [string]$By) {
    $f = Get-VdFixes
    $list = New-Object System.Collections.ArrayList; $hit = $false
    foreach ($x in @($f['follow'])) {
        if (-not $x -or -not $x['key']) { continue }
        if ($x['key'] -eq $Key -and [bool]$x['demo'] -eq $Demo) { $hit = $true; continue }
        [void]$list.Add($x)
    }
    if (-not $hit) { throw 'That fix was not found.' }
    if (-not $By) { $By = Get-VdRunAccount }
    $f['follow'] = $list.ToArray()
    Write-VdJsonFile $script:VdFixesPath $f
    Write-VdLog "Fix no longer followed: $Key by $By"
}

# ---------------------------------------------------------------- data checks after a run
# Numbers that usually mean a setup problem. Shown at the top of the page.
function Get-VdDataChecks($Sources, $Res, $Cfg) {
    $out = New-Object System.Collections.ArrayList
    foreach ($s in $Sources) {
        $kind = if ($s.demoOf) { $s.demoOf } else { $s.kind }
        $n = @($s.devices).Count
        if ($n -eq 0) { [void]$out.Add("$($s.name) returned no devices. Check its settings, and the permissions of the account that runs Bworld Secure."); continue }
        if ($kind -in 'sccm', 'intune' -and @($s.distinctApps).Count -eq 0) { [void]$out.Add("$($s.name) returned no installed software, so app vulnerabilities are not checked. For SCCM, check hardware inventory and the Installed software from setting.") }
    }
    $win = 0; $noUbr = 0; $staleN = 0
    $staleCut = (Get-Date).ToUniversalTime().AddDays(- [int]$Cfg.General.StaleDays).ToString('yyyy-MM-ddTHH:mm:ss')
    foreach ($d in $Res.devices) {
        if ($d.lastSeen -and ([string]$d.lastSeen -lt $staleCut)) { $staleN++; continue }
        if ($d.platform -ne 'Windows') { continue }
        $win++
        if (([string]$d.build).Split('.').Count -lt 4) { $noUbr++ }
    }
    if ($win -ge 20 -and $noUbr / $win -gt 0.3) { [void]$out.Add("$noUbr of $win Windows devices report no patch level (the last part of the build number), so their patch status is unknown. SCCM reports it in the OS Build column (v_R_System.BuildExt), which heartbeat discovery fills in. Check that heartbeat discovery is on and that these devices ran it recently.") }
    $all = @($Res.devices).Count
    if ($all -ge 20 -and $staleN / $all -gt 0.5) { [void]$out.Add("$staleN of $all devices were not seen in $($Cfg.General.StaleDays) days. Old records may need cleanup, or the stale setting may be too short.") }
    $apps = 0; foreach ($g in $Res.groups) { if ($g.k -eq 'app') { $apps++ } }
    $withApps = @($Sources | Where-Object { @($_.distinctApps).Count -gt 0 }).Count
    if ($withApps -and $apps -eq 0) { [void]$out.Add('Installed software was read, but no app matched a product in NVD. Check the NVD settings and the log of this run.') }
    return , $out.ToArray()
}

# ---------------------------------------------------------------- daily email
# Compares this run with the last one (data\digest.json) and sends a short summary by SMTP.
function Get-VdDigest($Vout, $Sum, [hashtable]$FleetCves, [scriptblock]$CountFn, [bool]$Demo) {
    $path = Join-Path $script:VdData $(if ($Demo) { 'digest-demo.json' } else { 'digest.json' })
    $prev = Read-VdJsonFile $path
    $prevCves = if ($prev -and $prev['cves']) { $prev['cves'] } else { $null }
    $newKev = New-Object System.Collections.ArrayList; $newCve = New-Object System.Collections.ArrayList; $fixed = 0
    foreach ($cve in $FleetCves.Keys) {
        if ($prevCves -and -not $prevCves.ContainsKey($cve)) {
            $v = $Vout[$cve]
            if (-not $v) { continue }
            $row = @{ id = $cve; t = [string]$v.t; sev = [string]$v.sev; n = (& $CountFn $cve) }
            if ($v.kev) { [void]$newKev.Add($row) } else { [void]$newCve.Add($row) }
        }
    }
    if ($prevCves) { foreach ($cve in $prevCves.Keys) { if (-not $FleetCves.ContainsKey($cve)) { $fixed++ } } }
    Write-VdJsonFile $path @{ cves = $FleetCves; sum = $Sum; at = (Get-VdIsoNow) }
    $sevRank = @{ Critical = 0; High = 1; Medium = 2; Low = 3; Unknown = 4 }
    return @{
        first = -not $prevCves; prevSum = $(if ($prev) { $prev['sum'] } else { $null })
        newKev = @($newKev | Sort-Object { -$_.n }); newCve = @($newCve | Sort-Object { $sevRank[$_.sev] }, { -$_.n }); fixed = $fixed
    }
}

function New-VdSmtpClient($Cfg) {
    $e = $Cfg.Email
    if (-not $e.SmtpServer) { throw 'Fill in the SMTP server first.' }
    $c = New-Object System.Net.Mail.SmtpClient([string]$e.SmtpServer, [int]$e.Port)
    $c.EnableSsl = [bool]$e.UseSsl
    $c.Timeout = 60000
    $pw = Get-VdSecret $Cfg 'Email' 'SmtpPassword'
    if ($e.SmtpUser) { $c.Credentials = New-Object System.Net.NetworkCredential([string]$e.SmtpUser, $pw) }
    else { $c.UseDefaultCredentials = $false }
    return $c
}

function Send-VdMail($Cfg, [string]$Subject, [string]$Html) {
    $e = $Cfg.Email
    $to = @(([string]$e.To).Split(',;') | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    if (-not $to.Count) { throw 'Fill in who gets the email.' }
    if (-not $e.From) { throw 'Fill in the From address.' }
    $m = New-Object System.Net.Mail.MailMessage
    $m.From = New-Object System.Net.Mail.MailAddress([string]$e.From)
    foreach ($t in $to) { $m.To.Add($t) }
    $m.Subject = $Subject
    $m.Body = $Html; $m.IsBodyHtml = $true
    $m.BodyEncoding = [Text.Encoding]::UTF8; $m.SubjectEncoding = [Text.Encoding]::UTF8
    $c = New-VdSmtpClient $Cfg
    try { $c.Send($m) } finally { $m.Dispose(); $c.Dispose() }
    return "Sent to $($to -join ', ')."
}

function ConvertTo-VdHtmlText([string]$S) { return [System.Net.WebUtility]::HtmlEncode($S) }

# A short email when a run fails, or when it finishes without one of its sources.
function New-VdProblemMail([string]$Title, [string[]]$Problems, [string[]]$LogTail, [bool]$Demo) {
    $h = { param($s) ConvertTo-VdHtmlText ([string]$s) }
    $sb = New-Object Text.StringBuilder
    [void]$sb.Append('<div style="font-family:Segoe UI,Arial,sans-serif;font-size:14px;color:#1a1a1a">')
    [void]$sb.Append("<h2 style=""font-size:18px;color:#b42318"">$(& $h $Title)</h2>")
    [void]$sb.Append("<p>Server: $(& $h $env:COMPUTERNAME). Time: $(& $h (Get-Date -Format 'yyyy-MM-dd HH:mm')).</p><ul>")
    foreach ($p in $Problems) { [void]$sb.Append("<li>$(& $h $p)</li>") }
    [void]$sb.Append('</ul><p>The page still shows the data of the last good run. Open Settings on the server to see the log and run again.</p>')
    if ($LogTail -and $LogTail.Count) { [void]$sb.Append('<p><b>End of the run log</b></p><pre style="font-size:12px;background:#f4f4f4;padding:8px">' + (& $h ($LogTail -join "`r`n")) + '</pre>') }
    [void]$sb.Append('</div>')
    return @{ subject = "Bworld Secure$(if ($Demo) { ' (demo)' }): $Title"; html = $sb.ToString() }
}
function Send-VdProblemMail($Cfg, [string]$Title, [string[]]$Problems, [bool]$Demo) {
    if (-not $Cfg -or -not $Cfg.Email.Enabled -or -not $Cfg.Email.OnFailure) { return }
    try {
        $tail = @()
        if ($script:VdLogFile -and (Test-Path $script:VdLogFile)) { $tail = @(Get-Content $script:VdLogFile -Tail 15) }
        $mail = New-VdProblemMail $Title $Problems $tail $Demo
        Write-VdLog ('Problem email: ' + (Send-VdMail $Cfg $mail.subject $mail.html))
    } catch { Write-VdLog "Problem email not sent: $($_.Exception.Message)" 'WARN' }
}

function New-VdDigestMail($Dg, $Sum, $Age, [int]$Overdue, $Cfg, [bool]$Demo, [int]$DueSoon = -1, [int]$EolSoon = -1) {
    $h = { param($s) ConvertTo-VdHtmlText ([string]$s) }
    $n = { param($x) ([int]$x).ToString('N0', [Globalization.CultureInfo]::InvariantCulture) }
    $delta = {
        param($cur, $old, [bool]$upIsBad)
        if ($null -eq $old) { return '' }
        $d = [int]$cur - [int]$old
        if ($d -eq 0) { return ' <span style="color:#5c5c5c">(no change)</span>' }
        $bad = ($d -gt 0) -eq $upIsBad
        $col = if ($bad) { '#b42318' } else { '#067647' }
        return " <span style=""color:$col"">($(if ($d -gt 0) { '+' })$d)</span>"
    }
    $p = $Dg.prevSum
    $pct = if ($Sum.windows) { [Math]::Round(100 * $Sum.current / $Sum.windows) } else { 0 }
    $pctOld = if ($p -and $p['windows']) { [Math]::Round(100 * $p['current'] / $p['windows']) } else { $null }
    $rows = @(
        @('Devices with a known exploited vulnerability', (& $n $Sum.kevDevices) + (& $delta $Sum.kevDevices $(if ($p) { $p['kevDevices'] }) $true)),
        @('Devices with any vulnerability', (& $n $Sum.exposed) + (& $delta $Sum.exposed $(if ($p) { $p['exposed'] }) $true)),
        @('Windows devices up to date', "$pct%" + $(if ($null -ne $pctOld) { & $delta $pct $pctOld $false } else { '' })),
        @('Vulnerabilities past their due date', (& $n $Overdue)),
        @('Vulnerabilities due in the next 7 days', $(if ($DueSoon -ge 0) { & $n $DueSoon } else { $null })),
        @('Product versions that lose support in the next 90 days', $(if ($EolSoon -ge 0) { & $n $EolSoon } else { $null })),
        @('New since the last run', "$(& $n $Dg.newKev.Count) known exploited, $(& $n $Dg.newCve.Count) other"),
        @('Fixed since the last run', (& $n $Dg.fixed))
    )
    $rows = @($rows | Where-Object { $null -ne $_[1] })
    if ($null -ne $Age.mttr) { $rows += , @('Average days to fix (last 90 days)', [string]$Age.mttr) }
    $list = {
        param($items, [string]$title)
        if (-not @($items).Count) { return '' }
        $li = (@($items) | Select-Object -First 15 | ForEach-Object { "<tr><td style=""padding:4px 8px;font-family:Consolas,monospace"">$(& $h $_.id)</td><td style=""padding:4px 8px"">$(& $h $_.t)</td><td style=""padding:4px 8px"">$(& $h $_.sev)</td><td style=""padding:4px 8px;text-align:right"">$(& $n $_.n)</td></tr>" }) -join ''
        $more = if (@($items).Count -gt 15) { "<p style=""color:#5c5c5c"">And $(@($items).Count - 15) more. Open Bworld Secure for the full list.</p>" } else { '' }
        return "<h3 style=""margin:18px 0 6px"">$title</h3><table style=""border-collapse:collapse;font-size:13px""><tr style=""text-align:left;color:#5c5c5c""><th style=""padding:4px 8px"">CVE</th><th style=""padding:4px 8px"">Vulnerability</th><th style=""padding:4px 8px"">Severity</th><th style=""padding:4px 8px"">Devices</th></tr>$li</table>$more"
    }
    $org = if ($Cfg.Report.OrgName) { (& $h $Cfg.Report.OrgName) + ' &middot; ' } else { '' }
    $band = if ([string]$Cfg.Report.Color -match '^#[0-9A-Fa-f]{6}$') { ";border-top:6px solid $($Cfg.Report.Color);padding-top:12px" } else { '' }
    $body = @"
<div style="font-family:Segoe UI,Arial,sans-serif;color:#191919;max-width:720px$band">
<h2 style="margin:0 0 4px">Bworld Secure daily summary</h2>
<div style="color:#5c5c5c;margin-bottom:14px">$org$((Get-Date).ToString('dddd d MMMM yyyy'))$(if ($Demo) { ' &middot; demo data' })</div>
<table style="border-collapse:collapse;font-size:14px">$(($rows | ForEach-Object { "<tr><td style=""padding:5px 16px 5px 0"">$($_[0])</td><td style=""padding:5px 0;font-weight:600"">$($_[1])</td></tr>" }) -join '')</table>
$(& $list $Dg.newKev 'New known exploited vulnerabilities on your devices')
$(& $list $Dg.newCve 'Other new vulnerabilities')
<p style="color:#5c5c5c;margin-top:20px;font-size:12px">Open Bworld Secure on its server for devices and fixes. Change these emails in Settings &gt; Email summary.</p>
</div>
"@
    $subj = if ($Dg.newKev.Count) { "Bworld Secure: $($Dg.newKev.Count) new known exploited CVE$(if ($Dg.newKev.Count -ne 1) { 's' }), $(& $n $Sum.kevDevices) devices exposed" }
            else { "Bworld Secure: $(& $n $Sum.kevDevices) devices with a known exploited CVE" }
    if ($Demo) { $subj = "[Demo] $subj" }
    return @{ subject = $subj; html = $body }
}
