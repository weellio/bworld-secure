# Tracking between runs: how long each CVE has been open, accepted risks, data checks and the daily email.
# Dot-source after Common.ps1. Windows PowerShell 5.1 compatible.

# ---------------------------------------------------------------- age: open since, closed, days to fix
# data\age.json (demo: age-demo.json) = @{ start; open = @{ cve = date }; closed = @{ cve = @(first, closed) } }
# A CVE seen on the first run counts from its publish date, because it was already there.
# A CVE seen later counts from the run that first found it.
function Update-VdAge([hashtable]$FleetCves, [hashtable]$Published, [bool]$Demo) {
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

function Add-VdAccepted([string]$Kind, [string]$Key, [string]$Reason, [string]$Until) {
    if ($Kind -notin 'cve', 'device') { throw 'Pick a CVE or a device.' }
    $Key = $Key.Trim(); $Reason = $Reason.Trim()
    if ($Kind -eq 'cve') { $Key = $Key.ToUpperInvariant() }
    if ($Kind -eq 'cve' -and $Key -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{2,40}$') { throw 'That is not a CVE ID.' }
    if ($Kind -eq 'device' -and ($Key.Length -lt 1 -or $Key.Length -gt 100)) { throw 'That is not a device name.' }
    if ($Reason.Length -lt 5) { throw 'Write a reason of at least 5 characters.' }
    if ($Reason.Length -gt 500) { $Reason = $Reason.Substring(0, 500) }
    $u = [datetime]::MinValue
    if (-not [datetime]::TryParseExact($Until, 'yyyy-MM-dd', $null, 'None', [ref]$u)) { throw 'Pick an end date.' }
    $days = ($u - (Get-Date).Date).TotalDays
    if ($days -lt 1 -or $days -gt 366) { throw 'The end date must be between tomorrow and one year from today.' }
    $list = New-Object System.Collections.ArrayList
    foreach ($a in Get-VdAccepted) { if (-not ($a['kind'] -eq $Kind -and ([string]$a['key']).ToLowerInvariant() -eq $Key.ToLowerInvariant())) { [void]$list.Add($a) } }
    $item = @{ id = [guid]::NewGuid().ToString('N').Substring(0, 12); kind = $Kind; key = $Key; reason = $Reason
        by = [Security.Principal.WindowsIdentity]::GetCurrent().Name; created = (Get-Date).ToString('yyyy-MM-dd'); until = $Until }
    [void]$list.Add($item)
    Save-VdAccepted $list
    Write-VdLog "Accepted risk added: $Kind $Key until $Until by $($item.by)"
    return $item
}
function Remove-VdAccepted([string]$Id) {
    $list = @(Get-VdAccepted)
    $keep = @($list | Where-Object { $_['id'] -ne $Id })
    if ($keep.Count -eq $list.Count) { throw 'That accepted risk was not found.' }
    Save-VdAccepted $keep
    Write-VdLog "Accepted risk removed: $Id"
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

function New-VdDigestMail($Dg, $Sum, $Age, [int]$Overdue, $Cfg, [bool]$Demo) {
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
        @('New since the last run', "$(& $n $Dg.newKev.Count) known exploited, $(& $n $Dg.newCve.Count) other"),
        @('Fixed since the last run', (& $n $Dg.fixed))
    )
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
