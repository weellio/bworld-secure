<#
.SYNOPSIS
  Serves the Bworld Secure page and its Settings on http://localhost:<port>/ only.
  Started by "Start Bworld Secure.cmd". Closing the window stops it.
.PARAMETER Open
  Open the page in the default browser once the server is listening.
.PARAMETER Background
  Set by the "Bworld Secure - Page" scheduled task, which runs the page without a window.
#>
param([switch]$Open, [switch]$Background)

. (Join-Path $PSScriptRoot 'lib\Common.ps1')
. (Join-Path $PSScriptRoot 'lib\Feeds.ps1')
. (Join-Path $PSScriptRoot 'lib\Sccm.ps1')
. (Join-Path $PSScriptRoot 'lib\Intune.ps1')
. (Join-Path $PSScriptRoot 'lib\Defender.ps1')
. (Join-Path $PSScriptRoot 'lib\Local.ps1')
. (Join-Path $PSScriptRoot 'lib\Brand.ps1')
. (Join-Path $PSScriptRoot 'lib\Access.ps1')
. (Join-Path $PSScriptRoot 'lib\Update.ps1')
. (Join-Path $PSScriptRoot 'lib\Tracking.ps1')
. (Join-Path $PSScriptRoot 'lib\Support.ps1')
. (Join-Path $PSScriptRoot 'lib\Snapshot.ps1')
. (Join-Path $PSScriptRoot 'lib\Events.ps1')
. (Join-Path $PSScriptRoot 'lib\CodePack.ps1')
. (Join-Path $PSScriptRoot 'lib\Query.ps1')
. (Join-Path $PSScriptRoot 'lib\ApiAccess.ps1')
. (Join-Path $PSScriptRoot 'lib\ApiTools.ps1')
. (Join-Path $PSScriptRoot 'lib\LiveScan.ps1')
. (Join-Path $PSScriptRoot 'lib\LiveChecks.ps1')
. (Join-Path $PSScriptRoot 'lib\Ai.ps1')

$ErrorActionPreference = 'Stop'
$script:Web = Join-Path $PSScriptRoot 'web'
$script:Rebind = $false
$script:Restart = $false
$script:Stop = $false
$script:PageTaskName = 'Bworld Secure - Page'
$script:EveryChoices = @(1, 2, 4, 6, 8, 12, 24)
$script:TaskName = 'Bworld Secure - Collect'
Start-VdLog 'web' | Out-Null
Protect-VdFolder
Update-VdSecretScope
Write-VdLog "Bworld Secure version $($script:VdVersion)"

$script:Mime = @{ '.html' = 'text/html; charset=utf-8'; '.js' = 'application/javascript; charset=utf-8'; '.css' = 'text/css; charset=utf-8'
    '.svg' = 'image/svg+xml'; '.png' = 'image/png'; '.ico' = 'image/x-icon'; '.json' = 'application/json; charset=utf-8' }

# ---------------------------------------------------------------- responses
function Send-VdBytes($Ctx, [int]$Code, [string]$Type, [byte[]]$Bytes, [switch]$NoCache) {
    $r = $Ctx.Response
    $r.StatusCode = $Code
    $r.ContentType = $Type
    $r.Headers['X-Content-Type-Options'] = 'nosniff'
    $r.Headers['X-Frame-Options'] = 'DENY'
    $r.Headers['Referrer-Policy'] = 'no-referrer'
    # Stops other websites from loading these files with <script> or <img> tags.
    $r.Headers['Cross-Origin-Resource-Policy'] = 'same-origin'
    $r.Headers['Cross-Origin-Opener-Policy'] = 'same-origin'
    $r.Headers['Content-Security-Policy'] = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
    $r.Headers['Cache-Control'] = $(if ($NoCache) { 'no-store' } else { 'no-cache' })
    $r.ContentLength64 = $Bytes.Length
    $r.OutputStream.Write($Bytes, 0, $Bytes.Length)
    $r.OutputStream.Close()
}
function Send-VdJson($Ctx, [int]$Code, $Obj) { Send-VdBytes $Ctx $Code 'application/json; charset=utf-8' ([Text.Encoding]::UTF8.GetBytes((ConvertTo-VdJson $Obj))) -NoCache }
function Send-VdError($Ctx, [int]$Code, [string]$Msg) { Send-VdJson $Ctx $Code @{ ok = $false; error = $Msg } }
function Send-VdFile($Ctx, [string]$Path, [switch]$NoCache) {
    if (-not (Test-Path $Path -PathType Leaf)) { Send-VdError $Ctx 404 'Not found'; return }
    $ext = [IO.Path]::GetExtension($Path).ToLowerInvariant()
    $type = $script:Mime[$ext]; if (-not $type) { $type = 'application/octet-stream' }
    Send-VdBytes $Ctx 200 $type ([IO.File]::ReadAllBytes($Path)) -NoCache:$NoCache
}
function Read-VdBody($Ctx) {
    $req = $Ctx.Request
    if ($req.ContentLength64 -gt 1MB) { throw 'Request too large.' }
    $sr = New-Object IO.StreamReader($req.InputStream, [Text.Encoding]::UTF8)
    $t = $sr.ReadToEnd(); $sr.Close()
    if (-not $t) { return @{} }
    return ConvertFrom-VdJson $t
}

# ---------------------------------------------------------------- settings
$script:Choices = @{
    'Siem.Protocol' = @('UDP', 'TCP'); 'Siem.Format' = @('CEF', 'JSON'); 'Siem.MinSeverity' = @('Info', 'Low', 'Medium', 'High', 'Critical')
    'Sccm.SqlAuth' = @('Windows', 'Sql'); 'Sccm.SoftwareSource' = @('ARP', 'InstalledSoftware')
    'Azure.AuthMode' = @('Secret', 'Certificate'); 'Azure.Cloud' = @('Global', 'USGovGCC', 'USGov', 'USGovDoD')
    'Email.SendWhen' = @('Always', 'Changes'); 'Update.Channel' = @('Release', 'Branch'); 'Ai.Provider' = @('Compatible', 'Anthropic')
    'Report.Font' = @('', 'Arial', 'Calibri', 'Georgia', 'Times New Roman', 'Verdana')
}
$script:Ranges = @{ 'Web.Port' = @(1024, 65535); 'General.StaleDays' = @(1, 3650); 'General.MsrcMonths' = @(1, 12); 'General.NvdRecentDays' = @(0, 120); 'General.HistoryDays' = @(7, 3650); 'Report.TargetPatchPct' = @(1, 100); 'Report.TargetKevPct' = @(0, 100); 'Report.TargetDays' = @(1, 365)
    'Report.SlaCritical' = @(1, 365); 'Report.SlaHigh' = @(1, 365); 'Report.SlaMedium' = @(1, 365); 'Report.SlaLow' = @(1, 730); 'Email.Port' = @(1, 65535)
    'Siem.Port' = @(1, 65535); 'Alerts.SpikeDevices' = @(0, 1000000); 'Alerts.EpssPct' = @(0, 100); 'Alerts.KeepDays' = @(7, 730); 'Code.KeepDays' = @(7, 365); 'Api.Port' = @(1024, 65535); 'Api.RatePerMinute' = @(10, 6000); 'Live.MaxDevices' = @(1, 5000); 'Live.Threads' = @(1, 64); 'Live.HealthSeconds' = @(10, 300) }

function Get-VdPublicConfig($Cfg) {
    $out = @{}; $set = @{}
    foreach ($sec in $Cfg.Keys) {
        $out[$sec] = @{}
        foreach ($k in $Cfg[$sec].Keys) {
            if ($script:VdSecretKeys -contains "$sec.$k") { $out[$sec][$k] = ''; $set["$sec.$k"] = [bool]$Cfg[$sec][$k] }
            else { $out[$sec][$k] = $Cfg[$sec][$k] }
        }
    }
    return @{ ok = $true; config = $out; secretsSet = $set; path = $script:VdRoot; version = $script:VdVersion; update = (Get-VdUpdateState); snapshot = (Get-VdSnapshotState) }
}

# Applies posted values onto a copy of the saved config. Blank secrets keep the saved value.
function Merge-VdPostedConfig($Saved, $Posted) {
    $defaults = Get-VdDefaultConfig
    $cfg = ConvertFrom-VdJson (ConvertTo-VdJson $Saved)
    $errors = New-Object System.Collections.ArrayList
    if (-not $Posted) { return @{ cfg = $cfg; errors = $errors } }
    foreach ($sec in $defaults.Keys) {
        if (-not $Posted.ContainsKey($sec)) { continue }
        foreach ($k in $defaults[$sec].Keys) {
            if (-not $Posted[$sec].ContainsKey($k)) { continue }
            $v = $Posted[$sec][$k]; $name = "$sec.$k"; $def = $defaults[$sec][$k]
            if ($script:VdSecretKeys -contains $name) {
                $s = [string]$v
                if ($s -eq '__clear__') { $cfg[$sec][$k] = '' } elseif ($s) { $cfg[$sec][$k] = Protect-VdSecret $s }
                continue
            }
            if ($def -is [bool]) { $cfg[$sec][$k] = [bool]$v; continue }
            if ($def -is [int]) {
                $n = 0
                if (-not [int]::TryParse([string]$v, [ref]$n)) { [void]$errors.Add("$name must be a whole number."); continue }
                if ($name -eq 'General.ScheduleEvery' -and $script:EveryChoices -notcontains $n) { [void]$errors.Add('Run every must be 1, 2, 4, 6, 8, 12 or 24 hours.'); continue }
                $rg = $script:Ranges[$name]
                if ($rg -and ($n -lt $rg[0] -or $n -gt $rg[1])) { [void]$errors.Add("$name must be between $($rg[0]) and $($rg[1])."); continue }
                $cfg[$sec][$k] = $n; continue
            }
            $s = ([string]$v).Trim()
            $ch = $script:Choices[$name]
            if ($ch -and $ch -notcontains $s) { [void]$errors.Add("$name must be one of: $($ch -join ', ')."); continue }
            if ($name -eq 'General.ScheduleTime' -and $s -notmatch '^([01]\d|2[0-3]):[0-5]\d$') { [void]$errors.Add('The daily run time must look like 05:30.'); continue }
            if ($name -eq 'General.NvdSeverities') {
                $parts = @($s.ToUpperInvariant().Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ })
                if ($parts | Where-Object { $_ -notin 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW' }) { [void]$errors.Add('Recent NVD severities must be CRITICAL, HIGH, MEDIUM or LOW.'); continue }
                $s = $parts -join ','
            }
            if ($name -like 'Report.*') { $why = Test-VdBrandSetting $name $s; if ($why) { [void]$errors.Add($why); continue } }
            if ($name -eq 'Sccm.ToolsDatabase' -and $s -and $s -notmatch '^[A-Za-z0-9_-]{1,128}$') { [void]$errors.Add('The CM_SysSupport database name can only use letters, numbers, - and _ (for example TOOLS).'); continue }
            if ($name -eq 'Code.KitPath' -and $s) { $why = Test-VdKitPath $s; if ($why) { [void]$errors.Add($why); continue } }
            if ($name -eq 'Code.Folders') { $why = Test-VdCodeFoldersText $s; if ($why) { [void]$errors.Add($why); continue } }
            if ($name -eq 'Code.ApprovedHosts') { $why = Test-VdCodeHostsText $s; if ($why) { [void]$errors.Add($why); continue } }
            if ($name -eq 'Alerts.Watch') { $why = Test-VdWatchText $s; if ($why) { [void]$errors.Add($why); continue } }
            if ($name -eq 'Api.AllowedIps') { $why = Test-VdIpRulesText $s; if ($why) { [void]$errors.Add($why); continue } }
            if ($name -eq 'Api.WindowsGroup' -and $s -and $s -notmatch '^[^"<>|*?/\x00-\x1f]{1,256}$') { [void]$errors.Add('The Windows group must be a group name, such as CONTOSO\Security Team.'); continue }
            if ($name -in 'Web.AdminGroup', 'Web.ViewerGroup') { $why = Test-VdGroupName $(if ($name -eq 'Web.AdminGroup') { 'administrators group' } else { 'viewers group' }) $s; if ($why) { [void]$errors.Add($why); continue } }
            if ($name -eq 'Siem.Server' -and $s -and $s -notmatch '^[A-Za-z0-9._:-]{1,253}$') { [void]$errors.Add('The SIEM server must be a computer name or an IP address.'); continue }
            if ($name -eq 'Snapshot.Path' -and $s) { $why = Test-VdSnapshotPath $s; if ($why) { [void]$errors.Add($why); continue } }
            if ($name -eq 'Update.Branch' -and $s -and $s -notmatch '^[A-Za-z0-9._/-]+$') { [void]$errors.Add('The GitHub branch can only use letters, numbers and . _ / -'); continue }
            if ($name -in 'Azure.CertThumbprint', 'Update.SigningThumbprint', 'Api.CertThumbprint') { $s = ($s -replace '[^0-9A-Fa-f]', '').ToUpperInvariant() }
            if ($name -eq 'General.AppMappings') {
                $badLines = @(($s -split '\r?\n') | Where-Object { $_.Trim() -and $_ -notmatch '^\s*(.+?)\s*=>\s*([^:\s]+:[^:\s]+)\s*$' })
                if ($badLines.Count) { [void]$errors.Add("App name mappings: each line must look like 'Name contains => vendor:product'. Check: $($badLines[0].Trim())"); continue }
            }
            if ($name -in 'Email.From', 'Email.To' -and $s -and $s -notmatch '^[^@\s,;]+@[^@\s,;]+(\s*[,;]\s*[^@\s,;]+@[^@\s,;]+)*$') { [void]$errors.Add("$name must be an email address$(if ($name -eq 'Email.To') { ', or several separated by commas' })."); continue }
            $cfg[$sec][$k] = $s
        }
    }
    if ($cfg.Snapshot.Enabled -and -not $cfg.Snapshot.Path) { [void]$errors.Add('Fill in the folder for the read-only copy, or switch it off.') }
    if ([int]$cfg.Api.Port -eq [int]$cfg.Web.Port) { [void]$errors.Add('The API port must differ from the port of the page.') }
    if ($cfg.Ai.Enabled) { $why = Test-VdAiConfig $cfg; if ($why) { [void]$errors.Add($why) } }
    if ($cfg.Siem.Enabled -and -not $cfg.Siem.Server) { [void]$errors.Add('Fill in the SIEM server, or switch off Send alerts by syslog.') }
    return @{ cfg = $cfg; errors = $errors }
}

# ---------------------------------------------------------------- daily run (scheduled task)
function Get-VdTask { return Get-ScheduledTask -TaskName $script:TaskName -ErrorAction SilentlyContinue }

# The trigger of the scheduled run: once a day at $Time, or every $Every hours counted from $Time.
function New-VdRunTrigger([string]$Time, [int]$Every) {
    if ($Every -ge 24) { return New-ScheduledTaskTrigger -Daily -At $Time }
    $at = [datetime]::ParseExact($Time, 'HH:mm', [Globalization.CultureInfo]::InvariantCulture)
    try { return New-ScheduledTaskTrigger -Once -At $at -RepetitionInterval (New-TimeSpan -Hours $Every) }
    catch { return New-ScheduledTaskTrigger -Once -At $at -RepetitionInterval (New-TimeSpan -Hours $Every) -RepetitionDuration ([TimeSpan]::MaxValue) }
}
function Get-VdEveryText([int]$Every) { if ($Every -ge 24) { return 'every day' } elseif ($Every -eq 1) { return 'every hour' } else { return "every $Every hours" } }

function Set-VdSchedule([bool]$Enable, [string]$Time, [string]$Password, [int]$Every = 24) {
    if (-not $Enable) {
        if (Get-VdTask) { Unregister-ScheduledTask -TaskName $script:TaskName -Confirm:$false }
        return 'The scheduled run is off.'
    }
    if ($Time -notmatch '^([01]\d|2[0-3]):[0-5]\d$') { throw 'The time must look like 05:30.' }
    if ($script:EveryChoices -notcontains $Every) { throw 'Run every must be 1, 2, 4, 6, 8, 12 or 24 hours.' }
    $cfg = Get-VdConfig
    $cfg.General.ScheduleTime = $Time
    $cfg.General.ScheduleEvery = $Every
    Save-VdConfig $cfg
    $ps = Join-Path $PSHOME 'powershell.exe'
    $action = New-ScheduledTaskAction -Execute $ps -Argument ('-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "{0}"' -f (Join-Path $PSScriptRoot 'Collect.ps1')) -WorkingDirectory $PSScriptRoot
    $trigger = New-VdRunTrigger $Time $Every
    $when = "$(Get-VdEveryText $Every), from $Time"
    $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Hours 3) -StartWhenAvailable -MultipleInstances IgnoreNew
    $user = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    $desc = 'Bworld Secure: downloads vulnerability feeds and reads SCCM, Intune and Defender (read-only).'
    if ($Password) {
        Register-ScheduledTask -TaskName $script:TaskName -Action $action -Trigger $trigger -Settings $settings -User $user -Password $Password -RunLevel Limited -Description $desc -Force | Out-Null
        return "The run is on $when, as $user. It also runs when you are signed out."
    }
    $principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Limited
    Register-ScheduledTask -TaskName $script:TaskName -Action $action -Trigger $trigger -Settings $settings -Principal $principal -Description $desc -Force | Out-Null
    return "The run is on $when, as $user. It runs only while you are signed in. Add your password to run it when you are signed out."
}

# ---------------------------------------------------------------- the page without a window (scheduled task)
function Get-VdPageTask { return Get-ScheduledTask -TaskName $script:PageTaskName -ErrorAction SilentlyContinue }
function Set-VdPageTask([bool]$Enable, [string]$Password) {
    if (-not $Enable) {
        if (Get-VdPageTask) { Unregister-ScheduledTask -TaskName $script:PageTaskName -Confirm:$false }
        return 'Bworld Secure no longer starts by itself. It keeps running until you stop it, sign out or restart the server.'
    }
    $ps = Join-Path $PSHOME 'powershell.exe'
    $action = New-ScheduledTaskAction -Execute $ps -Argument ('-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "{0}" -Background' -f (Join-Path $PSScriptRoot 'Serve.ps1')) -WorkingDirectory $PSScriptRoot
    $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    $user = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    $desc = 'Bworld Secure: serves the page on localhost only, without a window.'
    if ($Password) {
        Register-ScheduledTask -TaskName $script:PageTaskName -Action $action -Trigger (New-ScheduledTaskTrigger -AtStartup) -Settings $settings -User $user -Password $Password -RunLevel Limited -Description $desc -Force | Out-Null
        $msg = "Bworld Secure now starts with the server, as $user, without a window."
    } else {
        $principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Limited
        Register-ScheduledTask -TaskName $script:PageTaskName -Action $action -Trigger (New-ScheduledTaskTrigger -AtLogOn -User $user) -Settings $settings -Principal $principal -Description $desc -Force | Out-Null
        $msg = "Bworld Secure now starts when you sign in, without a window. Add your password to start it with the server."
    }
    try { Start-ScheduledTask -TaskName $script:PageTaskName -ErrorAction Stop; $msg += ' It is started now. You can close the PowerShell window; the page comes back within 15 seconds.' }
    catch { $msg += " It could not be started now: $($_.Exception.Message)" }
    return $msg
}

# ---------------------------------------------------------------- collect runs
function Get-VdRunState {
    $lock = Join-Path $script:VdData 'collect.lock'
    $running = $false
    if (Test-Path $lock) {
        $n = 0
        if ([int]::TryParse([string](Get-Content $lock -ErrorAction SilentlyContinue), [ref]$n) -and (Get-Process -Id $n -ErrorAction SilentlyContinue)) { $running = $true }
    }
    $st = Read-VdJsonFile (Join-Path $script:VdData 'status.json')
    if (-not $st) { $st = @{} }
    # A run that was just started has no lock file yet: the collector writes it a few seconds after it starts.
    # Until then, the process that the page started counts as the run.
    if (-not $running -and $st['state'] -eq 'running' -and $st['pid']) {
        $n = 0
        if ([int]::TryParse([string]$st['pid'], [ref]$n)) {
            $pr = Get-Process -Id $n -ErrorAction SilentlyContinue
            if ($pr -and $pr.ProcessName -like 'powershell*') { $running = $true }
        }
    }
    $st['ok'] = $true
    $st['running'] = $running
    if (-not $running -and $st['state'] -eq 'running') { $st['state'] = 'error'; $st['error'] = 'The last run stopped before it finished. Check the log.' }
    $tail = @()
    if ($st['log'] -and (Test-Path $st['log'])) { $tail = @(Get-Content $st['log'] -Tail 60) }
    $st['logTail'] = $tail
    $st['hasData'] = Test-Path (Join-Path $script:VdData 'latest.js')
    $task = Get-VdTask
    $st['taskExists'] = [bool]$task
    $st['pageTask'] = [bool](Get-VdPageTask)
    $st['background'] = [bool]$Background
    $st['nextRun'] = $null
    if ($task) { try { $info = Get-ScheduledTaskInfo -TaskName $script:TaskName -ErrorAction Stop; if ($info.NextRunTime) { $st['nextRun'] = ConvertTo-VdIso $info.NextRunTime } } catch { } }
    return $st
}

function Start-VdCollect([bool]$Demo) {
    $st = Get-VdRunState
    if ($st['running']) { return @{ ok = $false; error = 'A collection is already running.' } }
    $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ('"{0}"' -f (Join-Path $PSScriptRoot 'Collect.ps1')))
    if ($Demo) { $argList += '-Demo'; $argList += '-DemoSize'; $argList += '5000' }
    $p = Start-Process -FilePath (Join-Path $PSHOME 'powershell.exe') -ArgumentList $argList -WindowStyle Hidden -PassThru
    Set-VdStatus @{ state = 'running'; phase = 'Starting'; started = (Get-VdIsoNow); pid = $p.Id; error = $null; log = $null }
    return @{ ok = $true; pid = $p.Id }
}

# ---------------------------------------------------------------- connection tests
function Invoke-VdTest([string]$Target, $Cfg) {
    Initialize-VdProxy $Cfg
    switch ($Target) {
        'sccm'     { return Test-VdSccm $Cfg }
        'intune'   { try { return Test-VdIntune $Cfg } catch { throw (Add-VdSignInHint $_.Exception.Message) } }
        'defender' { try { return Test-VdDefender $Cfg } catch { throw (Add-VdSignInHint $_.Exception.Message) } }
        'snapshot' { return Publish-VdSnapshot $Cfg }
        'siem'     { return Send-VdSiemTest $Cfg }
        'ai'       { return Test-VdAi $Cfg }
        'access'   { return Test-VdAccessGroups $Cfg }
        'local'    { return Test-VdLocal $Cfg }
        'codekit'  { return Publish-VdCodeKit $Cfg }
        'apisetup' { $msg = Invoke-VdApiSetup $Cfg; $saved = Get-VdConfig; if ($saved.Api.Enabled) { Start-VdApi $saved }; return $msg }
        'email'    { return Send-VdMail $Cfg 'Bworld Secure test email' '<p style="font-family:Segoe UI,Arial,sans-serif">This is a test from Bworld Secure. The daily summary will look like this message: same sender, same people.</p>' }
        'nvd' {
            $h = @{}; $key = Get-VdSecret $Cfg 'General' 'NvdApiKey'
            if ($key) { $h['apiKey'] = $key }
            $j = Invoke-VdJson -Uri 'https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2021-44228' -Headers $h -TimeoutSec 60
            $what = if ($key) { 'NVD accepted the API key.' } else { 'NVD answered. No API key is set, so downloads are slower.' }
            return "$what ($($j['totalResults']) test record returned)"
        }
        'feeds' {
            $lines = @(); $bad = 0
            $urls = @('https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json', 'https://api.msrc.microsoft.com/cvrf/v3.0/updates',
                'https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=1', 'https://epss.empiricalsecurity.com/epss_scores-current.csv.gz')
            # The CVE.org daily file is on GitHub, which sends the download on to its file server. This tests both.
            if ($Cfg.General.CveOrgEnabled) { $d2 = (Get-Date).ToUniversalTime().AddDays(-2).ToString('yyyy-MM-dd'); $urls += "https://github.com/CVEProject/cvelistV5/releases/download/cve_${d2}_at_end_of_day/${d2}_delta_CVEs_at_end_of_day.zip" }
            if ($Cfg.General.EolEnabled) { $urls += 'https://endoflife.date/api/windows.json' }
            foreach ($u in $urls) {
                $h1 = ([Uri]$u).Host
                if ($h1 -eq 'github.com') { $h1 = 'github.com and release-assets.githubusercontent.com (CVE.org daily file)' }
                $err = $null
                foreach ($method in 'HEAD', 'GET') {
                    try {
                        $req = [System.Net.HttpWebRequest]::Create($u); $req.Method = $method; $req.Timeout = 30000; $req.UserAgent = 'BworldSecure/1.0'
                        $req.Accept = 'application/json, */*'
                        if ($script:VdProxy) { $req.Proxy = $script:VdProxy }
                        $req.GetResponse().Close(); $err = $null; break
                    } catch {
                        $ex = $_.Exception; while ($ex.InnerException) { $ex = $ex.InnerException }
                        $err = $ex.Message
                        $code = $null
                        if ($ex -is [System.Net.WebException] -and $ex.Response) { $code = [int]$ex.Response.StatusCode }
                        if ($method -eq 'HEAD' -and ($code -eq 405 -or $code -eq 403 -or $code -eq 501)) { continue }
                        break
                    }
                }
                if ($err) { $bad++; $lines += "FAILED  $h1 : $err" } else { $lines += "OK      $h1" }
            }
            if ($bad) { throw ($lines -join "`n") }
            return ($lines -join "`n")
        }
        default { throw "Unknown test '$Target'." }
    }
}

# ---------------------------------------------------------------- who is asking
# Windows signs the browser in. The account that runs Bworld Secure is always an administrator.
function Get-VdCaller($Ctx, $Cfg) {
    $run = [Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not $Cfg.Web.SignIn) { return @{ name = $run.Name; role = 'admin' } }
    $u = $Ctx.User
    if (-not $u -or -not $u.Identity -or -not $u.Identity.IsAuthenticated) { return @{ name = ''; role = 'none' } }
    $sid = ''
    try { $sid = [string]$u.Identity.User.Value } catch { $sid = '' }
    $in = { param($g) try { return [bool]$u.IsInRole($g) } catch { return $false } }.GetNewClosure()
    return @{ name = [string]$u.Identity.Name; role = (Get-VdRole $sid ([string]$run.User.Value) $in ([string]$Cfg.Web.AdminGroup) ([string]$Cfg.Web.ViewerGroup)) }
}

# ---------------------------------------------------------------- router
function Invoke-VdRoute($Ctx, $Cfg) {
    $req = $Ctx.Request
    $path = $req.Url.AbsolutePath
    $method = $req.HttpMethod

    # 1. Only this computer. The listener is bound to localhost; this checks the caller too.
    if (-not $req.IsLocal -or -not [Net.IPAddress]::IsLoopback($req.RemoteEndPoint.Address)) { Send-VdError $Ctx 403 'Bworld Secure only answers on this computer.'; return }
    # 2. Only the names this page is opened with. Blocks DNS rebinding.
    if ($req.Url.Host -notin 'localhost', '127.0.0.1') { Send-VdError $Ctx 403 'Open Bworld Secure at http://localhost:<port>/ .'; return }
    # 3. Not from other websites. Browsers mark each request with where it came from.
    $site = $req.Headers['Sec-Fetch-Site']
    if ($site -and $site -notin 'same-origin', 'none') { Send-VdError $Ctx 403 'Requests from other websites are blocked. Type the Bworld Secure address in the browser.'; return }
    $origin = $req.Headers['Origin']
    if ($origin -and $origin -notin "http://localhost:$($Cfg.Web.Port)", "http://127.0.0.1:$($Cfg.Web.Port)") { Send-VdError $Ctx 403 'Requests from other websites are blocked.'; return }
    # 4. Reads use GET. Anything that changes something uses POST with the app's own header.
    if ($method -notin 'GET', 'POST') { Send-VdError $Ctx 405 'Method not allowed.'; return }
    if ($method -eq 'POST' -and $req.Headers['X-BworldSecure'] -ne '1') { Send-VdError $Ctx 400 'Missing request header.'; return }
    if ($method -ne 'POST' -and $path -match '^/api/(test|run|schedule|pagetask|sign|update/\w+|apikeys|brand|aimodels)$') { Send-VdError $Ctx 405 'Method not allowed.'; return }
    if ($method -ne 'GET' -and $path -notmatch '^/api/(settings|test|run|schedule|pagetask|sign|accepted|follow|events|apikeys|livescan|livechecks|ai|aimodels|brand|update/(check|install|undo))$') { Send-VdError $Ctx 405 'Method not allowed.'; return }

    # 5. Who is asking. Administrators do everything. Viewers only read. Everyone else gets nothing.
    $who = Get-VdCaller $Ctx $Cfg
    if ($who.role -eq 'none') {
        if ($path -eq '/') { Send-VdBytes $Ctx 403 'text/html; charset=utf-8' ([Text.Encoding]::UTF8.GetBytes((Get-VdNoAccessHtml $who.name))) -NoCache }
        else { Send-VdError $Ctx 403 'You do not have access to Bworld Secure.' }
        return
    }
    if ($who.role -eq 'viewer' -and -not (Test-VdViewerRoute $method $path)) { Send-VdError $Ctx 403 'Only an administrator of Bworld Secure can do this.'; return }

    switch -Regex ($path) {
        '^/$' { Send-VdFile $Ctx (Join-Path $script:Web 'index.html'); return }
        '^/(app\.js|detect\.js|app\.css|favicon\.png|logo\.png)$' { Send-VdFile $Ctx (Join-Path $script:Web $Matches[1]); return }
        '^/data/(latest|history)\.js$' {
            $f = Join-Path $script:VdData "$($Matches[1]).js"
            if (Test-Path $f) { Send-VdFile $Ctx $f -NoCache } else { Send-VdBytes $Ctx 200 'application/javascript' ([Text.Encoding]::UTF8.GetBytes('')) -NoCache }
            return
        }
        '^/api/whoami$' { Send-VdJson $Ctx 200 @{ ok = $true; name = $who.name; admin = ($who.role -eq 'admin'); role = $who.role; signIn = [bool]$Cfg.Web.SignIn }; return }
        '^/api/status$' { Send-VdJson $Ctx 200 (Get-VdRunState); return }
        '^/api/log$' {
            # Read-only. Returns one run log with names and IDs replaced by labels. Nothing is sent anywhere.
            try { Send-VdJson $Ctx 200 (Get-VdCleanLog $Cfg ([string]$req.QueryString['name'])) }
            catch { Send-VdJson $Ctx 200 @{ ok = $false; error = $_.Exception.Message } }
            return
        }
        '^/api/settings$' {
            if ($method -eq 'GET') { Send-VdJson $Ctx 200 $(if ($who.role -eq 'admin') { Get-VdPublicConfig $Cfg } else { Get-VdViewerConfig $Cfg }); return }
            $m = Merge-VdPostedConfig $Cfg (Read-VdBody $Ctx)
            if ($m.errors.Count) { Send-VdJson $Ctx 400 @{ ok = $false; error = ($m.errors -join ' ') }; return }
            Save-VdConfig $m.cfg
            $notes = @()
            if (($m.cfg.General.ScheduleTime -ne $Cfg.General.ScheduleTime -or [int]$m.cfg.General.ScheduleEvery -ne [int]$Cfg.General.ScheduleEvery) -and (Get-VdTask)) {
                try { Set-ScheduledTask -TaskName $script:TaskName -Trigger (New-VdRunTrigger $m.cfg.General.ScheduleTime ([int]$m.cfg.General.ScheduleEvery)) | Out-Null; $notes += "The run is now $(Get-VdEveryText ([int]$m.cfg.General.ScheduleEvery)), from $($m.cfg.General.ScheduleTime)." }
                catch { $notes += "The daily run time was saved, but the task was not changed: $($_.Exception.Message)" }
            }
            if ($m.cfg.Web.Port -ne $Cfg.Web.Port) { $script:Rebind = $true; $notes += "The page moves to http://localhost:$($m.cfg.Web.Port)/ ." }
            if ([bool]$m.cfg.Web.SignIn -ne [bool]$Cfg.Web.SignIn) { $script:Rebind = $true; $notes += $(if ($m.cfg.Web.SignIn) { 'The page now asks Windows who opens it.' } else { 'The page no longer asks who opens it. Every account on this server can use it.' }) }
            # The API is its own process. Start it again when its settings changed, so they take effect.
            if ((ConvertTo-VdJson $m.cfg.Api) -ne (ConvertTo-VdJson $Cfg.Api)) {
                try { Start-VdApi $m.cfg; $notes += $(if ($m.cfg.Api.Enabled) { "The API and MCP address is $(Get-VdApiAddress $m.cfg) . See the API tab." } else { 'The API and MCP address is off.' }) }
                catch { $notes += "The API was not started: $($_.Exception.Message)" }
            }
            Write-VdLog "Settings saved by $($who.name)"
            Send-VdJson $Ctx 200 @{ ok = $true; notes = $notes; reload = $script:Rebind; port = $m.cfg.Web.Port }
            return
        }
        '^/api/test$' {
            $body = Read-VdBody $Ctx
            $m = Merge-VdPostedConfig $Cfg $body['config']
            if ($m.errors.Count) { Send-VdJson $Ctx 400 @{ ok = $false; error = ($m.errors -join ' ') }; return }
            try { Send-VdJson $Ctx 200 @{ ok = $true; message = (Invoke-VdTest ([string]$body['target']) $m.cfg) } }
            catch { Send-VdJson $Ctx 200 @{ ok = $false; error = $_.Exception.Message } }
            return
        }
        '^/api/aimodels$' {
            # Asks the AI address of the form for its list of models. It sends the key and nothing of a run. It saves nothing.
            $m = Merge-VdPostedConfig $Cfg (Read-VdBody $Ctx)['config']
            if ($m.errors.Count) { Send-VdJson $Ctx 400 @{ ok = $false; error = ($m.errors -join ' ') }; return }
            # Keep the list in a variable first: @(...) around the call would put the whole list in one entry.
            try { $list = Get-VdAiModels $m.cfg; Send-VdJson $Ctx 200 @{ ok = $true; models = @($list) } }
            catch { Send-VdJson $Ctx 200 @{ ok = $false; error = $_.Exception.Message } }
            return
        }
        '^/api/brand$' {
            # Proposes branding for the report: from the company website (counted colors), or from a brand guide (AI model).
            # It saves nothing. The page puts the answer in the form, and an administrator selects Save.
            $b = Read-VdBody $Ctx
            try {
                $r = if ([string]$b['from'] -eq 'guide') { Read-VdBrandGuide $Cfg ([string]$b['text']) } else { Get-VdBrandFromWebsite ([string]$b['url']) }
                $r['ok'] = $true
                Send-VdJson $Ctx 200 $r
            } catch { Send-VdJson $Ctx 200 @{ ok = $false; error = $_.Exception.Message } }
            return
        }
        '^/api/run$' {
            $r = Start-VdCollect ([bool](Read-VdBody $Ctx)['demo'])
            Send-VdJson $Ctx $(if ($r.ok) { 200 } else { 409 }) $r
            return
        }
        '^/api/schedule$' {
            $b = Read-VdBody $Ctx
            $every = 24; if ($null -ne $b['every']) { [void][int]::TryParse([string]$b['every'], [ref]$every) }
            try { Send-VdJson $Ctx 200 @{ ok = $true; message = (Set-VdSchedule ([bool]$b['enable']) ([string]$b['time']) ([string]$b['password']) $every) } }
            catch { Send-VdJson $Ctx 200 @{ ok = $false; error = $_.Exception.Message } }
            return
        }
        '^/api/pagetask$' {
            $b = Read-VdBody $Ctx
            try {
                if ([string]$b['action'] -eq 'stop') { Send-VdJson $Ctx 200 @{ ok = $true; message = 'Bworld Secure is stopping. Start it again with "Start Bworld Secure.cmd".' }; Write-VdLog 'Stopped from the Settings page'; $script:Stop = $true; Stop-VdApi; return }
                Send-VdJson $Ctx 200 @{ ok = $true; message = (Set-VdPageTask ([string]$b['action'] -eq 'on') ([string]$b['password'])) }
            } catch { Send-VdJson $Ctx 200 @{ ok = $false; error = $_.Exception.Message } }
            return
        }
        '^/api/certs$' {
            # Read-only. The certificates with a private key in the two personal stores, to pick one for the Azure app.
            try { Send-VdJson $Ctx 200 @{ ok = $true; certs = @(Get-VdCertList) } }
            catch { Send-VdJson $Ctx 200 @{ ok = $false; error = $_.Exception.Message } }
            return
        }
        '^/api/accepted$' {
            if ($method -eq 'GET') { Send-VdJson $Ctx 200 @{ ok = $true; items = @(Get-VdAccepted) }; return }
            $b = Read-VdBody $Ctx
            try {
                if ($b['action'] -eq 'remove') { Remove-VdAccepted ([string]$b['id']) ([string]$who.name) }
                elseif ($b['action'] -eq 'until') { [void](Set-VdAcceptedUntil ([string]$b['id']) ([string]$b['until']) ([string]$who.name)) }
                else { [void](Add-VdAccepted ([string]$b['kind']) ([string]$b['key']) ([string]$b['reason']) ([string]$b['until']) ([string]$who.name)) }
                Send-VdJson $Ctx 200 @{ ok = $true; items = @(Get-VdAccepted) }
            } catch { Send-VdJson $Ctx 200 @{ ok = $false; error = $_.Exception.Message } }
            return
        }
        '^/api/follow$' {
            # The fixes you follow on Fix first. Reading is for everyone; an administrator starts and stops.
            if ($method -eq 'GET') { Send-VdJson $Ctx 200 @{ ok = $true; items = @(Get-VdFollowed ([string]$req.QueryString['demo'] -eq '1')) }; return }
            $b = Read-VdBody $Ctx
            try {
                $demo = [bool]$b['demo']
                if ($b['action'] -eq 'remove') { Remove-VdFollowed ([string]$b['key']) $demo ([string]$who.name) }
                else { [void](Add-VdFollowed ([string]$b['key']) ([string]$b['label']) ([string]$who.name) $demo) }
                Send-VdJson $Ctx 200 @{ ok = $true; items = @(Get-VdFollowed $demo) }
            } catch { Send-VdJson $Ctx 200 @{ ok = $false; error = $_.Exception.Message } }
            return
        }
        '^/api/evidence$' {
            # Read-only. For the evidence export: one month, or the accepted-risk changes of one CVE.
            try {
                $cve = ([string]$req.QueryString['cve']).Trim()
                if ($cve) { Send-VdJson $Ctx 200 (Get-VdEvidenceFor 'cve' $cve) }
                else { Send-VdJson $Ctx 200 (Get-VdEvidence ([string]$req.QueryString['month']) ([string]$req.QueryString['demo'] -eq '1')) }
            } catch { Send-VdJson $Ctx 200 @{ ok = $false; error = $_.Exception.Message } }
            return
        }
        '^/api/apistatus$' {
            $s = Get-VdApiStatus $Cfg
            $s['tools'] = @(foreach ($t in $script:VdApiTools) { @{ name = $t.name; path = $t.path; area = $t.area; desc = $t.desc } })
            Send-VdJson $Ctx 200 $s
            return
        }
        '^/api/apikeys$' {
            # Makes or removes a key for the API and the MCP address. A new key is returned once and never kept.
            $b = Read-VdBody $Ctx
            try {
                if ([string]$b['action'] -eq 'remove') { Remove-VdApiKey ([string]$b['id']); Send-VdJson $Ctx 200 @{ ok = $true; apiKeys = @(Get-VdApiKeyList) } }
                elseif ([string]$b['action'] -eq 'names') { Set-VdApiKeyMask ([string]$b['id']) ([bool]$b['mask']); Send-VdJson $Ctx 200 @{ ok = $true; apiKeys = @(Get-VdApiKeyList) } }
                else {
                    $k = New-VdApiKey ([string]$b['name']) ([bool]$b['mask']) @(foreach ($a in $b['areas']) { [string]$a })
                    Send-VdJson $Ctx 200 @{ ok = $true; key = $k.key; apiKeys = @(Get-VdApiKeyList) }
                }
            } catch { Send-VdJson $Ctx 200 @{ ok = $false; error = $_.Exception.Message } }
            return
        }
        '^/api/apimask$' {
            # The real name behind a masked device name. Only on this computer, like the rest of the page.
            try { Send-VdJson $Ctx 200 @{ ok = $true; name = (Find-VdMaskedName ([string]$req.QueryString['id'])) } }
            catch { Send-VdJson $Ctx 200 @{ ok = $false; error = $_.Exception.Message } }
            return
        }
        '^/api/livescan$' {
            # The live check asks devices directly and compares the answers with the inventory. It only reads.
            if ($method -eq 'GET') {
                $s = Get-VdLiveStatus
                $s['enabled'] = [bool]$Cfg.Live.Enabled; $s['max'] = [int]$Cfg.Live.MaxDevices
                Send-VdJson $Ctx 200 $s; return
            }
            $b = Read-VdBody $Ctx
            try {
                if ([string]$b['action'] -eq 'stop') { Send-VdJson $Ctx 200 (Stop-VdLiveScan) }
                else { Send-VdJson $Ctx 200 (Start-VdLiveScan $Cfg @(foreach ($n in $b['names']) { [string]$n }) ([string]$b['title']) ([bool]$b['again'])) }
            } catch { Send-VdJson $Ctx 200 @{ ok = $false; error = $_.Exception.Message } }
            return
        }
        '^/api/livechecks$' {
            # Custom checks: your own questions to a list of devices. They only read. Administrators only.
            try {
                if ($method -eq 'GET') {
                    $set = [string]$req.QueryString['set']; $dev = [string]$req.QueryString['device']
                    if ($dev) { Send-VdJson $Ctx 200 (Get-VdCheckDetail $set $dev) }
                    elseif ($req.QueryString['all']) { Send-VdJson $Ctx 200 @{ ok = $true; details = @(Get-VdCheckDetails $set) } }
                    else { Send-VdJson $Ctx 200 (Get-VdCheckStatus $Cfg $set) }
                    return
                }
                $b = Read-VdBody $Ctx
                switch ([string]$b['action']) {
                    'save' { $x = Save-VdCheckSet $b['set']; Write-VdLog "Check set '$($x.name)' saved by $($who.name)"; Send-VdJson $Ctx 200 @{ ok = $true; set = $x } }
                    'delete' { Remove-VdCheckSet ([string]$b['id']); Write-VdLog "Check set $([string]$b['id']) deleted by $($who.name)"; Send-VdJson $Ctx 200 @{ ok = $true } }
                    'stop' { Send-VdJson $Ctx 200 (Stop-VdCheckRun $Cfg) }
                    'start' { Send-VdJson $Ctx 200 (Start-VdCheckRun $Cfg @(foreach ($n in $b['names']) { [string]$n }) ([string]$b['set']) ([string]$who.name) ([bool]$b['again'])) }
                    'clearhung' { Clear-VdCheckHung; Write-VdLog "The list of devices that hung was cleared by $($who.name)"; Send-VdJson $Ctx 200 @{ ok = $true } }
                    default { Send-VdJson $Ctx 200 @{ ok = $false; error = 'Unknown action.' } }
                }
            } catch { Send-VdJson $Ctx 200 @{ ok = $false; error = $_.Exception.Message } }
            return
        }
        '^/api/ai$' {
            # The plan and the runbook of one CVE, or of one Fix first action. A POST asks the AI model to write one, from what the last run found.
            try {
                if ($method -eq 'POST') {
                    $b = Read-VdBody $Ctx
                    $id = if ($b['fix']) { 'fix:' + ([string]$b['fix']).Trim() } else { ([string]$b['cve']).Trim() }
                    Write-VdLog "AI help: $(([string]$b['kind']) -replace '[^A-Za-z]', '') for $($id -replace '[^A-Za-z0-9:._ -]', '') asked by $($who.name)"
                    Start-VdAiJob $Cfg (Get-VdQueryModel) $id ([string]$b['kind'])
                } elseif ($req.QueryString['fix']) { $id = 'fix:' + ([string]$req.QueryString['fix']).Trim() }
                else { $id = ([string]$req.QueryString['cve']).Trim() }
                # The results are read only when there is a plan to compare, or one can be asked for.
                $qm = $null
                if ($Cfg.Ai.Enabled -or (Get-VdAiNote (Get-VdAiNoteKey $id))) { try { $qm = Get-VdQueryModel } catch { $qm = $null } }
                Send-VdJson $Ctx 200 (Get-VdAiState $Cfg $id $qm)
            } catch { Send-VdJson $Ctx 200 @{ ok = $false; error = $_.Exception.Message } }
            return
        }
        '^/api/apibridge$' {
            # The small program for AI tools that cannot use an HTTP address. It holds no key and no data.
            $Ctx.Response.AddHeader('Content-Disposition', 'attachment; filename="mcp-bridge.ps1"')
            Send-VdBytes $Ctx 200 'text/plain; charset=utf-8' ([IO.File]::ReadAllBytes((Join-Path $script:VdRoot 'web\mcp-bridge.ps1'))) -NoCache
            return
        }
        '^/api/apicert$' {
            if (-not (Test-Path $script:VdApiCertPath)) { Send-VdError $Ctx 404 'No certificate was made here.'; return }
            $Ctx.Response.AddHeader('Content-Disposition', 'attachment; filename="bworld-secure-api.cer"')
            Send-VdBytes $Ctx 200 'application/x-x509-ca-cert' ([IO.File]::ReadAllBytes($script:VdApiCertPath)) -NoCache
            return
        }
        '^/api/events$' {
            # Alerts of the real runs, or of the demo runs. Marking one as handled changes only this list.
            $b = if ($method -eq 'POST') { Read-VdBody $Ctx } else { $null }
            $demo = if ($b) { [bool]$b['demo'] } else { [string]$req.QueryString['demo'] -eq '1' }
            try {
                if ($b) { [void](Set-VdEventAck @($b['ids'] | ForEach-Object { [string]$_ }) ([string]$b['action'] -ne 'unack') $demo ([int]$Cfg.Alerts.KeepDays)) }
                Send-VdJson $Ctx 200 @{ ok = $true; items = @(Get-VdEvents $demo) }
            } catch { Send-VdJson $Ctx 200 @{ ok = $false; error = $_.Exception.Message } }
            return
        }
        '^/api/code$' {
            # The code scan results of the last run. Read-only.
            $f = Join-Path $script:VdData 'code.json'
            if (Test-Path $f) { Send-VdFile $Ctx $f -NoCache } else { Send-VdJson $Ctx 200 @{ none = $true } }
            return
        }
        '^/api/code/libs$' {
            # Which projects use a library, or every library of one project. Read-only.
            $q = ([string]$req.QueryString['q']).Trim(); $pn = -1
            $hasP = [int]::TryParse([string]$req.QueryString['project'], [ref]$pn)
            if (-not $hasP) { $pn = -1 }
            if ($pn -lt 0 -and ($q.Length -lt 2 -or $q.Length -gt 200)) { Send-VdJson $Ctx 200 @{ ok = $false; error = 'Type at least 2 letters of the library name.' }; return }
            try { $r = Find-VdCodeLibs $q $pn $(if ($pn -ge 0) { 5000 } else { 500 }); Send-VdJson $Ctx 200 @{ ok = $true; items = $r.items; more = $r.more } }
            catch { Send-VdJson $Ctx 200 @{ ok = $false; error = $_.Exception.Message } }
            return
        }
        '^/api/sign$' {
            $m = Merge-VdPostedConfig $Cfg (Read-VdBody $Ctx)['config']
            if ($m.errors.Count) { Send-VdJson $Ctx 400 @{ ok = $false; error = ($m.errors -join ' ') }; return }
            try { Send-VdJson $Ctx 200 @{ ok = $true; message = (Invoke-VdSignScripts $m.cfg) } }
            catch { Send-VdJson $Ctx 200 @{ ok = $false; error = $_.Exception.Message } }
            return
        }
        '^/api/update/(check|install|undo)$' {
            $what = $Matches[1]
            $b = Read-VdBody $Ctx
            $m = Merge-VdPostedConfig $Cfg $b['config']
            if ($m.errors.Count) { Send-VdJson $Ctx 400 @{ ok = $false; error = ($m.errors -join ' ') }; return }
            if ($what -ne 'check' -and (Get-VdRunState)['running']) { Send-VdJson $Ctx 409 @{ ok = $false; error = 'A data collection is running. Update when it has finished.' }; return }
            try {
                $r = switch ($what) { 'check' { Get-VdUpdateInfo $m.cfg } 'install' { Install-VdUpdate $m.cfg } 'undo' { Undo-VdUpdate $m.cfg } }
                Send-VdJson $Ctx 200 $r
                if ($what -ne 'check') { $script:Restart = $true }
            } catch {
                Write-VdLog "Update $what failed: $($_.Exception.Message)" 'WARN'
                Send-VdJson $Ctx 200 @{ ok = $false; error = $_.Exception.Message }
            }
            return
        }
        default { Send-VdError $Ctx 404 'Not found' }
    }
}

# ---------------------------------------------------------------- listener loop (localhost only)
$opened = $false
$portWarned = $false
$apiStarted = $false
# Already running, for example without a window? Then only open the browser.
if ($Open) {
    $p0 = [int](Get-VdConfig).Web.Port
    try {
        $who = Invoke-WebRequest -Uri "http://localhost:$p0/api/whoami" -UseBasicParsing -UseDefaultCredentials -TimeoutSec 3 -ErrorAction Stop
        if ($who.Content -match '"ok"\s*:\s*true') {
            Write-Host "Bworld Secure is already running. Opening http://localhost:$p0/ ."
            Start-Process "http://localhost:$p0/"
            exit 0
        }
    } catch { }
}
while ($true) {
    $cfg = Get-VdConfig
    $port = [int]$cfg.Web.Port
    $listener = New-Object System.Net.HttpListener
    $listener.Prefixes.Add("http://localhost:$port/")
    $listener.Prefixes.Add("http://127.0.0.1:$port/")
    # Windows sign-in: the browser proves which Windows account opens the page. No password is typed on http://localhost .
    if ($cfg.Web.SignIn) { $listener.AuthenticationSchemes = [System.Net.AuthenticationSchemes]::IntegratedWindowsAuthentication }
    try { $listener.Start() }
    catch {
        if (-not $portWarned) { Write-VdLog "Could not use port $port : $($_.Exception.Message). Is Bworld Secure already open? Trying again every 15 seconds." 'ERROR'; $portWarned = $true }
        Start-Sleep -Seconds 15
        continue
    }
    $portWarned = $false
    # The read-only API and MCP address run as a second process, on their own port.
    if (-not $apiStarted) { $apiStarted = $true; try { Start-VdApi $cfg } catch { Write-VdLog "The API was not started: $($_.Exception.Message)" 'WARN' } }
    Write-VdLog $(if ($Background) { "Bworld Secure is open at http://localhost:$port/ (no window). Stop it in Settings > This page." } else { "Bworld Secure is open at http://localhost:$port/ . Keep this window open. Close it to stop Bworld Secure." })
    if ($Open -and -not $opened) { Start-Process "http://localhost:$port/"; $opened = $true }
    $script:Rebind = $false
    while ($listener.IsListening -and -not $script:Rebind -and -not $script:Restart -and -not $script:Stop) {
        $task = $listener.GetContextAsync()
        while (-not $task.AsyncWaitHandle.WaitOne(500)) { }
        try { $ctx = $task.GetAwaiter().GetResult() } catch { continue }
        $cfg = Get-VdConfig
        try { Invoke-VdRoute $ctx $cfg }
        catch {
            Write-VdLog "Request $($ctx.Request.HttpMethod) $($ctx.Request.Url.AbsolutePath) failed: $($_.Exception.Message)" 'ERROR'
            try { Send-VdError $ctx 500 $_.Exception.Message } catch { }
        }
    }
    Start-Sleep -Milliseconds 300
    $listener.Stop(); $listener.Close()
    if ($script:Stop) { Stop-VdApi; exit 0 }
    if ($script:Restart) { break }
}

# After an update, run the new Serve.ps1 in this same window. It loads the new scripts.
Write-VdLog "Restarting Bworld Secure..."
Stop-VdApi
& $PSCommandPath -Background:$Background
