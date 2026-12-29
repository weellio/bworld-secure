<#
.SYNOPSIS
  Pulls the latest vulnerability feeds, reads SCCM, Intune and Defender, matches them,
  and writes data\latest.js for the dashboard.
.PARAMETER Demo
  Use a made-up fleet instead of SCCM, Intune and Defender. The feeds are still real.
.PARAMETER DemoSize
  Number of demo devices (default 400).
.PARAMETER UseCache
  Reuse feed files already in data\cache instead of downloading them again (for testing).
#>
param([switch]$Demo, [int]$DemoSize = 400, [switch]$UseCache)

. (Join-Path $PSScriptRoot 'lib\Common.ps1')
. (Join-Path $PSScriptRoot 'lib\Feeds.ps1')
. (Join-Path $PSScriptRoot 'lib\Eol.ps1')
. (Join-Path $PSScriptRoot 'lib\Sccm.ps1')
. (Join-Path $PSScriptRoot 'lib\Intune.ps1')
. (Join-Path $PSScriptRoot 'lib\Defender.ps1')
. (Join-Path $PSScriptRoot 'lib\Local.ps1')
. (Join-Path $PSScriptRoot 'lib\Correlate.ps1')
. (Join-Path $PSScriptRoot 'lib\Demo.ps1')
. (Join-Path $PSScriptRoot 'lib\Tracking.ps1')
. (Join-Path $PSScriptRoot 'lib\Snapshot.ps1')
. (Join-Path $PSScriptRoot 'lib\Events.ps1')
. (Join-Path $PSScriptRoot 'lib\CodePack.ps1')

$script:VdPreferCache = [bool]$UseCache
$lock = Join-Path $script:VdData 'collect.lock'
if (Test-Path $lock) {
    $other = [string](Get-Content $lock -ErrorAction SilentlyContinue)
    $n = 0
    if ([int]::TryParse($other, [ref]$n) -and (Get-Process -Id $n -ErrorAction SilentlyContinue)) {
        Write-Host "A collection is already running (process $n)."
        exit 2
    }
}
Set-Content -Path $lock -Value $PID

$log = Start-VdLog 'collect'
$t0 = Get-Date
# Each step is timed. The times go to the log and to Settings, to show where a run spends its time.
$script:VdSteps = New-Object System.Collections.ArrayList
$script:VdStepName = $null; $script:VdStepAt = $null
function Stop-Step {
    if ($script:VdStepName) { [void]$script:VdSteps.Add(@{ step = $script:VdStepName; seconds = [Math]::Round(((Get-Date) - $script:VdStepAt).TotalSeconds, 1) }) }
    $script:VdStepName = $null
}
function Step([string]$Text) { Stop-Step; $script:VdStepName = $Text; $script:VdStepAt = Get-Date; Write-VdLog $Text; Set-VdStatus @{ phase = $Text } }
function Write-StepTimes {
    Stop-Step
    if (-not $script:VdSteps.Count) { return }
    Write-VdLog 'Time per step:'
    foreach ($s in $script:VdSteps) { Write-VdLog ('  {0,7:N1} s  {1}' -f $s.seconds, $s.step) }
}

try {
    $cfg = Get-VdConfig
    $useDemo = $Demo -or [bool]$cfg.General.DemoMode
    Set-VdStatus @{ state = 'running'; phase = 'Starting'; started = (Get-VdIsoNow); finished = $null; pid = $PID; log = $log; error = $null; demo = $useDemo; steps = @(); seconds = $null }
    Initialize-VdProxy $cfg

    Step 'Starting'
    [void](Initialize-VdFastJson)
    Step 'Downloading the CISA known exploited list'
    $kev = Get-VdKev
    Write-VdLog "KEV: $($kev.Map.Count) entries (catalog $($kev.Version))"

    Step 'Downloading Microsoft security updates'
    $msrc = Get-VdMsrc -Months ([int]$cfg.General.MsrcMonths)
    Write-VdLog "MSRC: $($msrc.Vulns.Count) CVEs, $($msrc.OsFix.Count) Windows versions, $($msrc.KbIndex.Count) KBs"
    $osMonths = [int]$cfg.General.MsrcMonths
    try { $osMonths = Update-VdOsMonths $msrc (Join-Path $script:VdData 'os-months.json'); Write-VdLog "MSRC: months behind is counted over $osMonths months" }
    catch { Write-VdLog "MSRC: the older months were not kept: $($_.Exception.Message)" 'WARN' }

    Step 'Downloading NVD version data (a few minutes without an API key)'
    $nvd = Get-VdNvd $cfg
    Write-VdLog "NVD: $($nvd.Map.Count) CVEs with product data"

    # New CVEs wait days or weeks for NVD product data. The CVE record itself has it on the first day.
    $cveorg = @{ Enabled = $false; Added = 0; Filled = 0; NoVersion = 0; Versioned = 0; Days = 0; Errors = @() }
    if ($cfg.General.CveOrgEnabled) {
        Step 'Downloading CVE.org product data for new CVEs'
        try { $cveorg = Get-VdCveOrg -Cfg $cfg -NvdMap $nvd.Map -MsrcVulns $msrc.Vulns }
        catch { $cveorg.Enabled = $true; $cveorg.Errors = @($_.Exception.Message); Write-VdLog "CVE.org failed: $($_.Exception.Message)" 'WARN' }
        Write-VdLog "CVE.org: $($cveorg.Days) daily files read. $($cveorg.Added) new CVEs that NVD has not listed yet, and product data for $($cveorg.Filled) CVEs that NVD lists without any"
        if ($cveorg.NoVersion) { Write-VdLog "CVE.org: $($cveorg.NoVersion) of those records give no version to compare. A device with that software is listed as possible, not as vulnerable" }
    }

    $eol = @{ Enabled = $false; Products = @{}; Error = $null; Fresh = 0; Cached = 0; Seed = 0 }
    if ($cfg.General.EolEnabled) {
        Step 'Downloading end of support dates'
        try { $eol = Get-VdEol $cfg } catch { $eol.Enabled = $true; $eol.Error = [string]$_.Exception.Message }
        if ($eol.Error) { Write-VdLog "End of support: endoflife.date was not read: $($eol.Error)" 'WARN' }
        Write-VdLog "End of support: dates for $($eol.Products.Count) products ($($eol.Fresh) downloaded, $($eol.Cached) from the saved copy, $($eol.Seed) from the built-in list)"
    }

    # ---- inventory sources (Defender last, so it merges onto SCCM and Intune devices)
    $sources = New-Object System.Collections.ArrayList
    $srcStatus = New-Object System.Collections.ArrayList
    $addStatus = { param($name, $kind, $ok, $count, $err, $warn) [void]$srcStatus.Add(@{ name = $name; kind = $kind; ok = $ok; devices = $count; error = $err; warnings = @($warn) }) }
    if ($useDemo) {
        Step "Building the demo fleet ($DemoSize devices)"
        foreach ($s in (New-VdDemoSources $msrc $nvd.Map $DemoSize)) { [void]$sources.Add($s); & $addStatus $s.name $s.demoOf $true $s.devices.Count $null @() }
    } else {
        $readers = @(
            @{ on = $cfg.Sccm.Enabled; name = 'SCCM'; kind = 'sccm'; step = 'Reading SCCM inventory'; fn = { Get-VdSccmInventory $cfg } },
            @{ on = $cfg.Local.Enabled; name = 'This computer'; kind = 'local'; step = 'Reading this computer'; fn = { Get-VdLocalInventory $cfg } },
            @{ on = $cfg.Intune.Enabled; name = 'Intune'; kind = 'intune'; step = 'Reading Intune inventory'; fn = { Get-VdIntuneInventory $cfg } },
            @{ on = $cfg.Defender.Enabled; name = 'Defender'; kind = 'defender'; step = 'Reading Defender vulnerability data'; fn = { Get-VdDefenderInventory $cfg } }
        )
        foreach ($rd in $readers) {
            if (-not $rd.on) { continue }
            Step $rd.step
            try { $s = & $rd.fn; [void]$sources.Add($s); & $addStatus $rd.name $rd.kind $true $s.devices.Count $null $s.warnings }
            catch { Write-VdLog "$($rd.name) failed: $($_.Exception.Message)" 'ERROR'; & $addStatus $rd.name $rd.kind $false 0 $_.Exception.Message @() }
        }
    }

    Step 'Matching devices to vulnerabilities'
    $res = Invoke-VdCorrelate -Sources $sources -Msrc $msrc -Nvd $nvd.Map -Cfg $cfg -Eol $eol

    $wanted = @{}
    foreach ($g in $res.groups) { foreach ($c in $g.c.Keys) { $wanted[$c] = 1 }; foreach ($c in $g.p.Keys) { $wanted[$c] = 1 } }

    Step 'Adding EPSS exploit likelihood scores'
    $epss = Get-VdEpss -Wanted $wanted

    Step 'Writing dashboard data'
    $dfMeta = @{}
    foreach ($s in $sources) { if ($s.cveMeta) { foreach ($k in $s.cveMeta.Keys) { $dfMeta[$k] = $s.cveMeta[$k] } } }
    $sevRank = @{ 'Critical' = 4; 'High' = 3; 'Medium' = 2; 'Low' = 1; 'Unknown' = 0 }

    # Rules for the detection script on each CVE page: which app names, version ranges and
    # Defender versions make a computer vulnerable. Windows builds come from the MSRC tables.
    $appRule = @{}; $dfRule = @{}
    foreach ($g in $res.groups) {
        if ($g.k -eq 'app') {
            $keys = @(([string]$g.cpe).Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ })
            foreach ($cve in @($g.c.Keys) + @($g.p.Keys)) {
                if (-not $appRule.ContainsKey($cve)) { $appRule[$cve] = @{} }
                foreach ($k in $keys) { if (-not $appRule[$cve].ContainsKey($k)) { $appRule[$cve][$k] = @{} }; $appRule[$cve][$k][[string]$g.l] = 1 }
            }
        } elseif ($g.k -eq 'dfd' -and [string]$g.prod -notmatch '^Windows') {
            foreach ($cve in $g.c.Keys) {
                if (-not $dfRule.ContainsKey($cve)) { $dfRule[$cve] = @{} }
                if (-not $dfRule[$cve].ContainsKey($g.prod)) { $dfRule[$cve][$g.prod] = @{} }
                if ($g.v) { $dfRule[$cve][$g.prod][[string]$g.v] = 1 }
            }
        }
    }
    $osKb = @{}; foreach ($fk in $msrc.OsKb.Keys) { $osKb[$fk] = [string]$msrc.OsKb[$fk].kb }
    # NVD names Windows versions by CPE product (windows_10_22h2). Map each name to our version keys (client|10.0.19045).
    $cpeFk = @{}
    foreach ($fk in $msrc.OsCpe.Keys) { foreach ($cn in $msrc.OsCpe[$fk].Keys) { if (-not $cpeFk.ContainsKey($cn)) { $cpeFk[$cn] = @{} }; $cpeFk[$cn][$fk] = 1 } }
    foreach ($fk in $script:VdWinBuilds.Keys) { $cn = $script:VdWinBuilds[$fk][1]; if (-not $cpeFk.ContainsKey($cn)) { $cpeFk[$cn] = @{} }; $cpeFk[$cn][$fk] = 1 }

    Write-VdLog "Writing: details for $($wanted.Count) vulnerabilities"
    $vout = @{}
    foreach ($cve in $wanted.Keys) {
        $ms = $msrc.Vulns[$cve]; $nv = $nvd.Map[$cve]; $kv = $kev.Map[$cve]; $ep = $epss.Map[$cve]; $dm = $dfMeta[$cve]
        $title = if ($ms -and $ms.title) { $ms.title } elseif ($kv) { $kv.name } elseif ($nv -and $nv['desc']) { $s = [string]$nv['desc']; if ($s.Length -gt 110) { $s.Substring(0, 107) + '...' } else { $s } } else { '' }
        $sev = 'Unknown'
        if ($ms -and $ms.sev -ne 'Unknown') { $sev = $ms.sev } elseif ($nv -and $nv['sev']) { $sev = [string]$nv['sev'] } elseif ($dm -and $dm.sev) { $sev = ConvertTo-VdSeverity $dm.sev $null }
        $cvss = $null
        if ($ms -and $null -ne $ms.cvss) { $cvss = $ms.cvss }
        if ($nv -and $null -ne $nv['cvss'] -and ($null -eq $cvss -or [double]$nv['cvss'] -gt $cvss)) { $cvss = [double]$nv['cvss'] }
        if ($null -eq $cvss -and $dm -and $dm.cvss) { $cvss = [double]$dm.cvss }
        if ($sev -eq 'Unknown' -and $null -ne $cvss) { $sev = ConvertTo-VdSeverity '' $cvss }
        if (-not $sevRank.ContainsKey($sev)) { $sev = 'Unknown' }
        $src = @(); if ($ms) { $src += 'msrc' }; if ($nv) { $src += $(if ([string]$nv['via'] -eq 'cveorg') { 'cveorg' } else { 'nvd' }) }; if ($kv) { $src += 'kev' }; if ($dm) { $src += 'defender' }
        $prod = if ($ms -and $ms.products.Count) { (@($ms.products.Keys) | Sort-Object | Select-Object -First 3) -join '; ' } elseif ($kv) { "$($kv.vendor) $($kv.product)" } else { '' }
        $dx = if ($dm) { [string]$dm.expl } else { '' }
        # A variable keeps a one-item list as a list; $(if ...) would unwrap it to a plain value.
        [object[]]$kbList = @(); if ($ms) { $kbList = @($ms.kbs.Keys) }
        $v = @{ t = $title; sev = $sev; cvss = $cvss; src = $src; prod = $prod; dx = $dx
            x = [bool](($ms -and $ms.exploited) -or $kv -or $dx -match 'Verified|InKit')
            pub = $(if ($ms -and $ms.published) { $ms.published } elseif ($nv) { [string]$nv['published'] } else { $null })
            kb = $kbList; desc = $(if ($kv -and $kv.desc) { $kv.desc } elseif ($nv) { [string]$nv['desc'] } else { '' }) }
        if ($ep) { $v.epss = $ep[0]; $v.pct = $ep[1] }
        # Detection rules. of: first fixed UBR per Windows version. ar: app names and affected version ranges. df: Defender versions.
        $of = @{}; foreach ($fk in $msrc.OsFix.Keys) { $u = $msrc.OsFix[$fk][$cve]; if ($null -ne $u) { $of[$fk] = [int]$u } }
        if ($of.Count) { $v.of = $of }
        # on: affected full-build ranges from NVD, per Windows version. Covers CVEs older than the MSRC months read.
        if ($nv) {
            $on = @{}
            foreach ($e in $nv['cpes']) {
                if ([string]$e['part'] -ne 'o' -or [string]$e['vendor'] -ne 'microsoft') { continue }
                $fks = $cpeFk[[string]$e['product']]
                if (-not $fks) { continue }
                $r = @([string]$e['vsi'], [string]$e['vse'], [string]$e['vei'], [string]$e['vee'], '')
                if (-not ($r[0] -or $r[1] -or $r[2] -or $r[3])) { continue }
                foreach ($fk in $fks.Keys) { if (-not $on.ContainsKey($fk)) { $on[$fk] = New-Object System.Collections.ArrayList }; [void]$on[$fk].Add($r) }
            }
            if ($on.Count) { $v.on = $on }
        }
        if ($appRule.ContainsKey($cve)) {
            $ar = New-Object System.Collections.ArrayList
            foreach ($k in $appRule[$cve].Keys) {
                $ranges = New-Object System.Collections.ArrayList
                if ($nv) {
                    foreach ($e in $nv['cpes']) {
                        if ([string]$e['part'] -ne 'a' -or "$($e['vendor']):$($e['product'])" -ne $k) { continue }
                        $r = @([string]$e['vsi'], [string]$e['vse'], [string]$e['vei'], [string]$e['vee'], [string]$e['ver'])
                        if ($r[0] -or $r[1] -or $r[2] -or $r[3] -or ($r[4] -and $r[4] -ne '*' -and $r[4] -ne '-')) { [void]$ranges.Add($r) }
                    }
                }
                [void]$ar.Add(@{ k = $k; n = @($appRule[$cve][$k].Keys); r = $ranges.ToArray() })
            }
            $v.ar = $ar.ToArray()
        }
        if ($dfRule.ContainsKey($cve)) { $v.df = @($dfRule[$cve].Keys | ForEach-Object { @{ p = $_; v = @($dfRule[$cve][$_].Keys) } }) }
        if ($kv) { $v.kev = @{ a = $kv.added; d = $kv.due; r = $kv.ransom; act = $kv.action } }
        $vout[$cve] = $v
    }

    $gout = New-Object System.Collections.ArrayList
    $gHasC = @{}; $gHasKev = @{}
    foreach ($g in $res.groups) {
        $c = @($g.c.Keys); $p = @($g.p.Keys)
        $hk = $false; foreach ($x in $c) { if ($kev.Map.ContainsKey($x)) { $hk = $true; break } }
        $gHasC[$g.id] = ($c.Count -gt 0); $gHasKev[$g.id] = $hk
        $o = @{ k = $g.k; l = $g.l; v = $g.v; prod = $g.prod; fix = $g.fix; c = $c; p = $p }
        if ($g.k -eq 'os') { $o.st = $g.st; $o.mb = $g.mb; if ($g.mbx) { $o.mbx = $true } }
        if ($g.kb) { $o.kb = [string]$g.kb; if ($g.rs) { $o.rs = $true } }
        # For "Why this device is listed": the publisher the inventory gives, and the NVD product the name matched.
        if ($g.pub) { $o.pub = [string]$g.pub }; if ($g.cpe) { $o.cpe = [string]$g.cpe }
        [void]$gout.Add($o)
    }

    # Direct download links for the KBs on the page, from SCCM's own update catalog (read-only).
    $kbFiles = @{}; $kbFilesError = $null
    $pageKbs = @($res.groups | Where-Object { $_.kb } | ForEach-Object { [string]$_.kb } | Sort-Object -Unique)
    if (-not $useDemo -and $cfg.Sccm.Enabled -and $pageKbs.Count) {
        Step 'Reading update download links from SCCM'
        try { $kbFiles = Get-VdSccmUpdateFiles $cfg $pageKbs; Write-VdLog "SCCM: download links found for $($kbFiles.Count) of $($pageKbs.Count) KBs" }
        catch { $kbFilesError = $_.Exception.Message; Write-VdLog "SCCM download links not read: $kbFilesError" 'WARN' }
    }

    # SCCM deployments of those KBs, and why devices still miss them (read-only).
    $deploy = @{}; $deployError = $null
    if ($pageKbs.Count) {
        if ($useDemo) { $deploy = New-VdDemoDeployStatus $res $pageKbs }
        elseif ($cfg.Sccm.Enabled) {
            Step 'Reading update deployment status from SCCM'
            try {
                $sccmSrc = @($sources | Where-Object { $_.kind -eq 'sccm' })[0]
                $deploy = Get-VdSccmDeployStatus $cfg $pageKbs $(if ($sccmSrc) { $sccmSrc.resIds } else { $null })
            }
            catch { $deployError = $_.Exception.Message; Write-VdLog "SCCM deployment status not read: $deployError" 'WARN' }
        }
    }

    Step 'Counting devices and due dates'
    Write-VdLog "Writing: $($res.devices.Count) devices"
    $collIdx = @{}; $collNames = New-Object System.Collections.ArrayList
    $gDevs = @{}
    $stale = (Get-Date).ToUniversalTime().AddDays(- [int]$cfg.General.StaleDays).ToString('yyyy-MM-ddTHH:mm:ss')
    $dout = New-Object System.Collections.ArrayList
    $sum = @{ devices = 0; exposed = 0; kevDevices = 0; current = 0; windows = 0 }
    $watchPatterns = @(ConvertTo-VdWatchPatterns ([string]$cfg.Alerts.Watch)); $watchKev = @{}
    $eolDevs = @{}
    foreach ($d in $res.devices) {
        $gids = [int[]]@($d.groups.Keys); [Array]::Sort($gids)
        $ci = @()
        foreach ($cn in @($d.coll)) {
            if (-not $cn) { continue }
            if (-not $collIdx.ContainsKey($cn)) { $collIdx[$cn] = $collNames.Count; [void]$collNames.Add($cn) }
            $ci += $collIdx[$cn]
        }
        $o = @{ n = $d.name; src = @($d.src.Keys | Sort-Object); os = $d.osName; b = $d.build; pl = $d.platform; srv = [bool]$d.isServer
            u = $d.user; ls = $d.lastSeen; sn = $d.serial; m = $d.model; cmp = $d.compliance; mg = $d.mgmt; site = $d.site; dept = $d.dept; coll = $ci; g = $gids
            dh = $d.dfHealth; dx = $d.dfExposure }
        if ($null -ne $d.osGroup) { $o.og = $d.osGroup }
        # Owner details: only written when known, to keep the data file small.
        if ($d.owner) { $o.own = $d.owner }; if ($d.title) { $o.ttl = $d.title }; if ($d.office) { $o.ofc = $d.office }
        if ($d.mgr) { $o.mgr = $d.mgr }; if ($d.ou -and $d.ou -ne $d.dept) { $o.ou = $d.ou }
        if ($d.ring) { $o.rg = $d.ring }; if ($d.ringState) { $o.rgs = $d.ringState }
        # Update health: a waiting restart, free disk space and the last update scan. Only written when known.
        if ($d.ub -and $d.ub.Count) { $o.ub = $d.ub }
        # End of support: the numbers of the items in meta.eol that this device has.
        $eids = @(); if ($d.eol -and $d.eol.Count) { $eids = [int[]]@($d.eol.Keys); [Array]::Sort($eids); $o.e = $eids }
        # Only for a device in more than one inventory: which one reported each app. Same order as g.
        if ($d.gsrc -and $d.gsrc.Count -and $d.src.Count -gt 1) { $o.gs = [int[]]@(foreach ($gid in $gids) { [int]$d.gsrc[$gid] }) }
        [void]$dout.Add($o)
        if ($d.lastSeen -and ([string]$d.lastSeen -lt $stale)) { continue }
        foreach ($gid in $gids) { if (-not $gDevs.ContainsKey($gid)) { $gDevs[$gid] = New-Object System.Collections.ArrayList }; [void]$gDevs[$gid].Add($dout.Count - 1) }
        $sum.devices++
        foreach ($ei in $eids) { $eolDevs[$ei] = 1 + [int]$eolDevs[$ei] }
        $anyC = $false; $anyK = $false
        foreach ($gid in $gids) { if ($gHasC[$gid]) { $anyC = $true }; if ($gHasKev[$gid]) { $anyK = $true } }
        if ($anyC) { $sum.exposed++ }; if ($anyK) { $sum.kevDevices++ }
        # Watched devices: the known exploited CVEs on each, for the alerts.
        if ($watchPatterns.Count -and $d.name -and (Test-VdWatched ([string]$d.name) $watchPatterns)) {
            $wk = @{}
            foreach ($gid in $gids) { if ($gHasKev[$gid]) { foreach ($x in $res.groups[$gid].c.Keys) { if ($kev.Map.ContainsKey($x)) { $wk[$x] = 1 } } } }
            $watchKev[[string]$d.name] = @($wk.Keys | Sort-Object)
        }
        if ($d.platform -eq 'Windows') { $sum.windows++; if ($null -ne $d.osGroup -and $res.groups[$d.osGroup].st -eq 'current') { $sum.current++ } }
    }
    $fleetCves = @{}; $fleetKev = @{}
    foreach ($g in $res.groups) { foreach ($x in $g.c.Keys) { $fleetCves[$x] = 1; if ($kev.Map.ContainsKey($x)) { $fleetKev[$x] = 1 } } }
    $sum.cves = $fleetCves.Count; $sum.kevCves = $fleetKev.Count

    # How long each CVE has been open, and when it is due (your fix-time targets, or the CISA date if sooner).
    $pub = @{}; foreach ($cve in $vout.Keys) { $pub[$cve] = $vout[$cve].pub }
    $cveInfo = @{}
    foreach ($cve in $fleetCves.Keys) {
        $v = $vout[$cve]; if (-not $v) { continue }
        $t = [string]$v.t; if ($t.Length -gt 90) { $t = $t.Substring(0, 90) }
        $cveInfo[$cve] = @([string]$v.sev, $(if ($v.kev) { [string]$v.kev.d } else { '' }), $t)
    }
    $age = Update-VdAge $fleetCves $pub $useDemo $cveInfo
    $sla = @{ Critical = [int]$cfg.Report.SlaCritical; High = [int]$cfg.Report.SlaHigh; Medium = [int]$cfg.Report.SlaMedium; Low = [int]$cfg.Report.SlaLow; Unknown = [int]$cfg.Report.SlaLow }
    $todayS = (Get-Date).ToString('yyyy-MM-dd'); $overdue = 0; $dueSet = @{}
    $soonS = (Get-Date).AddDays(7).ToString('yyyy-MM-dd'); $dueSoon = 0
    $accCve = @{}; foreach ($a in @(Get-VdAccepted)) { if ($a['kind'] -eq 'cve' -and [string]$a['until'] -ge $todayS) { $accCve[([string]$a['key']).ToUpperInvariant()] = 1 } }
    foreach ($cve in $fleetCves.Keys) {
        $fs = [string]$age.open[$cve]
        if (-not $fs -or -not $vout.ContainsKey($cve)) { continue }
        $v = $vout[$cve]; $v.fs = $fs
        $due = ([datetime]::ParseExact($fs, 'yyyy-MM-dd', $null)).AddDays($sla[[string]$v.sev]).ToString('yyyy-MM-dd')
        if ($v.kev -and $v.kev.d -and [string]$v.kev.d -lt $due) { $due = [string]$v.kev.d }
        if ($due -lt $todayS -and -not $accCve.ContainsKey($cve.ToUpperInvariant())) { $overdue++; $dueSet[$cve] = 1 }
        elseif ($due -le $soonS -and -not $accCve.ContainsKey($cve.ToUpperInvariant())) { $dueSoon++ }
    }
    # Devices per Fix first action, kept from run to run for the fixes you follow.
    $follow = @()
    try {
        $accDev = @{}; foreach ($a in @(Get-VdAccepted)) { if ($a['kind'] -eq 'device' -and [string]$a['until'] -ge $todayS) { $accDev[([string]$a['key']).ToLowerInvariant()] = 1 } }
        $devNames = @(foreach ($o in $dout) { [string]$o.n })
        $fixCounts = Get-VdFixCounts $res.groups $gDevs $devNames $kev.Map $accCve $accDev
        $follow = @(Update-VdFixCounts $fixCounts $useDemo)
        Write-VdLog "Fix first: $($fixCounts.Count) actions counted, $($follow.Count) followed"
    } catch { Write-VdLog "Fix counts not kept: $($_.Exception.Message)" 'WARN' }
    # End of support in the next 90 days, for the email. Only what is on a device in view counts.
    $eolSoon = -1
    if ($eol.Enabled) {
        $eolSoon = 0; $eolPast = 0; $soon90 = (Get-Date).AddDays(90).ToString('yyyy-MM-dd')
        for ($i = 0; $i -lt @($res.eol).Count; $i++) {
            if (-not $eolDevs[$i]) { continue }
            $e = [string]$res.eol[$i].e
            if ($e -eq 'ended' -or $e -lt $todayS) { $eolPast++ } elseif ($e -le $soon90) { $eolSoon++ }
        }
        Write-VdLog "End of support: $(@($res.eol).Count) product versions on devices, $eolPast past their date, $eolSoon end in the next 90 days"
    }
    $checks = Get-VdDataChecks $sources $res $cfg
    foreach ($c in $checks) { Write-VdLog "Check: $c" 'WARN' }

    # Status lines for support. They hold counts and public product names only: no device, user or server name.
    try {
        Write-VdLog "Status: Bworld Secure $script:VdVersion, PowerShell $($PSVersionTable.PSVersion), demo data $(if ($useDemo) { 'on' } else { 'off' })"
        foreach ($s in $sources) {
            $kind = if ($s.demoOf) { "$($s.demoOf) (demo)" } else { [string]$s.kind }
            $withId = @($s.devices | Where-Object { $_.aadId }).Count; $withSn = @($s.devices | Where-Object { $_.serial }).Count
            Write-VdLog "Status: source $kind - $($s.devices.Count) devices, $withId with an Entra device ID, $withSn with a serial number, $(@($s.distinctApps).Count) app versions"
        }
        Write-VdLog "Status: devices - $($res.devices.Count) after the merge, $($sum.devices) in view, $($res.join.multi) in more than one source (joined by Entra device ID $($res.join.aad), serial number $($res.join.serial), name $($res.join.name))"
        Write-VdLog "Status: apps - $($res.appVersions) app versions, $($res.appNames) app names, $($res.noMatchNames) names match no product, $($res.appHits) app versions have a CVE or a possible match"
        Write-VdLog "Status: results - $($fleetCves.Count) CVEs on devices, $($fleetKev.Count) known exploited, $($res.groups.Count) software and system groups, $($sum.exposed) devices with a CVE"
        Write-VdLog "Status: feeds - CISA $($kev.Map.Count), Microsoft $($msrc.Vulns.Count), NVD and CVE.org $($nvd.Map.Count) (CVE.org added $($cveorg.Added), filled $($cveorg.Filled), no version $($cveorg.NoVersion), versions added $([int]$cveorg.Versioned))"
        $pf = Get-VdPossibleFacts $res.groups $gDevs $nvd.Map 15
        Write-VdLog "Status: possible matches - $($pf.cves) CVEs on $($pf.devices) devices, from $($pf.products) products"
        foreach ($r in $pf.rows) {
            Write-VdLog ('Status: possible   {0,6} devices {1,5} CVEs (NVD {2}, CVE.org {3}) {4,3} versions{5}  {6}' -f $r.devices, $r.cves, $r.nvd, $r.cveorg, $r.versions, $(if ($r.noVersion) { ", $($r.noVersion) with no version in the inventory" } else { '' }), $r.product)
        }
    } catch { Write-VdLog "Status lines not written: $($_.Exception.Message)" 'WARN' }

    $meta = @{
        generated = (Get-VdIsoNow); demo = $useDemo; staleDays = [int]$cfg.General.StaleDays; seconds = [int]((Get-Date) - $t0).TotalSeconds
        feeds = @{
            kev = @{ count = $kev.Map.Count; version = $kev.Version; cached = $kev.FromCache; error = $kev.Error }
            msrc = @{ docs = @($msrc.Docs | ForEach-Object { $_.title }); cves = $msrc.Vulns.Count; errors = @($msrc.Errors) }
            nvd = @{ count = $nvd.Map.Count; errors = @($nvd.Errors); cached = @($nvd.Cached); recentDays = [int]$cfg.General.NvdRecentDays }
            cveorg = @{ enabled = [bool]$cveorg.Enabled; added = [int]$cveorg.Added; filled = [int]$cveorg.Filled; noVersion = [int]$cveorg.NoVersion; errors = @($cveorg.Errors) }
            epss = @{ date = $epss.Date; error = $epss.Error }
        }
        sources = @($srcStatus); summary = $sum; collections = $collNames.ToArray()
        kbFiles = $kbFiles; kbFilesError = $kbFilesError
        osLabels = $msrc.OsLabel; osKb = $osKb
        deploy = $deploy; deployError = $deployError
        age = @{ start = $age.start; mttr = $age.mttr; closed90 = $age.closed90; fixed = @($age.fixed) }
        unmatched = @($res.unmatched); appNames = [int]$res.appNames; join = $res.join
        rings = @($sources | Where-Object { $_.rings } | ForEach-Object { $_.rings })
        sla = $sla; checks = $checks; accepted = @(Get-VdAccepted); watch = $watchPatterns; follow = $follow
        eol = @{ enabled = [bool]$eol.Enabled; items = @($res.eol); error = $eol.Error }; osMonths = $osMonths
    }
    $out = @{ meta = $meta; vulns = $vout; groups = $gout; devices = $dout }
    Step 'Writing the results file'
    Write-VdLog ('Writing: the results file' + $(if ($script:VdFastJson) { '' } else { ' (slow writer: this server does not allow the fast one)' }))
    Write-VdTextFile (Join-Path $script:VdData 'latest.js') ('window.VULNDASH = ' + (ConvertTo-VdJson $out) + ';')

    # One summary point per day for the trend lines. Demo and real runs are kept apart.
    $histPath = Join-Path $script:VdData 'history.json'
    $hist = Read-VdJsonFile $histPath
    $today = (Get-Date).ToString('yyyy-MM-dd')
    $keep = New-Object System.Collections.ArrayList
    $cut = (Get-Date).AddDays(- [int]$cfg.General.HistoryDays).ToString('yyyy-MM-dd')
    foreach ($h in @($hist)) { if ($h -and $h['date'] -ne $today -and $h['date'] -ge $cut -and [bool]$h['demo'] -eq $useDemo) { [void]$keep.Add($h) } }
    [void]$keep.Add(@{ date = $today; demo = $useDemo; devices = $sum.devices; exposed = $sum.exposed; kevDevices = $sum.kevDevices; cves = $sum.cves; kevCves = $sum.kevCves; current = $sum.current; windows = $sum.windows })
    Write-VdJsonFile $histPath $keep.ToArray()
    Write-VdTextFile (Join-Path $script:VdData 'history.js') ('window.VULNDASH_HISTORY = ' + (ConvertTo-VdJson $keep.ToArray()) + ';')

    $cveGroups = @{}
    foreach ($g in $res.groups) { foreach ($x in $g.c.Keys) { if (-not $cveGroups.ContainsKey($x)) { $cveGroups[$x] = New-Object System.Collections.ArrayList }; [void]$cveGroups[$x].Add($g.id) } }
    $countFn = { param($cve) $u = @{}; foreach ($gid in $cveGroups[$cve]) { foreach ($di in $gDevs[$gid]) { $u[$di] = 1 } }; $u.Count }
    $badSources = @($srcStatus | Where-Object { -not $_.ok } | ForEach-Object { "$($_.name) was not read: $($_.error)" })

    # Alerts: what changed since the last run. Sent on to a SIEM when that is switched on.
    Step 'Updating alerts'
    try {
        $newEvents = Update-VdEvents $vout $sum $fleetCves $fleetKev $countFn $watchKev $dueSet $badSources $cfg $useDemo
        Write-VdLog "Alerts: $(@($newEvents).Count) new"
        if ($cfg.Siem.Enabled -or $cfg.Siem.WriteFile) {
            if ($useDemo) { Write-VdLog 'Alerts: not sent to the SIEM, because this run used demo data.' }
            elseif (@($newEvents).Count) {
                Step 'Sending alerts to the SIEM'
                try { Write-VdLog ('Alerts: ' + (Send-VdSiemEvents $cfg $newEvents)) }
                catch { Write-VdLog "Alerts not sent to the SIEM: $($_.Exception.Message)" 'WARN' }
            }
        }
    } catch { Write-VdLog "Alerts not updated: $($_.Exception.Message)" 'WARN' }

    # Code scan: the library advisory pack, the kit for other people, and the results that came back.
    if ($useDemo -or $cfg.Code.Enabled) {
        if ($useDemo) { Step 'Code scan: building the demo results' }
        try {
            $codeSets = @(); $codeNotes = @(); $codeIndex = $null; $codeAgg = New-VdCodeLibAgg
            $codeApproved = @(ConvertTo-VdCodeHosts ([string]$cfg.Code.ApprovedHosts))
            if ($useDemo) { $codeSets = @(New-VdDemoCodeResults $codeAgg); $codeApproved = @('github.com/contoso', 'dev.azure.com/contoso') }
            else {
                Step 'Code scan: updating the library advisories'
                $codeIndex = Update-VdCodePack $kev.Map $script:VdPreferCache
                $kit = ([string]$cfg.Code.KitPath).Trim()
                if ($kit) {
                    Step 'Code scan: writing the kit and reading the results'
                    try { [void](Publish-VdCodeKit $cfg) } catch { $codeNotes += "The kit was not written: $($_.Exception.Message)"; Write-VdLog "Code scan: kit not written: $($_.Exception.Message)" 'WARN' }
                    $codeSets += @(Get-VdCodeResults (Join-Path $kit 'results') ([int]$cfg.Code.KeepDays) $codeAgg)
                }
                $folders = @(ConvertTo-VdCodeFolders ([string]$cfg.Code.Folders))
                if ($folders.Count) {
                    Step 'Code scan: scanning the company code folders'
                    $have = @($folders | Where-Object { Test-Path -LiteralPath $_ })
                    foreach ($f in $folders) { if ($have -notcontains $f) { $codeNotes += "Folder not found: $f" } }
                    if ($have.Count) {
                        try { $own = Invoke-VdCodeScan $have $codeAgg; if ($own) { $codeSets += $own } }
                        catch { $codeNotes += "The company code folders were not scanned: $($_.Exception.Message)"; Write-VdLog "Code scan: folders not scanned: $($_.Exception.Message)" 'WARN' }
                    }
                }
            }
            $nOut = Set-VdCodeWhere $codeSets $codeApproved
            Write-VdCodeData $codeSets $codeIndex $useDemo $codeNotes $codeApproved $codeAgg
            $np = 0; foreach ($s in $codeSets) { $np += @($s.projects).Count }
            Write-VdLog "Code scan: $np projects from $(@($codeSets).Count) computers, $($codeAgg.libs.Count) libraries, $nOut outside approved places"
            $codeEvents = Get-VdCodeAlerts $codeSets $useDemo
            if (@($codeEvents).Count) {
                Add-VdEvents $codeEvents $useDemo ([int]$cfg.Alerts.KeepDays)
                if (-not $useDemo -and ($cfg.Siem.Enabled -or $cfg.Siem.WriteFile)) { try { Write-VdLog ('Code scan alerts: ' + (Send-VdSiemEvents $cfg $codeEvents)) } catch { Write-VdLog "Code scan alerts not sent to the SIEM: $($_.Exception.Message)" 'WARN' } }
            }
        } catch { Write-VdLog "Code scan failed: $($_.Exception.Message)" 'WARN' }
    }

    # Daily email: what changed since the last run.
    if ($cfg.Email.Enabled) {
        Step 'Sending the email summary'
        try {
            $dg = Get-VdDigest $vout $sum $fleetCves $countFn $useDemo
            if ($dg.first) { Write-VdLog 'Email: first run with email on. The summary starts with the next run.' }
            elseif ($cfg.Email.SendWhen -eq 'Changes' -and -not $dg.newKev.Count -and -not $dg.newCve.Count) { Write-VdLog 'Email: no new vulnerabilities, so no email (Settings: only when something is new).' }
            else {
                $mail = New-VdDigestMail $dg $sum $age $overdue $cfg $useDemo $dueSoon $eolSoon
                Write-VdLog ('Email: ' + (Send-VdMail $cfg $mail.subject $mail.html))
            }
        } catch { Write-VdLog "Email not sent: $($_.Exception.Message)" 'WARN' }
    }

    # Read-only copy for other people, when it is switched on in Settings.
    if ($cfg.Snapshot.Enabled) {
        if ($useDemo) { Write-VdLog 'Read-only copy: skipped, because this run used demo data.' }
        else {
            Step 'Writing the read-only copy'
            try { [void](Publish-VdSnapshot $cfg) }
            catch {
                Write-VdLog "Read-only copy not written: $($_.Exception.Message)" 'WARN'
                Send-VdProblemMail $cfg 'the read-only copy was not written' @([string]$_.Exception.Message) $useDemo
            }
        }
    }

    # A source that was not read: the run finished, but its devices are missing from the results.
    if ($badSources.Count) { Send-VdProblemMail $cfg 'a source was not read' $badSources $useDemo }

    Write-StepTimes
    $secs = [int]((Get-Date) - $t0).TotalSeconds
    $msg = "Done in $secs s. $($sum.devices) active devices, $($sum.exposed) with at least one CVE, $($sum.kevDevices) with a known exploited CVE."
    Write-VdLog $msg
    Set-VdStatus @{ state = 'done'; phase = $msg; finished = (Get-VdIsoNow); steps = $script:VdSteps.ToArray(); seconds = $secs }
    $code = 0
} catch {
    $err = "$($_.Exception.Message) (line $($_.InvocationInfo.ScriptLineNumber) in $(Split-Path -Leaf $_.InvocationInfo.ScriptName))"
    Write-VdLog $err 'ERROR'
    try { Write-StepTimes } catch { }
    Set-VdStatus @{ state = 'error'; phase = 'Failed'; error = $err; finished = (Get-VdIsoNow); steps = $script:VdSteps.ToArray() }
    Send-VdProblemMail $cfg 'the run failed' @($err) ([bool]$useDemo)
    try {
        if ($cfg) {
            $fe = Add-VdEvent 'run' 'High' "The run failed: $err" ([bool]$useDemo) ([int]$cfg.Alerts.KeepDays)
            if (-not $useDemo -and ($cfg.Siem.Enabled -or $cfg.Siem.WriteFile)) { [void](Send-VdSiemEvents $cfg @($fe)) }
        }
    } catch { }
    $code = 1
} finally {
    Remove-Item $lock -Force -ErrorAction SilentlyContinue
}
exit $code
