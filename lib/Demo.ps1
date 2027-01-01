# Demo inventory: a made-up fleet built on real feed data, so the pipeline and dashboard
# can be tried without SCCM, Intune or Defender. Names, users and serials are fictional.
# Shape follows the target environment: SCCM and Intune hold separate devices (not
# co-managed), and Defender sees most machines from both.

function Get-VdDemoSafeVersion($Nvd, [string]$Vendor, [string]$Product, [string]$Fallback) {
    $best = $null
    foreach ($cve in $Nvd.Keys) {
        foreach ($e in $Nvd[$cve]['cpes']) {
            if ($e['vendor'] -eq $Vendor -and $e['product'] -eq $Product -and $e['vee']) {
                if (-not $best -or (Compare-VdVersion $e['vee'] $best) -gt 0) { $best = [string]$e['vee'] }
            }
        }
    }
    if (-not $best) { return $Fallback }
    return $best
}

function New-VdDemoSources($Msrc, $Nvd, [int]$Size = 400) {
    $rnd = New-Object System.Random 42
    $pick = { param($arr) $arr[$rnd.Next(0, $arr.Count)] }
    $weighted = {
        param($mix)
        $r = $rnd.NextDouble(); $acc = 0
        foreach ($x in $mix) { $acc += $x.w; if ($r -lt $acc) { return $x } }
        return $mix[0]
    }

    # Real patch levels per Windows version, newest first.
    $levels = @{}
    foreach ($fk in $Msrc.OsMonthMax.Keys) { $levels[$fk] = @($Msrc.OsMonthMax[$fk].Values | Sort-Object -Descending -Unique) }
    $buildFor = {
        param($fk, $weights)
        $u = $levels[$fk]; $key3 = $fk.Split('|')[1]
        if (-not $u) { return "$key3.1000" }
        $r = $rnd.NextDouble()
        if ($r -lt $weights[0] -or $u.Count -eq 1) { return "$key3.$($u[0])" }
        if ($r -lt $weights[1] -or $u.Count -eq 2) { return "$key3.$($u[1])" }
        return "$key3.$($u[[Math]::Min($u.Count - 1, 2)] - 30)"
    }

    $clientMix = @(
        @{ fk = 'client|10.0.26100'; os = 'Microsoft Windows 11 Enterprise'; df = 'windows_11'; w = 0.45 },
        @{ fk = 'client|10.0.26200'; os = 'Microsoft Windows 11 Enterprise'; df = 'windows_11'; w = 0.15 },
        @{ fk = 'client|10.0.22631'; os = 'Microsoft Windows 11 Enterprise'; df = 'windows_11'; w = 0.12 },
        @{ fk = 'client|10.0.19045'; os = 'Microsoft Windows 10 Enterprise'; df = 'windows_10'; w = 0.20 },
        @{ fk = 'client|10.0.22621'; os = 'Microsoft Windows 11 Enterprise'; df = 'windows_11'; w = 0.05; fixed = '10.0.22621.4317' },
        @{ fk = 'client|10.0.19043'; os = 'Microsoft Windows 10 Enterprise'; df = 'windows_10'; w = 0.03; fixed = '10.0.19043.2364' }
    )
    $serverMix = @(
        @{ fk = 'server|10.0.20348'; os = 'Microsoft Windows Server 2022 Standard'; df = 'windows_server_2022'; w = 0.45 },
        @{ fk = 'server|10.0.17763'; os = 'Microsoft Windows Server 2019 Standard'; df = 'windows_server_2019'; w = 0.30 },
        @{ fk = 'server|10.0.14393'; os = 'Microsoft Windows Server 2016 Standard'; df = 'windows_server_2016'; w = 0.15 },
        @{ fk = 'server|10.0.26100'; os = 'Microsoft Windows Server 2025 Standard'; df = 'windows_server_2025'; w = 0.10 }
    )

    $chromeOk = Get-VdDemoSafeVersion $Nvd 'google' 'chrome' '131.0.6778.205'
    $zipOk = Get-VdDemoSafeVersion $Nvd '7-zip' '7-zip' '24.09'
    $rarOk = Get-VdDemoSafeVersion $Nvd 'rarlab' 'winrar' '7.13'
    $ffOk = Get-VdDemoSafeVersion $Nvd 'mozilla' 'firefox' '133.0'
    $readerOk = Get-VdDemoSafeVersion $Nvd 'adobe' 'acrobat_reader_dc' '25.001.20997'
    $nppOk = Get-VdDemoSafeVersion $Nvd 'notepad-plus-plus' 'notepad++' '8.8.1'
    $catalog = @(
        @{ n = 'Google Chrome'; p = 'Google LLC'; vs = @($chromeOk, $chromeOk, $chromeOk, $chromeOk, $chromeOk, $chromeOk, $chromeOk, '120.0.6099.109', '116.0.5845.110'); share = 0.85; df = @('google', 'chrome') },
        @{ n = 'Mozilla Firefox (x64 en-US)'; p = 'Mozilla'; vs = @($ffOk, $ffOk, '115.0.2'); share = 0.30; df = @('mozilla', 'firefox') },
        @{ n = '7-Zip 23.01 (x64)'; p = 'Igor Pavlov'; vs = @('23.01'); share = 0.18; df = @('7-zip', '7-zip') },
        @{ n = '7-Zip 24.09 (x64)'; p = 'Igor Pavlov'; vs = @($zipOk); share = 0.25; df = @('7-zip', '7-zip') },
        @{ n = 'WinRAR 6.22 (64-bit)'; p = 'win.rar GmbH'; vs = @('6.22.0'); share = 0.06; df = @('rarlab', 'winrar') },
        @{ n = 'WinRAR 7.13 (64-bit)'; p = 'win.rar GmbH'; vs = @($rarOk); share = 0.05; df = @('rarlab', 'winrar') },
        @{ n = 'Adobe Acrobat Reader DC'; p = 'Adobe Systems Incorporated'; vs = @('22.003.20282', '23.006.20380', $readerOk, $readerOk); share = 0.55; df = @('adobe', 'acrobat_reader_dc') },
        @{ n = 'Notepad++ (64-bit x64)'; p = 'Notepad++ Team'; vs = @('8.6.2', $nppOk, $nppOk); share = 0.20 },
        @{ n = 'VLC media player'; p = 'VideoLAN'; vs = @('3.0.21'); share = 0.15 },
        @{ n = 'Microsoft 365 Apps for enterprise - en-us'; p = 'Microsoft Corporation'; vs = @('16.0.18227.20162'); share = 0.90; office = $true },
        @{ n = 'Microsoft Edge'; p = 'Microsoft Corporation'; vs = @('131.0.2903.112'); share = 0.98 },
        @{ n = 'Java 8 Update 401 (64-bit)'; p = 'Oracle Corporation'; vs = @('8.0.4010.10'); share = 0.10; java = $true },
        @{ n = 'Zoom Workplace (64-bit)'; p = 'Zoom Video Communications, Inc.'; vs = @('6.2.11.53035'); share = 0.35 }
    )
    $serverApps = @(
        @{ n = 'Apache Tomcat 9.0'; p = 'The Apache Software Foundation'; vs = @('9.0.85', '9.0.98', '9.0.102'); share = 0.15; df = @('apache', 'tomcat') },
        @{ n = 'Veeam Backup & Replication'; p = 'Veeam Software Group GmbH'; vs = @('12.1.2.172', '12.3.0.310'); share = 0.08; df = @('veeam', 'backup_&_replication') },
        @{ n = '7-Zip 23.01 (x64)'; p = 'Igor Pavlov'; vs = @('23.01'); share = 0.25; df = @('7-zip', '7-zip') },
        @{ n = 'Google Chrome'; p = 'Google LLC'; vs = @('116.0.5845.110', $chromeOk); share = 0.20; df = @('google', 'chrome') }
    )
    # Apps for which the inventory gives no version. A CVE for such an app is a possible match, not a confirmed one.
    # They are picked from the device number, not from $rnd, so the other demo data does not move.
    $noVersionApps = @(
        @{ n = 'Node.js'; p = 'Node.js Foundation'; m = 17; pct = 5 },
        @{ n = 'TeamViewer'; p = 'TeamViewer'; m = 23; pct = 5 },
        @{ n = 'VMware Workstation'; p = 'VMware, Inc.'; m = 31; pct = 3 }
    )
    $sites = @('HQ-Dallas', 'HQ-Dallas', 'HQ-Dallas', 'Plant-Houston', 'Plant-Houston', 'Branch-Austin', 'Branch-Denver', 'Remote')
    $depts = @('Finance', 'Engineering', 'Engineering', 'Sales', 'Operations', 'Operations', 'HR', 'IT')
    $models = @('Latitude 7440', 'Latitude 5540', 'EliteBook 840 G9', 'ThinkPad T14 Gen 4', 'OptiPlex 7010', 'Precision 3660')
    # Owner details are built from $i, not $rnd, so the rest of the demo stays the same.
    $firsts = @('Ana', 'Ben', 'Chloe', 'Dev', 'Ella', 'Finn', 'Grace', 'Hugo', 'Iris', 'Jon', 'Kara', 'Liam')
    $lasts = @('Garcia', 'Nguyen', 'Patel', 'Smith', 'Okafor', 'Brown', 'Khan', 'Lopez', 'Meyer', 'Rossi', 'Tanaka', 'Wilson')
    $titles = @{ Finance = 'Accountant'; Engineering = 'Engineer'; Sales = 'Account Manager'; Operations = 'Plant Technician'; HR = 'HR Partner'; IT = 'Systems Analyst' }
    $mgrs = @{ Finance = 'Rivera, Maria'; Engineering = 'Chen, David'; Sales = 'Walsh, Erin'; Operations = 'Haddad, Omar'; HR = 'Price, Nora'; IT = 'Fischer, Paul' }
    $ownerOf = { param($i) "$($firsts[$i % 12]) $($lasts[[math]::Floor($i / 12) % 12])" }

    # CVE lists Defender reports for software our own matching does not cover.
    $officeCves = @()
    foreach ($cve in $Msrc.Vulns.Keys) {
        if ($Msrc.Vulns[$cve].products.Keys | Where-Object { $_ -like 'Microsoft 365 Apps*' }) { $officeCves += $cve }
        if ($officeCves.Count -ge 14) { break }
    }
    $javaCves = @('CVE-2024-21011', 'CVE-2024-21012', 'CVE-2024-21068', 'CVE-2024-21085', 'CVE-2024-21094', 'CVE-2024-21138', 'CVE-2024-21140', 'CVE-2024-21144', 'CVE-2024-21145', 'CVE-2024-21147')

    # OS CVEs per build, as Defender would see them (a small share missed on purpose).
    $osCache = @{}
    $osCvesFor = {
        param($fk, $build)
        $k = "$fk|$build"
        if ($osCache.ContainsKey($k)) { return $osCache[$k] }
        $h = @{}
        $ubr = 0
        $parts = $build.Split('.')
        if ($parts.Count -ge 4 -and [int]::TryParse($parts[3], [ref]$ubr) -and $Msrc.OsFix.ContainsKey($fk)) {
            foreach ($cve in $Msrc.OsFix[$fk].Keys) { if ($ubr -lt $Msrc.OsFix[$fk][$cve] -and ($cve.GetHashCode() % 29) -ne 0) { $h[$cve] = 1 } }
        }
        $osCache[$k] = $h
        return $h
    }
    # App CVEs from NVD ranges, as Defender would see them.
    $appCache = @{}
    $appCvesFor = {
        param($vendor, $product, $ver)
        $k = "$vendor|$product|$ver"
        if ($appCache.ContainsKey($k)) { return $appCache[$k] }
        $h = @{}
        foreach ($cve in $Nvd.Keys) {
            foreach ($e in $Nvd[$cve]['cpes']) {
                if ($e['vendor'] -eq $vendor -and $e['product'] -eq $product -and (Test-VdCpeVersion $e $ver) -eq 'c') { $h[$cve] = 1; break }
            }
        }
        $appCache[$k] = $h
        return $h
    }

    $kbPool = @()
    foreach ($kb in $Msrc.KbIndex.Keys) {
        foreach ($cve in $Msrc.KbIndex[$kb].Keys) { if (-not $Msrc.OsCves.ContainsKey($cve)) { $kbPool += $kb; break } }
        if ($kbPool.Count -ge 12) { break }
    }

    $sccmDev = New-Object System.Collections.ArrayList; $sccmApps = New-Object System.Collections.ArrayList; $sccmKbs = New-Object System.Collections.ArrayList
    $intuneDev = New-Object System.Collections.ArrayList; $intuneApps = New-Object System.Collections.ArrayList
    $dfDev = New-Object System.Collections.ArrayList
    $df = @{ findings = @{}; swMeta = @{}; cveMeta = @{} }
    $now = Get-Date

    $addDf = {
        param($devName, $plat, $osPlat, $build, $aad, $seen, [object[]]$sw)
        if ($rnd.NextDouble() -gt 0.92) { return }   # not onboarded to Defender
        $id = "defender:" + [guid]::NewGuid().ToString('N').Substring(0, 16)
        [void]$dfDev.Add(@{ id = $id; name = $devName; osName = $osPlat; build = $build; platform = $plat; isServer = ($osPlat -match 'Server'); lastSeen = $seen; aadId = $aad
                dfHealth = 'Active'; dfExposure = (& $pick @('Low', 'Medium', 'Medium', 'High')) })
        $f = @{}
        foreach ($s in $sw) {
            if ($s.cves.Count -eq 0) { continue }
            $key = "$($s.vendor)|$($s.name)|$($s.version)"
            $f[$key] = $s.cves
            if (-not $df.swMeta.ContainsKey($key)) { $df.swMeta[$key] = @{ vendor = $s.vendor; name = $s.name; version = $s.version; fix = $s.fix } }
        }
        $df.findings[$id] = $f
    }

    $nSccm = [int]($Size * 0.72); $nServers = [int]($Size * 0.08)
    for ($i = 1; $i -le $nSccm; $i++) {
        $isServer = $i -gt ($nSccm - $nServers)
        $mix = if ($isServer) { & $weighted $serverMix } else { & $weighted $clientMix }
        $build = if ($mix.fixed) { $mix.fixed } else { & $buildFor $mix.fk @(0.62, 0.86) }
        $name = if ($isServer) { 'SRV-{0:D4}' -f $i } else { 'WS-{0:D5}' -f (10000 + $i) }
        $seen = $now.AddHours(- $rnd.Next(1, 24 * 6))
        if ($rnd.NextDouble() -lt 0.05) { $seen = $now.AddDays(- $rnd.Next(35, 120)) }
        $seenIso = $seen.ToUniversalTime().ToString('o')
        $id = "sccm:$(16777216 + $i)"
        $saad = $(if ($isServer) { '' } else { [guid]::NewGuid().ToString() })
        $dept = & $pick $depts
        $coll = New-Object System.Collections.ArrayList
        if ($isServer) {
            [void]$coll.Add('Servers - All'); [void]$coll.Add((& $pick @('Servers - Patch Window Sat 02:00', 'Servers - Patch Window Sun 02:00', 'Servers - Manual Patching')))
        } else {
            [void]$coll.Add('Workstations - All'); [void]$coll.Add((& $pick @('Patch Ring 0 - Pilot', 'Patch Ring 1', 'Patch Ring 1', 'Patch Ring 2', 'Patch Ring 2', 'Patch Ring 3')))
            if ($dept -eq 'Finance') { [void]$coll.Add('Finance Applications') }
            if ($dept -eq 'Engineering') { [void]$coll.Add('Engineering CAD') }
        }
        [void]$sccmDev.Add(@{ id = $id; name = $name; osName = $mix.os; build = $build; platform = 'Windows'; isServer = $isServer
                user = $(if ($isServer) { '' } else { 'CONTOSO\user{0:D4}' -f $i }); serial = ('DMO{0:D7}' -f ($i * 7919 % 10000000)); lastSeen = $seenIso; aadId = $saad
                model = $(if ($isServer) { 'VMware Virtual Platform' } else { & $pick $models }); site = (& $pick $sites)
                dept = $(if ($isServer) { & $pick @('Servers/Infrastructure', 'Servers/Applications') } else { $dept }); coll = $coll })
        # Update health, from the device number so the other demo data does not move.
        $hh = ($i * 7919) % 100; $sz = $(if ($isServer) { 120 } elseif ($i % 2) { 237 } else { 475 })
        $hub = @{ fd = $(if ($hh -lt 6) { [Math]::Round(1.5 + $hh * 1.3, 1) } else { [Math]::Round($sz * (0.15 + ($hh % 50) / 100), 1) }); sz = $sz
            sc = $now.AddDays(- $(if ($hh -ge 94) { 16 + $hh % 30 } else { $hh % 3 })).ToString('yyyy-MM-dd') }
        if ($hh % 14 -eq 3) { $hub.rb = $(if ($hh % 2) { 4 } else { 5 }) }
        if ($hh % 33 -eq 7) { $hub.se = '0x8024402C' }
        $sccmDev[$sccmDev.Count - 1].ub = $hub
        if (-not $isServer) {
            $dv = $sccmDev[$sccmDev.Count - 1]
            $dv.ou = "Workstations/$dept"; $dv.owner = & $ownerOf $i; $dv.title = $titles[$dept]; $dv.mgr = $mgrs[$dept]; $dv.office = $dv.site
        }
        $sw = New-Object System.Collections.ArrayList
        [void]$sw.Add(@{ vendor = 'microsoft'; name = $mix.df; version = $build; cves = (& $osCvesFor $mix.fk $build); fix = 'Install the latest cumulative update' })
        foreach ($a in $(if ($isServer) { $serverApps } else { $catalog })) {
            if ($rnd.NextDouble() -ge $a.share) { continue }
            $v = & $pick $a.vs
            [void]$sccmApps.Add(@($id, $a.n, $v, $a.p))
            if ($a.df) { [void]$sw.Add(@{ vendor = $a.df[0]; name = $a.df[1]; version = $v; cves = (& $appCvesFor $a.df[0] $a.df[1] $v); fix = "Update $($a.n)" }) }
            if ($a.office) { $h = @{}; foreach ($x in $officeCves) { $h[$x] = 1 }; [void]$sw.Add(@{ vendor = 'microsoft'; name = '365_apps'; version = $v; cves = $h; fix = 'Update Microsoft 365 Apps to the latest channel build' }) }
            if ($a.java) { $h = @{}; foreach ($x in $javaCves) { $h[$x] = 1 }; [void]$sw.Add(@{ vendor = 'oracle'; name = 'jre'; version = '1.8.0.401'; cves = $h; fix = 'Update Java 8 to the latest update' }) }
        }
        if (-not $isServer) { foreach ($na in $noVersionApps) { if ((($i * $na.m) % 100) -lt $na.pct) { [void]$sccmApps.Add(@($id, $na.n, '', $na.p)) } } }
        foreach ($kb in $kbPool) { if ($rnd.NextDouble() -lt 0.07) { [void]$sccmKbs.Add(@($id, $kb)) } }
        & $addDf $name 'Windows' $(if ($isServer) { 'WindowsServer' } else { 'Windows' }) $build $saad $seenIso $sw.ToArray()
    }

    # Intune: cloud-managed Windows laptops (no SCCM client) and mobile devices.
    $nIntuneWin = [int]($Size * 0.18)
    $ringCount = @{ 'Pilot ring' = 0; 'Broad ring' = 0; 'Executives ring' = 0 }
    for ($i = 1; $i -le $nIntuneWin; $i++) {
        $mix = & $weighted $clientMix[0..3]
        $build = & $buildFor $mix.fk @(0.7, 0.9)
        $iid = "intune:cloud-$i"; $aad = [guid]::NewGuid().ToString()
        $name = 'CL-{0:D5}' -f $i
        $seenIso = $now.AddHours(- $rnd.Next(1, 72)).ToUniversalTime().ToString('o')
        [void]$intuneDev.Add(@{ id = $iid; name = $name; osName = 'Windows'; build = $build; platform = 'Windows'; isServer = $false
                user = ('remote{0:D4}@contoso.example' -f $i); serial = ('CLD{0:D6}' -f ($i * 31)); lastSeen = $seenIso
                compliance = $(if ($rnd.NextDouble() -lt 0.85) { 'compliant' } else { 'noncompliant' }); mgmt = 'mdm'; model = (& $pick @('Surface Laptop 6', 'Surface Pro 10', 'Latitude 7440'))
                aadId = $aad; site = (& $pick $sites); dept = (& $pick $depts) })
        $dv = $intuneDev[$intuneDev.Count - 1]; $dv.owner = & $ownerOf ($i + 3000); $dv.title = $titles[$dv.dept]
        $rm = $i % 25
        if ($rm -lt 3) { $dv.ring = 'Pilot ring' } elseif ($rm -lt 22) { $dv.ring = 'Broad ring' } elseif ($rm -eq 22) { $dv.ring = 'Executives ring' }
        if ($dv.ring) { $ringCount[$dv.ring]++; if (($i % 61) -eq 0) { $dv.ringState = 'error' } }
        $sw = New-Object System.Collections.ArrayList
        [void]$sw.Add(@{ vendor = 'microsoft'; name = $mix.df; version = $build; cves = (& $osCvesFor $mix.fk $build); fix = 'Install the latest cumulative update' })
        foreach ($a in $catalog) {
            if ($rnd.NextDouble() -ge $a.share) { continue }
            $v = & $pick $a.vs
            [void]$intuneApps.Add(@($iid, $a.n, $v, $a.p))
            if ($a.df) { [void]$sw.Add(@{ vendor = $a.df[0]; name = $a.df[1]; version = $v; cves = (& $appCvesFor $a.df[0] $a.df[1] $v); fix = "Update $($a.n)" }) }
            if ($a.office) { $h = @{}; foreach ($x in $officeCves) { $h[$x] = 1 }; [void]$sw.Add(@{ vendor = 'microsoft'; name = '365_apps'; version = $v; cves = $h; fix = 'Update Microsoft 365 Apps to the latest channel build' }) }
        }
        & $addDf $name 'Windows' 'Windows' $build $aad $seenIso $sw.ToArray()
    }
    $nMobile = [int]($Size * 0.10)
    $mobile = @(
        @{ plat = 'iOS'; w = 0.5; vs = @('18.6.2', '18.5', '17.6.1', '26.1'); models = @('iPhone 15', 'iPhone 14', 'iPhone 16') },
        @{ plat = 'iPadOS'; w = 0.12; vs = @('18.6.2', '17.7'); models = @('iPad Air', 'iPad (10th gen)') },
        @{ plat = 'macOS'; w = 0.13; vs = @('15.6.1', '14.7.6', '26.1'); models = @('MacBook Pro 14', 'MacBook Air 13') },
        @{ plat = 'Android'; w = 0.25; vs = @('15', '14', '13'); models = @('Galaxy S24', 'Pixel 8', 'Galaxy XCover7') }
    )
    for ($i = 1; $i -le $nMobile; $i++) {
        $mb = & $weighted $mobile
        $aad = [guid]::NewGuid().ToString()
        $name = '{0}-{1:D4}' -f $mb.plat.ToUpperInvariant(), $i
        $ver = & $pick $mb.vs
        $seenIso = $now.AddHours(- $rnd.Next(1, 96)).ToUniversalTime().ToString('o')
        [void]$intuneDev.Add(@{ id = "intune:mob-$i"; name = $name; osName = $mb.plat; build = $ver; platform = $mb.plat; isServer = $false
                user = ('user{0:D4}@contoso.example' -f ($i + 5000)); serial = ('MOB{0:D6}' -f ($i * 13)); lastSeen = $seenIso
                compliance = $(if ($rnd.NextDouble() -lt 0.8) { 'compliant' } else { 'noncompliant' }); mgmt = 'mdm'; model = (& $pick $mb.models)
                aadId = $aad; site = (& $pick $sites); dept = (& $pick $depts) })
        if ($mb.plat -eq 'macOS') { & $addDf $name 'macOS' 'macOS' $ver $aad $seenIso @() }
    }
    # Machines only Defender knows about: not in SCCM or Intune.
    for ($i = 1; $i -le [Math]::Max(3, [int]($Size * 0.01)); $i++) {
        $mix = & $weighted $clientMix
        $build = & $buildFor $mix.fk @(0.3, 0.6)
        $name = 'LAB-PC{0:D3}' -f $i
        [void]$dfDev.Add(@{ id = "defender:lab-$i"; name = $name; osName = 'Windows10'; build = $build; platform = 'Windows'; isServer = $false
                lastSeen = $now.AddHours(- $rnd.Next(1, 48)).ToUniversalTime().ToString('o'); dfHealth = 'Active'; dfExposure = 'High' })
        $df.findings["defender:lab-$i"] = @{ "microsoft|$($mix.df)|$build" = (& $osCvesFor $mix.fk $build) }
        $df.swMeta["microsoft|$($mix.df)|$build"] = @{ vendor = 'microsoft'; name = $mix.df; version = $build; fix = 'Install the latest cumulative update' }
    }

    $mk = {
        param($kind, $name, $devs, $apps, $kbs)
        $distinct = @{}
        foreach ($r in $apps) { $key = "$($r[1])|$($r[2])"; if (-not $distinct.ContainsKey($key)) { $distinct[$key] = @{ n = $r[1]; v = $r[2]; p = $r[3]; c = 0 } }; $distinct[$key].c++ }
        return @{ kind = 'demo'; demoOf = $kind; name = $name; devices = $devs.ToArray(); distinctApps = @($distinct.Values); installs = $apps; kbs = $kbs; warnings = (New-Object System.Collections.ArrayList) }
    }
    $s1 = & $mk 'sccm' 'SCCM (demo)' $sccmDev $sccmApps $sccmKbs
    $s2 = & $mk 'intune' 'Intune (demo)' $intuneDev $intuneApps (New-Object System.Collections.ArrayList)
    $s2.rings = @((New-VdRingInfo 'Pilot ring' 0 2 $false $ringCount['Pilot ring']), (New-VdRingInfo 'Broad ring' 7 3 $false $ringCount['Broad ring']), (New-VdRingInfo 'Executives ring' 14 5 $true $ringCount['Executives ring']))
    $s3 = @{ kind = 'demo'; demoOf = 'defender'; name = 'Defender (demo)'; devices = $dfDev.ToArray(); distinctApps = @(); installs = @(); kbs = @()
        findings = $df.findings; swMeta = $df.swMeta; cveMeta = $df.cveMeta; warnings = (New-Object System.Collections.ArrayList) }
    return @($s1, $s2, $s3)
}

function Get-VdDemoInstalls($Src, [hashtable]$NameSet) {
    $out = New-Object System.Collections.ArrayList
    foreach ($r in $Src.installs) { if ($NameSet.ContainsKey($r[1])) { [void]$out.Add(@($r[0], $r[1], $r[2])) } }
    return $out
}
function Get-VdDemoRequiredKbs($Src, [string[]]$Kbs) {
    $set = @{}; foreach ($k in $Kbs) { $set[$k] = 1 }
    $out = New-Object System.Collections.ArrayList
    foreach ($r in $Src.kbs) { if ($set.ContainsKey($r[1])) { [void]$out.Add($r) } }
    return $out
}

# Made-up SCCM deployment status for the demo, so the page shows what a real run shows.
function New-VdDemoDeployStatus($Res, [string[]]$Kbs) {
    $want = @{}; foreach ($k in $Kbs) { $want[$k] = 1 }
    $gkb = @{}; foreach ($g in $Res.groups) { if ($g.kb -and $want.ContainsKey([string]$g.kb)) { $gkb[$g.id] = [string]$g.kb } }
    $names = @{}
    foreach ($d in $Res.devices) {
        foreach ($gid in $d.groups.Keys) {
            $kb = $gkb[$gid]
            if (-not $kb) { continue }
            if (-not $names.ContainsKey($kb)) { $names[$kb] = New-Object System.Collections.ArrayList }
            [void]$names[$kb].Add([string]$d.name)
        }
    }
    $out = @{}
    foreach ($kb in $names.Keys) {
        $h = [Math]::Abs($kb.GetHashCode()) % 10; $e0 = $out.Count
        $e = @{ d = (New-Object System.Collections.ArrayList); n = 0; b = @{ failed = 0; restart = 0; progress = 0; none = 0 }; fail = (New-Object System.Collections.ArrayList); rst = (New-Object System.Collections.ArrayList); sup = (New-Object System.Collections.ArrayList); sn = 0; supd = (New-Object System.Collections.ArrayList); ec = @{}; fe = (New-Object System.Collections.ArrayList) }
        # Some updates are replaced by a newer one, as after an out-of-band release.
        $isSup = ($e0 % 3 -eq 0) -and $kb -match '^\d+$'
        if ($isSup) { [void]$e.sup.Add([string]([int]$kb + 1013)) }
        if ($h -lt 8) { [void]$e.d.Add(@('Patch Tuesday - Workstations', 'All Windows Workstations')) }
        if ($h -lt 4) { [void]$e.d.Add(@('Patch Tuesday - Servers', 'All Windows Servers')) }
        foreach ($n in $names[$kb]) {
            $e.n++
            $r = [Math]::Abs(($n + $kb).GetHashCode()) % 100
            $bucket = if (-not $e.d.Count) { 'none' } elseif ($r -lt 9) { 'failed' } elseif ($r -lt 17) { 'restart' } elseif ($r -lt 30) { 'progress' } else { 'none' }
            $e.b[$bucket]++
            if ($bucket -eq 'failed' -and $e.fail.Count -lt 1000) {
                [void]$e.fail.Add($n)
                $hex = @('0x80070070', '0x800F0922', '0x80073712', '0x87D00668', '0x8024402C')[$r % 5]
                $e.ec[$hex] = 1 + [int]$e.ec[$hex]; [void]$e.fe.Add(@($n, $hex))
            }
            if ($bucket -eq 'restart' -and $e.rst.Count -lt 1000) { [void]$e.rst.Add($n) }
            if ($isSup -and $r % 5 -eq 0) { $e.sn++; [void]$e.supd.Add($n) }
        }
        $out[$kb] = $e
    }
    return $out
}
