# Correlation: merge device records, then match OS builds, apps and missing KBs to CVEs.
# Devices that share an OS build or an app version share one "group", so work scales with
# distinct builds and app versions, not with device count.

# Older Windows builds that MSRC no longer lists. Used for labels and NVD product names.
$script:VdWinBuilds = @{
    'client|6.1.7601'  = @('Windows 7', 'windows_7')
    'client|6.3.9600'  = @('Windows 8.1', 'windows_8.1')
    'client|10.0.10240' = @('Windows 10 1507', 'windows_10_1507')
    'client|10.0.14393' = @('Windows 10 1607', 'windows_10_1607')
    'client|10.0.15063' = @('Windows 10 1703', 'windows_10_1703')
    'client|10.0.16299' = @('Windows 10 1709', 'windows_10_1709')
    'client|10.0.17134' = @('Windows 10 1803', 'windows_10_1803')
    'client|10.0.17763' = @('Windows 10 1809', 'windows_10_1809')
    'client|10.0.18362' = @('Windows 10 1903', 'windows_10_1903')
    'client|10.0.18363' = @('Windows 10 1909', 'windows_10_1909')
    'client|10.0.19041' = @('Windows 10 2004', 'windows_10_2004')
    'client|10.0.19042' = @('Windows 10 20H2', 'windows_10_20h2')
    'client|10.0.19043' = @('Windows 10 21H1', 'windows_10_21h1')
    'client|10.0.19044' = @('Windows 10 21H2', 'windows_10_21h2')
    'client|10.0.19045' = @('Windows 10 22H2', 'windows_10_22h2')
    'client|10.0.22000' = @('Windows 11 21H2', 'windows_11_21h2')
    'client|10.0.22621' = @('Windows 11 22H2', 'windows_11_22h2')
    'client|10.0.22631' = @('Windows 11 23H2', 'windows_11_23h2')
    'client|10.0.26100' = @('Windows 11 24H2', 'windows_11_24h2')
    'client|10.0.26200' = @('Windows 11 25H2', 'windows_11_25h2')
    'server|6.1.7601'  = @('Windows Server 2008 R2', 'windows_server_2008')
    'server|6.2.9200'  = @('Windows Server 2012', 'windows_server_2012')
    'server|6.3.9600'  = @('Windows Server 2012 R2', 'windows_server_2012')
    'server|10.0.14393' = @('Windows Server 2016', 'windows_server_2016')
    'server|10.0.17763' = @('Windows Server 2019', 'windows_server_2019')
    'server|10.0.20348' = @('Windows Server 2022', 'windows_server_2022')
    'server|10.0.26100' = @('Windows Server 2025', 'windows_server_2025')
}

$script:VdNoise = @{}
foreach ($t in ('x64 x86 amd64 arm64 win64 win32 bit for windows win the edition version update setup installer msi ' +
        'en us gb uk de fr es it ja jp zh cn tw ko kr pt br nl ru pl sv mui english french german spanish italian japanese chinese portuguese').Split(' ')) { $script:VdNoise[$t] = 1 }

$script:VdJunkSerial = @{}
foreach ($s in 'to be filled by o.e.m.', 'system serial number', 'default string', 'none', 'not applicable', 'not specified', '0', '123456789', 'chassis serial number', 'serial number', 'invalid', 'n/a') { $script:VdJunkSerial[$s] = 1 }

function Get-VdTokens([string]$Text) {
    if (-not $Text) { return , @() }
    $t = $Text.ToLowerInvariant().Replace('+', 'plus')
    return , @([regex]::Matches($t, '[a-z0-9]+') | ForEach-Object { $_.Value })
}
function Get-VdCompact([string]$Text) {
    if (-not $Text) { return '' }
    return ($Text.ToLowerInvariant().Replace('+', 'plus') -replace '[^a-z0-9]', '')
}
function Test-VdNoiseToken([string]$T) {
    if ($script:VdNoise.ContainsKey($T)) { return $true }
    return ($T -match '^[vrx]?\d+[a-z]?\d*$') -or ($T -match '^\d+bit$')
}

# CPE products used for app matching, keyed by the first token of the product name.
function New-VdCpeIndex($NvdMap) {
    $byFirst = @{}; $prods = @{}; $os = @{}
    foreach ($cve in $NvdMap.Keys) {
        foreach ($e in $NvdMap[$cve]['cpes']) {
            $vendor = [string]$e['vendor']; $product = [string]$e['product']; $part = [string]$e['part']
            if ($part -eq 'o') {
                if (-not $os.ContainsKey($product)) { $os[$product] = New-Object System.Collections.ArrayList }
                [void]$os[$product].Add(@{ cve = $cve; e = $e; vendor = $vendor })
                continue
            }
            if ($part -ne 'a') { continue }
            $key = "$vendor`:$product"
            $p = $prods[$key]
            if (-not $p) {
                $ptoks = Get-VdTokens ($product -replace '[_\-.]', ' ')
                if ($ptoks.Count -eq 0) { continue }
                $p = @{ key = $key; vendor = $vendor; product = $product; ptoks = $ptoks; pcompact = (Get-VdCompact $product)
                    vcompact = (Get-VdCompact $vendor); vtoks = (Get-VdTokens ($vendor -replace '[_\-.]', ' ')); entries = (New-Object System.Collections.ArrayList) }
                $prods[$key] = $p
                $f = $ptoks[0]
                if (-not $byFirst.ContainsKey($f)) { $byFirst[$f] = New-Object System.Collections.ArrayList }
                [void]$byFirst[$f].Add($p)
            }
            [void]$p.entries.Add(@{ cve = $cve; e = $e })
        }
    }
    return @{ byFirst = $byFirst; prods = $prods; os = $os }
}

# Finds CPE products that an installed app's display name names. Strict on purpose:
# the product words must appear in a row, and every other word must be the vendor,
# a version, an architecture or a language.
function Find-VdProducts($Index, [string]$Name, [string]$Publisher) {
    $toks = Get-VdTokens $Name
    if ($toks.Count -eq 0) { return , @() }
    $nameC = Get-VdCompact $Name; $pubC = Get-VdCompact $Publisher
    $found = New-Object System.Collections.ArrayList
    for ($i = 0; $i -lt $toks.Count; $i++) {
        $cands = $Index.byFirst[$toks[$i]]
        if (-not $cands) { continue }
        foreach ($p in $cands) {
            $pt = $p.ptoks
            if ($i + $pt.Count -gt $toks.Count) { continue }
            $ok = $true
            for ($j = 1; $j -lt $pt.Count; $j++) { if ($toks[$i + $j] -ne $pt[$j]) { $ok = $false; break } }
            if (-not $ok) { continue }
            $vendorOk = $p.vcompact -and ($nameC.Contains($p.vcompact) -or ($pubC -and $pubC.Contains($p.vcompact)))
            if (-not $vendorOk -and $p.vtoks.Count -gt 1) {
                foreach ($vt in $p.vtoks) { if ($vt.Length -ge 4 -and ($nameC.Contains($vt) -or ($pubC -and $pubC.Contains($vt)))) { $vendorOk = $true; break } }
            }
            if (-not $vendorOk -and $p.pcompact.Length -lt 5) { continue }
            $leftOk = $true
            for ($k = 0; $k -lt $toks.Count; $k++) {
                if ($k -ge $i -and $k -lt $i + $pt.Count) { continue }
                $t = $toks[$k]
                if (Test-VdNoiseToken $t) { continue }
                if ($vendorOk -and ($p.vtoks -contains $t -or $p.vcompact -eq $t)) { continue }
                $leftOk = $false; break
            }
            if ($leftOk) { [void]$found.Add($p) }
        }
    }
    return , $found.ToArray()
}

# 'c' = version is in the vulnerable range, 'p' = product matches but NVD gives no version to check.
function Test-VdCpeVersion($E, [string]$Ver) {
    $vsi = [string]$E['vsi']; $vse = [string]$E['vse']; $vei = [string]$E['vei']; $vee = [string]$E['vee']; $ev = [string]$E['ver']
    $hasRange = $vsi -or $vse -or $vei -or $vee
    $hasExact = $ev -and $ev -ne '*' -and $ev -ne '-'
    if (-not $hasRange -and -not $hasExact) { return 'p' }
    if (-not $Ver) { return 'p' }
    if ($hasRange) {
        if ($vsi -and (Compare-VdVersion $Ver $vsi) -lt 0) { return $null }
        if ($vse -and (Compare-VdVersion $Ver $vse) -le 0) { return $null }
        if ($vei -and (Compare-VdVersion $Ver $vei) -gt 0) { return $null }
        if ($vee -and (Compare-VdVersion $Ver $vee) -ge 0) { return $null }
        return 'c'
    }
    if ((Compare-VdVersion $Ver $ev) -eq 0) { return 'c' }
    return $null
}

# NVD names the old Edge (EdgeHTML, part of Windows 10) "microsoft:edge" and gives it no version.
# The Edge in an app inventory is the Chromium one, version 79 or later, so such a row does not apply to it.
function Test-VdLegacyEdgeRow($E, [string]$Ver) {
    if ([string]$E['vendor'] -ne 'microsoft' -or [string]$E['product'] -ne 'edge') { return $false }
    if ($E['vsi'] -or $E['vse'] -or $E['vei'] -or $E['vee']) { return $false }
    $ev = [string]$E['ver']
    if ($ev -and $ev -ne '*' -and $ev -ne '-') { return $false }
    $major = 0
    if (-not [int]::TryParse(($Ver -split '\.')[0], [ref]$major)) { return $false }
    return ($major -ge 79)
}

# A possible match is dropped when the same CVE has a row with a version for the same vendor,
# and that version was compared with the installed one. The comparison is the better answer.
function Remove-VdDecidedPossible([hashtable]$C, [hashtable]$P, [hashtable]$PVend, [hashtable]$Cmp) {
    foreach ($cv in @($P.Keys)) {
        if ($C.ContainsKey($cv)) { $P.Remove($cv); continue }
        $vs = $PVend[$cv]
        if (-not $vs -or $vs.Count -eq 0) { continue }
        $all = $true
        foreach ($vn in $vs.Keys) { if (-not $Cmp.ContainsKey("$cv|$vn")) { $all = $false; break } }
        if ($all) { $P.Remove($cv) }
    }
}

function Get-VdSerialKey([string]$S) {
    if (-not $S) { return $null }
    $t = $S.Trim().ToLowerInvariant()
    if ($t.Length -lt 4 -or $script:VdJunkSerial.ContainsKey($t)) { return $null }
    return $t
}

$script:VdCarry = @('serial', 'user', 'model', 'compliance', 'mgmt', 'site', 'dept', 'aadId', 'dfHealth', 'dfExposure', 'owner', 'title', 'office', 'mgr', 'ou', 'ring', 'ringState', 'ub')

# The Windows edition, from the name the inventory gives. Microsoft supports the editions for a different time.
#   iot = IoT Enterprise, lts = LTSC or LTSB, e = Enterprise or Education, w = Home or Pro, '' = not in the name.
function Get-VdWinEdition([string]$OsName) {
    if ($OsName -notmatch '(?i)windows' -or $OsName -match '(?i)\bserver\b') { return '' }
    if ($OsName -match '(?i)\bIoT\b') { return 'iot' }
    if ($OsName -match '(?i)\bLTS[CB]\b') { return 'lts' }
    if ($OsName -match '(?i)\b(Pro|Professional|Home)\b') { return 'w' }
    if ($OsName -match '(?i)\b(Enterprise|Education)\b') { return 'e' }
    return ''
}

# Merges the same machine seen by several sources. Match order: Entra device ID, serial, then name.
function Merge-VdDevices($Sources) {
    $list = New-Object System.Collections.ArrayList
    $bySerial = @{}; $byName = @{}; $byAad = @{}; $idMap = @{}
    $why = @{ aad = 0; serial = 0; name = 0 }
    foreach ($src in $Sources) {
        $skind = if ($src.demoOf) { $src.demoOf } else { $src.kind }
        foreach ($d in $src.devices) {
            $sk = Get-VdSerialKey $d.serial
            $nk = if ($d.name) { $d.name.ToLowerInvariant().Split('.')[0] } else { $null }
            $ak = if ($d.aadId) { ([string]$d.aadId).Trim().Trim('{', '}').ToLowerInvariant() } else { $null }
            if ($ak -notmatch '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$' -or $ak -eq '00000000-0000-0000-0000-000000000000') { $ak = $null }
            $hit = $null
            $how = $null
            $ed = if ($d.platform -eq 'Windows') { Get-VdWinEdition ([string]$d.osName) } else { '' }
            if ($ak -and $byAad.ContainsKey($ak)) { $hit = $byAad[$ak]; $how = 'aad' }
            elseif ($sk -and $bySerial.ContainsKey($sk)) { $hit = $bySerial[$sk]; $how = 'serial' }
            elseif ($nk -and $byName.ContainsKey($nk)) {
                $cand = $byName[$nk]
                if ($cand.platform -eq $d.platform -and -not $cand.src.ContainsKey($skind)) { $hit = $cand; $how = 'name' }
            }
            if ($hit -and $hit.src.ContainsKey($skind) -and $skind -ne 'defender') { $hit = $null }
            if ($hit) {
                if ($how) { $why[$how]++ }
                $hit.src[$skind] = 1
                if ($d.build -and (-not $hit.build -or (Compare-VdVersion $d.build $hit.build) -gt 0)) { $hit.build = $d.build; $hit.osName = $d.osName }
                if ($d.lastSeen -and (-not $hit.lastSeen -or [string]$d.lastSeen -gt [string]$hit.lastSeen)) { $hit.lastSeen = $d.lastSeen }
                # Update health comes in parts from SCCM and Intune. Keep every part; what SCCM reports wins.
                if ($d.ub -and $hit.ub) { $ub = @{}; foreach ($k in $hit.ub.Keys) { $ub[$k] = $hit.ub[$k] }; foreach ($k in $d.ub.Keys) { if ($skind -eq 'sccm' -or -not $ub.ContainsKey($k)) { $ub[$k] = $d.ub[$k] } }; $hit.ub = $ub }
                foreach ($f in $script:VdCarry) { if (-not $hit[$f] -and $d[$f]) { $hit[$f] = $d[$f] } }
                if ($d.coll) { if (-not $hit.coll) { $hit.coll = New-Object System.Collections.ArrayList }; foreach ($c in $d.coll) { if ($hit.coll -notcontains $c) { [void]$hit.coll.Add($c) } } }
                if ($d.isServer) { $hit.isServer = $true }
                if ($ed -and -not $hit.edition) { $hit.edition = $ed }
            } else {
                $hit = @{ idx = $list.Count; name = $d.name; src = @{ $skind = 1 }; osName = $d.osName; build = $d.build; platform = $d.platform; isServer = [bool]$d.isServer
                    lastSeen = $d.lastSeen; coll = $d.coll; groups = @{}; gsrc = @{}; eol = @{}; edition = $ed }
                foreach ($f in $script:VdCarry) { $hit[$f] = $d[$f] }
                [void]$list.Add($hit)
                if ($nk -and -not $byName.ContainsKey($nk)) { $byName[$nk] = $hit }
            }
            if ($sk -and -not $bySerial.ContainsKey($sk)) { $bySerial[$sk] = $hit }
            if ($ak -and -not $byAad.ContainsKey($ak)) { $byAad[$ak] = $hit }
            $idMap[$d.id] = $hit
        }
    }
    return @{ list = $list; idMap = $idMap; why = $why }
}

# Product family names, so the same product from different sources files under one name.
function Get-VdOsFamily([string]$Label) {
    $s = $Label -replace '^Microsoft\s+', ''
    $s = $s -replace '\s+Version\s+\S+$', '' -replace '\s+\d{2}H\d$', ''
    if ($s -match '^Windows 10 \d{4}$') { $s = 'Windows 10' }
    return $s.Trim()
}
$script:VdDfNames = @{ 'rarlab|winrar' = 'WinRAR'; '7-zip|7-zip' = '7-Zip'; 'notepad-plus-plus|notepad++' = 'Notepad++'; 'microsoft|365_apps' = 'Microsoft 365 Apps'; 'oracle|jre' = 'Oracle Java (JRE)'; 'oracle|jdk' = 'Oracle Java (JDK)' }
function Get-VdDefenderProduct([string]$Vendor, [string]$Name) {
    $k = "$Vendor|$Name".ToLowerInvariant()
    if ($script:VdDfNames.ContainsKey($k)) { return $script:VdDfNames[$k] }
    if ($Name -like 'windows*') { return Get-VdOsFamily (ConvertTo-VdTitle $Name) }
    $nn = ConvertTo-VdTitle $Name
    if ((Get-VdCompact $Name).Contains((Get-VdCompact $Vendor))) { return $nn }
    return ((ConvertTo-VdTitle $Vendor) + ' ' + $nn).Trim()
}
# "7-Zip 23.01 (x64)" -> "7-Zip", "Microsoft 365 Apps for enterprise - en-us" -> "Microsoft 365 Apps for enterprise"
function Get-VdAppProduct([string]$Name) {
    $s = $Name -replace '\s*\([^)]*\)', ''
    $s = $s -replace '\s+-\s+[a-z]{2}(-[a-z]{2})?$', ''
    $s = $s -replace '\s+v?\d+(\.\d+)+\S*.*$', ''
    $s = $s -replace '\s+(x64|x86|64-bit|32-bit)$', ''
    $s = $s.Trim()
    if (-not $s) { return $Name }
    return $s
}
# The most installed apps that match no NVD product name. Windows updates and language packs are left out.
function Select-VdUnmatchedApps([hashtable]$Unmatched, [int]$Top) {
    $rows = @($Unmatched.Values | Where-Object { $_.n -and $_.n -notmatch '\(KB\d{6,}\)|^(Security Update|Update|Hotfix|Service Pack) for |Language Pack|^Microsoft \.NET .*(Targeting|Language) Pack' })
    return @($rows | Sort-Object @{ Expression = { $_.c }; Descending = $true }, @{ Expression = { $_.v }; Descending = $true }, @{ Expression = { $_.n } } | Select-Object -First $Top)
}

# Possible matches, counted for the run log: software on devices that a CVE names with no version to compare.
# $GDevs: group id -> the devices in view that have the group. Product names are the public ones from the CVE data.
function Get-VdPossibleFacts($Groups, $GDevs, $NvdMap, [int]$Top = 15) {
    $want = @{}
    foreach ($g in $Groups) { if ($g.p.Count -and $GDevs[$g.id]) { foreach ($c in $g.p.Keys) { $want[$c] = 1 } } }
    # Devices with a confirmed match, only for the CVEs that also have a possible match.
    $sure = @{}
    if ($want.Count) {
        foreach ($g in $Groups) {
            $dl = $GDevs[$g.id]
            if (-not $dl) { continue }
            foreach ($c in $g.c.Keys) {
                if (-not $want.ContainsKey($c)) { continue }
                if (-not $sure.ContainsKey($c)) { $sure[$c] = @{} }
                foreach ($d in $dl) { $sure[$c][$d] = 1 }
            }
        }
    }
    $prods = @{}; $allCves = @{}; $allDevs = @{}
    foreach ($g in $Groups) {
        $dl = $GDevs[$g.id]
        if (-not $g.p.Count -or -not $dl) { continue }
        $cves = @{}; $devs = @{}
        foreach ($c in $g.p.Keys) {
            $s = $sure[$c]
            foreach ($d in $dl) { if (-not $s -or -not $s.ContainsKey($d)) { $cves[$c] = 1; $devs[$d] = 1 } }
        }
        if (-not $cves.Count) { continue }
        $name = if ($g.cpe) { [string]$g.cpe } else { [string]$g.prod }
        $e = $prods[$name]
        if (-not $e) { $e = @{ product = $name; cves = @{}; devs = @{}; versions = 0; noVersion = 0 }; $prods[$name] = $e }
        $e.versions++
        if (-not [string]$g.v) { $e.noVersion++ }
        foreach ($c in $cves.Keys) { $e.cves[$c] = 1; $allCves[$c] = 1 }
        foreach ($d in $devs.Keys) { $e.devs[$d] = 1; $allDevs[$d] = 1 }
    }
    $rows = @(foreach ($e in $prods.Values) {
        $org = 0
        foreach ($c in $e.cves.Keys) { if ($NvdMap -and $NvdMap[$c] -and [string]$NvdMap[$c]['via'] -eq 'cveorg') { $org++ } }
        @{ product = $e.product; devices = $e.devs.Count; cves = $e.cves.Count; versions = $e.versions; noVersion = $e.noVersion; cveorg = $org; nvd = $e.cves.Count - $org }
    })
    $rows = @($rows | Sort-Object @{ Expression = { $_.devices }; Descending = $true }, @{ Expression = { $_.cves }; Descending = $true }, @{ Expression = { $_.product } })
    return @{ cves = $allCves.Count; devices = $allDevs.Count; products = $rows.Count; rows = @($rows | Select-Object -First $Top) }
}

function Invoke-VdCorrelate {
    param($Sources, $Msrc, $Nvd, $Cfg, $Eol)
    $groups = New-Object System.Collections.ArrayList
    # End of support: one item per product version that has a date, and the devices that have it.
    $useEol = [bool]($Eol -and $Eol.Enabled -and $Eol.Products.Count)
    $eolItems = New-Object System.Collections.ArrayList
    $eolByKey = @{}
    $eolItem = {
        param([string]$kind, [string]$label, $hit)
        $key = "$($hit.slug)|$($hit.cycle)|$label"
        if (-not $eolByKey.ContainsKey($key)) {
            $eolByKey[$key] = $eolItems.Count
            $it = @{ k = $kind; l = $label; s = [string]$hit.slug; c = [string]$hit.cycle; e = [string]$hit.eol }
            if ($hit.ext) { $it.x = [string]$hit.ext }; if ($hit.alt) { $it.a = [string]$hit.alt }
            if ($hit.link) { $it.lk = [string]$hit.link }; if ($hit.note) { $it.nt = [string]$hit.note }
            [void]$eolItems.Add($it)
        }
        return $eolByKey[$key]
    }
    $eolOs = @{}
    $groupByKey = @{}
    $newGroup = {
        param($key, $g)
        $g.id = $groups.Count
        [void]$groups.Add($g)
        $groupByKey[$key] = $g
        return $g
    }

    Write-VdLog 'Matching: merging device records'
    $m = Merge-VdDevices $Sources
    Write-VdLog "Matching: $($m.list.Count) unique devices after merge"
    $multi = @($m.list | Where-Object { $_.src.Count -gt 1 }).Count
    if ($multi) { Write-VdLog "Matching: $multi devices are in more than one source. Records joined by Entra device ID: $($m.why.aad), by serial number: $($m.why.serial), by computer name: $($m.why.name)" }

    Write-VdLog 'Matching: building product index'
    $idx = New-VdCpeIndex $Nvd
    $latestMonth = $null

    # ---- OS lanes
    Write-VdLog 'Matching: operating system builds'
    foreach ($d in $m.list) {
        $plat = $d.platform
        if ($plat -eq 'Windows') {
            $family = if ($d.isServer) { 'server' } else { 'client' }
            $parts = ([string]$d.build).Split('.')
            $key3 = $null; $ubr = $null
            if ($parts.Count -ge 3) { $key3 = '{0}.{1}.{2}' -f $parts[0], $parts[1], $parts[2] }
            $u = 0
            if ($parts.Count -ge 4 -and [int]::TryParse($parts[3], [ref]$u)) { $ubr = $u }
            $fk = "$family|$key3"
            $gkey = "os|$fk|$ubr"
            $g = $groupByKey[$gkey]
            if (-not $g) {
                $known = $script:VdWinBuilds[$fk]
                $label = if ($Msrc.OsLabel.ContainsKey($fk)) { $Msrc.OsLabel[$fk] } elseif ($known) { $known[0] } elseif ($key3) { "Windows build $key3" } else { 'Windows (build unknown)' }
                $g = & $newGroup $gkey @{ k = 'os'; l = $label; prod = (Get-VdOsFamily $label); v = $d.build; c = @{}; p = @{}; st = 'unknown'; mb = $null; fix = '' }
                if ($key3 -and $null -ne $ubr) {
                    if ($Msrc.OsFix.ContainsKey($fk)) {
                        foreach ($cve in $Msrc.OsFix[$fk].Keys) { if ($ubr -lt $Msrc.OsFix[$fk][$cve]) { $g.c[$cve] = 1 } }
                        $behind = 0; $latest = 0
                        foreach ($mo in $Msrc.OsMonthMax[$fk].Keys) { $mx = $Msrc.OsMonthMax[$fk][$mo]; if ($mx -gt $latest) { $latest = $mx }; if ($ubr -lt $mx) { $behind++ } }
                        $g.mb = $behind
                        # Behind every month we know of: the device can be further behind than this number.
                        if ($behind -gt 0 -and $behind -eq $Msrc.OsMonthMax[$fk].Count) { $g.mbx = $true }
                        $g.st = if ($behind -eq 0) { 'current' } elseif ($behind -eq 1) { 'behind1' } else { 'behind2' }
                        if ($behind -gt 0) {
                            $okb = $Msrc.OsKb[$fk]
                            if ($okb) { $g.kb = $okb.kb; $g.rs = $okb.restart; $g.fix = "Install KB$($okb.kb), the latest cumulative update (build $key3.$($okb.ubr) or later)" }
                            else { $g.fix = "Install the latest cumulative update (build $key3.$latest or later)" }
                        }
                        $cpeNames = @($Msrc.OsCpe[$fk].Keys)
                    } else {
                        $g.st = 'unsupported'
                        $g.fix = 'Upgrade to a Windows version that still gets security updates'
                        $cpeNames = if ($known) { @($known[1]) } else { @() }
                    }
                    foreach ($cn in $cpeNames) {
                        foreach ($x in $idx.os[$cn]) {
                            if ($x.vendor -ne 'microsoft') { continue }
                            $e = $x.e
                            if (-not ($e['vsi'] -or $e['vse'] -or $e['vei'] -or $e['vee'])) { continue }
                            if ((Test-VdCpeVersion $e $d.build) -eq 'c') { $g.c[$x.cve] = 1 }
                        }
                    }
                } elseif ($key3) {
                    $g.l = "$label (patch level not reported)"
                }
            }
            $d.groups[$g.id] = 1
            $d.osGroup = $g.id
            if ($useEol -and $key3) {
                $ek = "$fk|$($d.edition)"
                if (-not $eolOs.ContainsKey($ek)) {
                    $eolOs[$ek] = -1
                    $hit = Find-VdEolWindows $Eol ([bool]$d.isServer) $key3 ([string]$d.edition)
                    if ($hit) {
                        $base = [string]$g.l -replace ' \(patch level not reported\)$', ''
                        $edText = if ($hit.note -eq 'ed') { 'edition not reported' } elseif ($hit.kind -in 'e', 'w', 'lts', 'iot' -and $d.edition) { Get-VdEolEditionText $hit.kind } else { '' }
                        $eolOs[$ek] = & $eolItem 'os' $(if ($edText) { "$base, $edText" } else { $base }) $hit
                    }
                }
                if ($eolOs[$ek] -ge 0) { $d.eol[$eolOs[$ek]] = 1 }
            }
        } elseif ($plat -in 'iOS', 'iPadOS', 'macOS') {
            $ver = if ([string]$d.build -match '^\d+(\.\d+)*') { $Matches[0] } else { '' }
            $gkey = "os|$plat|$ver"
            $g = $groupByKey[$gkey]
            if (-not $g) {
                $g = & $newGroup $gkey @{ k = 'os'; l = $plat; prod = $plat; v = $ver; c = @{}; p = @{}; st = 'assessed'; mb = $null; fix = '' }
                $names = switch ($plat) { 'iOS' { @('iphone_os') } 'iPadOS' { @('ipados', 'iphone_os') } 'macOS' { @('macos', 'mac_os_x', 'mac_os') } }
                if ($ver) {
                    foreach ($cn in $names) {
                        foreach ($x in $idx.os[$cn]) {
                            if ($x.vendor -ne 'apple') { continue }
                            if ((Test-VdCpeVersion $x.e $ver) -eq 'c') { $g.c[$x.cve] = 1 }
                        }
                    }
                } else { $g.st = 'unknown' }
                if ($g.c.Count -gt 0) { $g.fix = "Update $plat to the latest release" }
            }
            $d.groups[$g.id] = 1
            $d.osGroup = $g.id
        }
    }

    # ---- Apps
    Write-VdLog 'Matching: installed software'
    $distinct = @{}
    foreach ($src in $Sources) {
        foreach ($a in $src.distinctApps) {
            $k = "$($a.n)|$($a.v)"
            if (-not $distinct.ContainsKey($k)) { $distinct[$k] = $a }
            elseif ([int]$a.c -gt [int]$distinct[$k].c) { $distinct[$k].c = [int]$a.c }
        }
    }
    $nameHits = @{}
    $appGroups = @{}
    $unmatched = @{}
    $eolApps = @{}; $eolNames = @{}
    # Settings > General > App name mappings: "name contains => vendor:product", one per line.
    $maps = @()
    foreach ($line in ([string]$Cfg.General.AppMappings) -split '\r?\n') {
        if ($line -match '^\s*(.+?)\s*=>\s*([^:\s]+:[^:\s]+)\s*$') { $maps += , @($Matches[1].ToLowerInvariant(), $Matches[2].ToLowerInvariant()) }
    }
    foreach ($k in $distinct.Keys) {
        $a = $distinct[$k]
        if ($useEol) {
            $hit = Find-VdEolApp $Eol ([string]$a.n) ([string]$a.v)
            if ($hit) { $eolApps[$k] = & $eolItem 'app' $hit.label $hit; $eolNames[[string]$a.n] = 1 }
        }
        $nk = "$($a.n)|$($a.p)"
        $prods = $nameHits[$nk]
        if ($null -eq $prods) {
            $prods = Find-VdProducts $idx $a.n $a.p
            if ($maps.Count) {
                $nl = ([string]$a.n).ToLowerInvariant(); $extra = @()
                foreach ($mp in $maps) { if ($nl.Contains($mp[0]) -and $idx.prods.ContainsKey($mp[1]) -and -not ($prods | Where-Object { $_.key -eq $mp[1] })) { $extra += $idx.prods[$mp[1]] } }
                if ($extra.Count) { $prods = @($prods) + $extra }
            }
            $nameHits[$nk] = $prods
        }
        if ($prods.Count -eq 0) {
            # No NVD product has this name. Kept for the "apps with no match" list on the Products tab.
            $un = $unmatched[$nk]
            if ($null -eq $un) { $un = @{ n = [string]$a.n; p = [string]$a.p; c = 0; v = 0 }; $unmatched[$nk] = $un }
            $un.c += [int]$a.c; $un.v++
            continue
        }
        $c = @{}; $p = @{}; $fixes = @{}; $pVend = @{}; $cmp = @{}
        foreach ($pr in $prods) {
            foreach ($en in $pr.entries) {
                if (Test-VdLegacyEdgeRow $en.e $a.v) { continue }
                $res = Test-VdCpeVersion $en.e $a.v
                if ($res -eq 'c') { $c[$en.cve] = 1; if ($en.e['vee']) { $fixes[[string]$en.e['vee']] = 1 } }
                elseif ($res -eq 'p') {
                    $p[$en.cve] = 1
                    if (-not $pVend.ContainsKey($en.cve)) { $pVend[$en.cve] = @{} }
                    $pVend[$en.cve][[string]$en.e['vendor']] = 1
                }
                if ($res -ne 'p') { $cmp["$($en.cve)|$($en.e['vendor'])"] = 1 }
            }
        }
        Remove-VdDecidedPossible $c $p $pVend $cmp
        if ($c.Count -eq 0 -and $p.Count -eq 0) { continue }
        $fixTo = $null
        foreach ($f in $fixes.Keys) { if (-not $fixTo -or (Compare-VdVersion $f $fixTo) -gt 0) { $fixTo = $f } }
        $fixText = if ($fixTo) { "Update to $fixTo or later" } else { 'Update to the latest vendor release' }
        $appGroups["$($a.n)|$($a.v)"] = @{ k = 'app'; l = $a.n; v = $a.v; pub = $a.p; c = $c; p = $p; fix = $fixText; prod = (Get-VdAppProduct $a.n); cpe = (($prods | ForEach-Object { $_.key }) -join ', ') }
    }
    Write-VdLog "Matching: $($appGroups.Count) installed app versions match a CVE"

    $matchedNames = @{}
    foreach ($ag in $appGroups.Values) { $matchedNames[$ag.l] = 1 }
    # Software with an end of support date is placed on its devices too, CVE or not.
    foreach ($en in $eolNames.Keys) { $matchedNames[$en] = 1 }
    if ($eolApps.Count) { Write-VdLog "Matching: $($eolApps.Count) installed app versions have an end of support date" }
    if ($matchedNames.Count -gt 0) {
        foreach ($src in $Sources) {
            $rows = switch ($src.kind) {
                'sccm'   { Get-VdSccmInstalls $src ([string[]]@($matchedNames.Keys)) }
                'intune' { Write-VdLog "Intune: finding the devices with the $($matchedNames.Count) matched app names"; Get-VdIntuneInstalls $src $matchedNames }
                'local'  { Get-VdLocalInstalls $src $matchedNames }
                'demo'   { Get-VdDemoInstalls $src $matchedNames }
            }
            # Which inventory reported the app on this device: 1 = SCCM, 2 = Intune, 4 = this computer.
            $sbit = switch ($(if ($src.demoOf) { $src.demoOf } else { $src.kind })) { 'sccm' { 1 } 'intune' { 2 } 'local' { 4 } default { 0 } }
            foreach ($r in $rows) {
                $dev = $m.idMap[$r[0]]
                if (-not $dev) { continue }
                $ei = $eolApps["$($r[1])|$($r[2])"]
                if ($null -ne $ei) { $dev.eol[[int]$ei] = 1 }
                $gk = "app|$($r[1])|$($r[2])"
                $g = $groupByKey[$gk]
                if (-not $g) {
                    $ag = $appGroups["$($r[1])|$($r[2])"]
                    if (-not $ag) { continue }
                    $g = & $newGroup $gk $ag
                }
                $dev.groups[$g.id] = 1
                if ($sbit) { $dev.gsrc[$g.id] = ([int]$dev.gsrc[$g.id]) -bor $sbit }
            }
        }
    }

    Write-VdLog 'Matching: installed apps placed on devices'

    # ---- Missing KBs that SCCM reports (Office, .NET, SQL, Exchange and other non-OS fixes)
    $kbKinds = @('local')
    if ($Cfg.Sccm.UseUpdateCompliance) { $kbKinds += 'sccm', 'demo' }
    if ($true) {
        $kbs = New-Object System.Collections.ArrayList
        foreach ($kb in $Msrc.KbIndex.Keys) {
            foreach ($cve in $Msrc.KbIndex[$kb].Keys) { if (-not $Msrc.OsCves.ContainsKey($cve)) { [void]$kbs.Add($kb); break } }
        }
        foreach ($src in $Sources | Where-Object { $_.kind -in $kbKinds }) {
            if ($kbs.Count -eq 0) { break }
            Write-VdLog "Matching: missing updates reported by $($src.name)"
            try {
                $rows = if ($src.kind -eq 'sccm') { Get-VdSccmRequiredKbs $src ([string[]]$kbs) } elseif ($src.kind -eq 'local') { Get-VdLocalRequiredKbs $src ([string[]]$kbs) } else { Get-VdDemoRequiredKbs $src ([string[]]$kbs) }
            } catch { [void]$src.warnings.Add("Could not read update compliance: $($_.Exception.Message)"); Write-VdLog "Update compliance failed: $($_.Exception.Message)" 'WARN'; continue }
            foreach ($r in $rows) {
                $dev = $m.idMap[$r[0]]
                if (-not $dev) { continue }
                $kb = $r[1]
                $gk = "kb|$kb"
                $g = $groupByKey[$gk]
                if (-not $g) {
                    $c = @{}
                    foreach ($cve in $Msrc.KbIndex[$kb].Keys) { if (-not $Msrc.OsCves.ContainsKey($cve)) { $c[$cve] = 1 } }
                    if ($c.Count -eq 0) { continue }
                    $first = @($c.Keys)[0]
                    $prod = if ($Msrc.Vulns[$first]) { (@($Msrc.Vulns[$first].products.Keys) | Sort-Object | Select-Object -First 1) } else { '' }
                    $g = & $newGroup $gk @{ k = 'kb'; l = "KB$kb"; v = $prod; prod = ((Get-VdMsrcLabel (([string]$prod) -replace '\s*\([^)]*\)\s*$', '')) -replace '\s+(installed\s+)?on\s+Windows.*$', ''); c = $c; p = @{}; kb = $kb; fix = "Deploy KB$kb (SCCM reports it as required)" }
                }
                $dev.groups[$g.id] = 1
            }
        }
    }

    # ---- Defender findings: one group per software version and CVE set
    foreach ($src in $Sources | Where-Object { $_.findings }) {
        Write-VdLog "Matching: findings reported by $($src.name)"
        foreach ($devId in $src.findings.Keys) {
            $dev = $m.idMap[$devId]
            if (-not $dev) { continue }
            foreach ($sw in $src.findings[$devId].Keys) {
                $cves = [string[]]@($src.findings[$devId][$sw].Keys)
                [Array]::Sort($cves, [StringComparer]::Ordinal)
                $gk = "dfd|$sw|" + [string]::Join(',', $cves)
                $g = $groupByKey[$gk]
                if (-not $g) {
                    $meta = $src.swMeta[$sw]
                    $prod = Get-VdDefenderProduct $meta.vendor $meta.name
                    $c = @{}; foreach ($x in $cves) { $c[$x] = 1 }
                    $fix = if ($meta.fix) { $meta.fix } else { 'See the Defender security recommendation' }
                    $g = & $newGroup $gk @{ k = 'dfd'; l = $prod; v = $meta.version; prod = $prod; c = $c; p = @{}; fix = $fix }
                }
                $dev.groups[$g.id] = 1
            }
        }
    }

    return @{ devices = $m.list; groups = $groups; eol = $eolItems.ToArray(); unmatched = (Select-VdUnmatchedApps $unmatched 60); appNames = $nameHits.Count; noMatchNames = $unmatched.Count; appVersions = $distinct.Count; appHits = $appGroups.Count
        join = @{ multi = [int]$multi; aad = [int]$m.why.aad; serial = [int]$m.why.serial; name = [int]$m.why.name } }
}
