# Vulnerability feeds: CISA KEV, Microsoft MSRC (CVRF), NVD 2.0, CVE.org, FIRST EPSS.
# Every feed caches its last good copy in data\cache and falls back to it when a download fails.

function Get-VdCachedDownload {
    param([string]$Name, [scriptblock]$Fetch, [double]$MaxAgeHours = 0)
    $path = Join-Path $script:VdCache $Name
    if ($script:VdPreferCache -and (Test-Path $path)) { return @{ Text = [IO.File]::ReadAllText($path, [Text.Encoding]::UTF8); FromCache = $true; Error = $null } }
    if ($MaxAgeHours -gt 0 -and (Test-Path $path)) {
        $age = (Get-Date) - (Get-Item $path).LastWriteTime
        if ($age.TotalHours -lt $MaxAgeHours) { return @{ Text = [IO.File]::ReadAllText($path, [Text.Encoding]::UTF8); FromCache = $true; Error = $null } }
    }
    try {
        $text = & $Fetch
        Write-VdTextFile $path $text
        return @{ Text = $text; FromCache = $false; Error = $null }
    } catch {
        $err = $_.Exception.Message
        if (Test-Path $path) {
            Write-VdLog "Download of $Name failed, using cached copy: $err" 'WARN'
            return @{ Text = [IO.File]::ReadAllText($path, [Text.Encoding]::UTF8); FromCache = $true; Error = $err }
        }
        throw
    }
}

function ConvertTo-VdSeverity([string]$Text, $Cvss) {
    switch -Regex ($Text) {
        '^critical' { return 'Critical' }
        '^(high|important)' { return 'High' }
        '^(medium|moderate)' { return 'Medium' }
        '^low' { return 'Low' }
    }
    if ($null -ne $Cvss) {
        $c = [double]$Cvss
        if ($c -ge 9) { return 'Critical' }; if ($c -ge 7) { return 'High' }; if ($c -ge 4) { return 'Medium' }; if ($c -gt 0) { return 'Low' }
    }
    return 'Unknown'
}

# ---------------------------------------------------------------- CISA KEV
function Get-VdKev {
    $dl = Get-VdCachedDownload -Name 'kev.json' -Fetch {
        (Invoke-VdRequest -Uri 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json').Content
    }
    $j = ConvertFrom-VdJson $dl.Text
    $map = @{}
    foreach ($v in $j['vulnerabilities']) {
        $map[$v['cveID']] = @{
            vendor = $v['vendorProject']; product = $v['product']; name = $v['vulnerabilityName']
            added = $v['dateAdded']; due = $v['dueDate']; ransom = ($v['knownRansomwareCampaignUse'] -eq 'Known')
            desc = $v['shortDescription']; action = $v['requiredAction']
        }
    }
    return @{ Map = $map; Version = $j['catalogVersion']; Released = $j['dateReleased']; FromCache = $dl.FromCache; Error = $dl.Error }
}

# ---------------------------------------------------------------- Microsoft MSRC
function Get-VdMsrcLabel([string]$Name) {
    $n = $Name -replace '\s*\(Server Core installation\)', ''
    $n = $n -replace '\s+for\s+.*Systems$', ''
    return $n.Trim()
}

function Get-VdMsrc {
    param([int]$Months = 3)
    $list = Invoke-VdJson -Uri 'https://api.msrc.microsoft.com/cvrf/v3.0/updates'
    $cutoff = (Get-Date -Day 1).Date.AddMonths( - ([Math]::Max(1, $Months) - 1))
    $docs = @($list['value'] | Where-Object { [datetime]$_['InitialReleaseDate'] -ge $cutoff } | Sort-Object { [datetime]$_['InitialReleaseDate'] })
    if ($docs.Count -eq 0) { throw 'MSRC returned no security update documents for the chosen months.' }

    $r = @{
        Vulns = @{}; OsFix = @{}; OsMonthMax = @{}; OsLabel = @{}; OsCpe = @{}; KbIndex = @{}; OsCves = @{}; OsKb = @{}
        Docs = New-Object System.Collections.ArrayList; Errors = New-Object System.Collections.ArrayList
    }
    $sevRank = @{ 'Critical' = 4; 'High' = 3; 'Medium' = 2; 'Low' = 1; 'Unknown' = 0 }

    # Reading these documents takes most of a minute. When Microsoft has not changed any of them since
    # the last run, the result of that run is used again.
    # Raise the number after p when the code below reads the Microsoft data in a new way. A new program version alone keeps the saved copy.
    $parsedKey = "p=1;m=$Months;" + (($docs | ForEach-Object { "$($_['ID'])=$($_['CurrentReleaseDate'])" }) -join ';')
    $parsedPath = Join-Path $script:VdCache 'msrc-parsed.json'
    if (Test-Path $parsedPath) {
        try {
            $saved = ConvertFrom-VdJson ([IO.File]::ReadAllText($parsedPath, [Text.Encoding]::UTF8))
            if ([string]$saved['key'] -ceq $parsedKey) {
                Write-VdLog "MSRC: no change in $($docs.Count) documents since the last run. Using the saved result."
                return (ConvertTo-VdPlain $saved['r'])
            }
        } catch { Write-VdLog "MSRC: the saved result was not usable, reading the documents again: $($_.Exception.Message)" 'WARN' }
        $saved = $null
    }

    foreach ($d in $docs) {
        $id = $d['ID']
        $month = ([datetime]$d['InitialReleaseDate']).ToString('yyyy-MM')
        Write-VdLog "MSRC: reading $id ($($d['DocumentTitle']))"
        try {
            $dl = Get-VdCachedDownload -Name "msrc-$id.json" -Fetch { (Invoke-VdRequest -Uri $d['CvrfUrl'] -Headers @{ Accept = 'application/json' }).Content }
        } catch { [void]$r.Errors.Add("$id : $($_.Exception.Message)"); continue }
        $doc = ConvertFrom-VdJson $dl.Text
        [void]$r.Docs.Add(@{ id = $id; title = $d['DocumentTitle']; released = $d['InitialReleaseDate']; cached = $dl.FromCache })

        $prod = @{}
        foreach ($p in $doc['ProductTree']['FullProductName']) { $prod[$p['ProductID']] = @{ name = [string]$p['Value']; cpe = [string]$p['CPE'] } }

        foreach ($v in $doc['Vulnerability']) {
            $cve = [string]$v['CVE']
            if (-not $cve.StartsWith('CVE-')) { continue }
            if (-not $r.Vulns.ContainsKey($cve)) {
                $r.Vulns[$cve] = @{ title = ''; sev = 'Unknown'; cvss = $null; exploited = $false; disclosed = $false; kbs = @{}; products = @{}; published = $null; month = $month }
            }
            $e = $r.Vulns[$cve]
            if ($v['Title'] -and $v['Title']['Value']) { $e.title = [string]$v['Title']['Value'] }
            foreach ($t in $v['Threats']) {
                $desc = if ($t['Description']) { [string]$t['Description']['Value'] } else { '' }
                if ($t['Type'] -eq 3) {
                    $s = ConvertTo-VdSeverity $desc $null
                    if ($sevRank[$s] -gt $sevRank[$e.sev]) { $e.sev = $s }
                } elseif ($t['Type'] -eq 1) {
                    if ($desc -match 'Exploited:Yes') { $e.exploited = $true }
                    if ($desc -match 'Publicly Disclosed:Yes') { $e.disclosed = $true }
                }
            }
            foreach ($c in $v['CVSSScoreSets']) {
                $bs = $c['BaseScore']
                if ($null -ne $bs -and ($null -eq $e.cvss -or [double]$bs -gt $e.cvss)) { $e.cvss = [double]$bs }
            }
            if (-not $e.published -and $v['RevisionHistory']) { $e.published = [string]$v['RevisionHistory'][0]['Date'] }
            foreach ($prodId in $v['ProductStatuses'] | ForEach-Object { $_['ProductID'] }) {
                if ($e.products.Count -lt 6 -and $prod.ContainsKey($prodId)) { $e.products[(Get-VdMsrcLabel $prod[$prodId].name)] = 1 }
            }
            foreach ($rem in $v['Remediations']) {
                if ($rem['Type'] -ne 2) { continue }
                $kb = if ($rem['Description']) { [string]$rem['Description']['Value'] } else { '' }
                if ($kb -match '^\d{6,8}$') {
                    $e.kbs[$kb] = 1
                    if (-not $r.KbIndex.ContainsKey($kb)) { $r.KbIndex[$kb] = @{} }
                    $r.KbIndex[$kb][$cve] = 1
                }
                $fb = [string]$rem['FixedBuild']
                if (-not $fb) { continue }
                $parts = $fb.Split('.')
                if ($parts.Count -lt 4) { continue }
                $ubr = 0
                if (-not [int]::TryParse($parts[3], [ref]$ubr)) { continue }
                $key3 = '{0}.{1}.{2}' -f $parts[0], $parts[1], $parts[2]
                foreach ($prodId in $rem['ProductID']) {
                    $p = $prod[$prodId]
                    if (-not $p -or -not $p.cpe.ToLowerInvariant().StartsWith('cpe:2.3:o:microsoft:windows')) { continue }
                    $family = if ($p.name -match 'Server') { 'server' } else { 'client' }
                    $k = "$family|$key3"
                    if (-not $r.OsFix.ContainsKey($k)) { $r.OsFix[$k] = @{}; $r.OsMonthMax[$k] = @{}; $r.OsCpe[$k] = @{} }
                    $cur = $r.OsFix[$k][$cve]
                    if ($null -eq $cur -or $ubr -lt $cur) { $r.OsFix[$k][$cve] = $ubr }
                    $label = Get-VdMsrcLabel $p.name
                    if (-not $r.OsLabel.ContainsKey($k) -or $r.OsLabel[$k].Length -gt $label.Length) { $r.OsLabel[$k] = $label }
                    $cpeParts = $p.cpe.Split(':')
                    if ($cpeParts.Count -gt 4) { $r.OsCpe[$k][$cpeParts[4].ToLowerInvariant()] = 1 }
                    $r.OsCves[$cve] = 1
                    # The KB with the highest fixed build is the update to install. Hotpatch rows are skipped.
                    if ($kb -match '^\d{6,8}$' -and [string]$rem['SubType'] -notmatch 'Hotpatch') {
                        $okb = $r.OsKb[$k]
                        if (-not $okb -or $ubr -gt $okb.ubr) {
                            $rr = $false; if ($rem['RestartRequired'] -and [string]$rem['RestartRequired']['Value'] -eq 'Yes') { $rr = $true }
                            $r.OsKb[$k] = @{ kb = $kb; ubr = $ubr; restart = $rr }
                        }
                    }
                }
            }
        }
        $doc = $null; $dl = $null
        [GC]::Collect()
    }

    # The build each month needs: the highest "lowest fixed build" among CVEs first
    # published that month. MSRC edits older documents to name newer builds, so the
    # raw highest build per document overstates what that month required.
    foreach ($k in $r.OsFix.Keys) {
        foreach ($cve in $r.OsFix[$k].Keys) {
            $mo = $r.Vulns[$cve].month
            $need = $r.OsFix[$k][$cve]
            $mm = $r.OsMonthMax[$k][$mo]
            if ($null -eq $mm -or $need -gt $mm) { $r.OsMonthMax[$k][$mo] = $need }
        }
    }
    if ($r.Errors.Count -eq 0) {
        try { Write-VdJsonFile $parsedPath @{ key = $parsedKey; r = $r } } catch { Write-VdLog "MSRC: the result was not saved for the next run: $($_.Exception.Message)" 'WARN' }
    } elseif (Test-Path $parsedPath) { Remove-Item $parsedPath -Force -ErrorAction SilentlyContinue }
    return $r
}

# The build each month needed, kept from run to run. "Microsoft months to read" sets how many months one run reads.
# This file remembers the older months, so "months behind" can count further back the longer the tool runs.
function Update-VdOsMonths($Msrc, [string]$Path, [int]$Keep = 36) {
    $saved = $null
    try { $saved = Read-VdJsonFile $Path } catch { $saved = $null }
    $cut = (Get-Date -Day 1).AddMonths(-$Keep).ToString('yyyy-MM')
    $out = @{}
    if ($saved) {
        foreach ($fk in @($saved.Keys)) {
            $h = @{}
            foreach ($mo in @($saved[$fk].Keys)) { $u = 0; if ([string]$mo -match '^\d{4}-\d{2}$' -and [string]$mo -ge $cut -and [int]::TryParse([string]$saved[$fk][$mo], [ref]$u)) { $h[[string]$mo] = $u } }
            if ($h.Count) { $out[[string]$fk] = $h }
        }
    }
    foreach ($fk in @($Msrc.OsMonthMax.Keys)) {
        if (-not $out.ContainsKey($fk)) { $out[$fk] = @{} }
        foreach ($mo in @($Msrc.OsMonthMax[$fk].Keys)) { $out[$fk][[string]$mo] = [int]$Msrc.OsMonthMax[$fk][$mo] }
    }
    Write-VdJsonFile $Path $out
    $n = 0
    foreach ($fk in @($Msrc.OsMonthMax.Keys)) { $Msrc.OsMonthMax[$fk] = $out[$fk]; if ($out[$fk].Count -gt $n) { $n = $out[$fk].Count } }
    return $n
}

# ---------------------------------------------------------------- NVD 2.0
function ConvertFrom-VdCpe([string]$Criteria) {
    $f = [regex]::Split($Criteria, '(?<!\\):')
    if ($f.Count -lt 6) { return $null }
    $un = { param($s) ($s -replace '\\(.)', '$1').ToLowerInvariant() }
    return @{ part = $f[2]; vendor = (& $un $f[3]); product = (& $un $f[4]); ver = (& $un $f[5]); upd = $(if ($f.Count -gt 6) { & $un $f[6] } else { '*' }) }
}

function ConvertTo-VdNvdCompact($Item) {
    $c = $Item['cve']
    $desc = ''
    foreach ($d in $c['descriptions']) { if ($d['lang'] -eq 'en') { $desc = [string]$d['value']; break } }
    if ($desc.Length -gt 600) { $desc = $desc.Substring(0, 597) + '...' }
    $score = $null; $sev = $null
    $m = $c['metrics']
    if ($m) {
        foreach ($k in 'cvssMetricV31', 'cvssMetricV40', 'cvssMetricV30', 'cvssMetricV2') {
            if ($m.ContainsKey($k) -and $m[$k].Count -gt 0) {
                $pick = $m[$k] | Where-Object { $_['type'] -eq 'Primary' } | Select-Object -First 1
                if (-not $pick) { $pick = $m[$k][0] }
                $score = [double]$pick['cvssData']['baseScore']
                $sev = if ($pick['cvssData']['baseSeverity']) { [string]$pick['cvssData']['baseSeverity'] } else { [string]$pick['baseSeverity'] }
                break
            }
        }
    }
    $cpes = New-Object System.Collections.ArrayList
    $stack = New-Object System.Collections.Stack
    foreach ($cfg in $c['configurations']) { foreach ($n in $cfg['nodes']) { $stack.Push($n) } }
    while ($stack.Count -gt 0) {
        $n = $stack.Pop()
        if ($n['children']) { foreach ($ch in $n['children']) { $stack.Push($ch) } }
        foreach ($cm in $n['cpeMatch']) {
            if (-not $cm['vulnerable']) { continue }
            $p = ConvertFrom-VdCpe ([string]$cm['criteria'])
            if (-not $p) { continue }
            $p.vsi = [string]$cm['versionStartIncluding']; $p.vse = [string]$cm['versionStartExcluding']
            $p.vei = [string]$cm['versionEndIncluding'];   $p.vee = [string]$cm['versionEndExcluding']
            [void]$cpes.Add($p)
        }
    }
    return @{ id = [string]$c['id']; desc = $desc; cvss = $score; sev = (ConvertTo-VdSeverity $sev $score); published = [string]$c['published']; cpes = $cpes.ToArray() }
}

function Get-VdNvdPages {
    param([string]$Query, [string]$ApiKey)
    $headers = @{}
    if ($ApiKey) { $headers['apiKey'] = $ApiKey }
    $delay = if ($ApiKey) { 1 } else { 7 }
    $start = 0; $all = New-Object System.Collections.ArrayList
    while ($true) {
        $uri = "https://services.nvd.nist.gov/rest/json/cves/2.0?$Query&resultsPerPage=2000&startIndex=$start"
        $j = Invoke-VdJson -Uri $uri -Headers $headers -TimeoutSec 600
        foreach ($it in $j['vulnerabilities']) { [void]$all.Add((ConvertTo-VdNvdCompact $it)) }
        $total = [int]$j['totalResults']
        $start += [int]$j['resultsPerPage']
        if ($start -ge $total -or [int]$j['resultsPerPage'] -eq 0) { break }
        Start-Sleep -Seconds $delay
    }
    Start-Sleep -Seconds $delay
    return $all
}

function Get-VdNvd {
    param($Cfg)
    $apiKey = Get-VdSecret $Cfg 'General' 'NvdApiKey'
    $map = @{}; $errors = New-Object System.Collections.ArrayList; $cachedParts = New-Object System.Collections.ArrayList

    $sets = New-Object System.Collections.ArrayList
    [void]$sets.Add(@{ name = 'nvd-kev.json'; query = 'hasKev'; label = 'known exploited' })
    $days = [Math]::Min(120, [Math]::Max(0, [int]$Cfg.General.NvdRecentDays))
    if ($days -gt 0) {
        $end = (Get-Date).ToUniversalTime(); $beg = $end.AddDays(-$days)
        $fmt = 'yyyy-MM-ddTHH:mm:ss.fff'
        foreach ($sev in ([string]$Cfg.General.NvdSeverities).Split(',') | ForEach-Object { $_.Trim().ToUpperInvariant() } | Where-Object { $_ }) {
            [void]$sets.Add(@{ name = "nvd-recent-$($sev.ToLowerInvariant())-$($days)d.json"; query = "pubStartDate=$($beg.ToString($fmt))Z&pubEndDate=$($end.ToString($fmt))Z&cvssV3Severity=$sev"; label = "$sev, last $days days" })
        }
    }
    foreach ($s in $sets) {
        Write-VdLog "NVD: reading $($s.label)"
        try {
            # NVD changes slowly and is slow to download, so a copy under 4 hours old is used again.
            $dl = Get-VdCachedDownload -Name $s.name -MaxAgeHours 4 -Fetch { ConvertTo-VdJson (@(Get-VdNvdPages -Query $s.query -ApiKey $apiKey)) }
            if ($dl.FromCache -and $dl.Error) { [void]$cachedParts.Add($s.label) }
            if ($dl.Error) { [void]$errors.Add("$($s.label): $($dl.Error)") }
            foreach ($it in (ConvertFrom-VdJson $dl.Text)) { $map[$it['id']] = $it }
        } catch { [void]$errors.Add("$($s.label): $($_.Exception.Message)"); Write-VdLog "NVD $($s.label) failed: $($_.Exception.Message)" 'WARN' }
    }
    return @{ Map = $map; Errors = $errors; Cached = $cachedParts }
}

# ---------------------------------------------------------------- CVE.org (the CVE List)
# NVD adds product data to a CVE days or weeks after it is published. Until then the CVE has no product
# rows, and often no NVD score, so the NVD queries above do not return it. The CVE record itself, from
# the list that NVD copies, names the product and the versions on the first day. CVE.org publishes one
# file a day with every record that changed.

function ConvertTo-VdCveOrgName([string]$Text) {
    $t = (([string]$Text).ToLowerInvariant() -replace '[^a-z0-9+]+', '_').Trim('_')
    if ($t -in '', 'n_a', 'na', 'unknown', 'unspecified', 'none', 'multiple', 'various') { return '' }
    return $t
}

# Apple systems, by the names NVD uses for them. The matching code compares these with the device's system version.
$script:VdCveOrgOs = @{ 'apple|macos' = @('macos'); 'apple|ios_and_ipados' = @('iphone_os', 'ipados'); 'apple|ios' = @('iphone_os'); 'apple|ipados' = @('ipados') }

function ConvertTo-VdCveOrgVersion([string]$Text) {
    if (([string]$Text).Trim() -match '^[vV]?(\d[0-9A-Za-z.\-_+]*)$') { return $Matches[1] }
    return ''
}

# The "affected" list of a CVE record, as rows shaped like the NVD product rows.
# A row with a version to compare can call a device vulnerable. A product that the record calls affected
# without a version to compare gets one row with no version: the matching code files that under
# "possible", for a person to check, and never under vulnerable.
function ConvertTo-VdCveOrgRows($Affected) {
    $rows = New-Object System.Collections.ArrayList; $seen = @{}; $looked = 0
    $bare = New-Object System.Collections.ArrayList
    foreach ($a in $Affected) {
        if ($rows.Count -ge 40 -or $looked -ge 400) { break }
        $product = ConvertTo-VdCveOrgName ([string]$a['product'])
        if (-not $product) { continue }
        $vendor = ConvertTo-VdCveOrgName ([string]$a['vendor'])
        $osNames = $script:VdCveOrgOs["$vendor|$product"]
        $aff = ([string]$a['defaultStatus'] -eq 'affected'); $got = $false
        if (-not $osNames) { [void]$bare.Add(@($vendor, $product, $false)) }
        $mine = $bare.Count - 1
        foreach ($v in $a['versions']) {
            # Some records list thousands of versions. The first few hundred are enough to find the ranges.
            if ($rows.Count -ge 40 -or $looked -ge 400) { break }
            $looked++
            if ([string]$v['status'] -ne 'affected') { continue }
            $aff = $true
            if ([string]$v['versionType'] -in 'git', 'original_commit_for_fix') { continue }
            $raw = ([string]$v['version']).Trim()
            $lt = ([string]$v['lessThan']).Trim(); $le = ([string]$v['lessThanOrEqual']).Trim()
            # Some records put the range in the version text: "< 1.2.3", "prior to 1.2.3".
            if (-not $lt -and -not $le) {
                if ($raw -match '^(?:<=|up to|through)\s*(\S+)$') { $le = $Matches[1]; $raw = '' }
                elseif ($raw -match '^(?:<|before|prior to)\s*(\S+)$') { $lt = $Matches[1]; $raw = '' }
            }
            $start = ConvertTo-VdCveOrgVersion $raw
            if ($start -match '^0(\.0)*$') { $start = '' }
            $e = @{ part = 'a'; vendor = $vendor; product = $product; ver = '*'; upd = '*'; vsi = ''; vse = ''; vei = ''; vee = '' }
            if ($lt -or $le) {
                $end = ConvertTo-VdCveOrgVersion ($lt + $le)
                if ($end) {
                    if ($le -and $start -and (Compare-VdVersion $start $end) -eq 0) { $e.ver = $end }
                    else {
                        if ($lt) { $e.vee = $end } else { $e.vei = $end }
                        if ($start -and (Compare-VdVersion $start $end) -lt 0) { $e.vsi = $start }
                    }
                }
                elseif (($lt + $le) -eq '*' -and $start) { $e.vsi = $start }   # "*" = every later version
                else { continue }
            }
            elseif ($start) { $e.ver = $start }
            else { continue }
            $key = "$vendor|$product|$($e.ver)|$($e.vsi)|$($e.vei)|$($e.vee)"
            $got = $true
            if ($seen.ContainsKey($key)) { continue }
            $seen[$key] = 1
            if ($osNames) { foreach ($on in $osNames) { $o = $e.Clone(); $o.part = 'o'; $o.product = $on; [void]$rows.Add($o) } }
            else { [void]$rows.Add($e) }
        }
        # Microsoft CVEs come from the Microsoft feed, with the fixed build of each product.
        if (-not $osNames) { $bare[$mine][2] = ($aff -and -not $got -and $vendor -ne 'microsoft') }
    }
    Set-VdCveOrgBranches $rows
    # Products with no version to compare. Left out when another entry gave the same product a version.
    $have = @{}
    foreach ($e in $rows) { $have["$($e.vendor)|$($e.product)"] = 1 }
    foreach ($b in $bare) {
        if ($rows.Count -ge 40) { break }
        if (-not $b[2] -or $have.ContainsKey("$($b[0])|$($b[1])")) { continue }
        $have["$($b[0])|$($b[1])"] = 1
        [void]$rows.Add(@{ part = 'a'; vendor = $b[0]; product = $b[1]; ver = '*'; upd = '*'; vsi = ''; vse = ''; vei = ''; vee = '' })
    }
    return , $rows.ToArray()
}

# The highest CVSS 3 or 4 score in a record, from the publisher or from CISA.
# A record often gives one end per release line and no start: "before 15.7.3" and "before 26.2".
# Read alone, "before 26.2" would call a patched 15.7.3 vulnerable. So each end after the lowest gets the
# start of its own line: 26.2 starts at 26, and 2.5.3 next to 2.4.10 starts at 2.5.
# The lowest end keeps no start, so versions older than every line still count as vulnerable.
function Set-VdCveOrgBranches($Rows) {
    $by = @{}
    foreach ($e in $Rows) {
        if ($e.vsi -or $e.ver -ne '*' -or -not ($e.vee -or $e.vei)) { continue }
        $k = "$($e.part)|$($e.vendor)|$($e.product)"
        if (-not $by.ContainsKey($k)) { $by[$k] = New-Object System.Collections.ArrayList }
        [void]$by[$k].Add($e)
    }
    foreach ($k in $by.Keys) {
        $list = $by[$k]
        if ($list.Count -lt 2) { continue }
        for ($i = 1; $i -lt $list.Count; $i++) {
            $x = $list[$i]; $j = $i - 1
            while ($j -ge 0 -and (Compare-VdVersion "$($list[$j].vee)$($list[$j].vei)" "$($x.vee)$($x.vei)") -gt 0) { $list[$j + 1] = $list[$j]; $j-- }
            $list[$j + 1] = $x
        }
        for ($i = 1; $i -lt $list.Count; $i++) {
            $prev = ("$($list[$i - 1].vee)$($list[$i - 1].vei)").Split('.'); $end = "$($list[$i].vee)$($list[$i].vei)"; $cur = $end.Split('.')
            $n = 0
            while ($n -lt $cur.Count -and $n -lt $prev.Count -and $cur[$n] -eq $prev[$n]) { $n++ }
            if ($n -ge $cur.Count - 1 -or $cur[$n] -notmatch '^\d+$') { continue }   # same release line, or not a number
            $list[$i].vsi = ($cur[0..$n] -join '.')
        }
    }
}

function Get-VdCveOrgScore($Record) {
    $best = $null; $text = ''
    $sets = New-Object System.Collections.ArrayList
    $c = $Record['containers']
    if ($c['cna']) { foreach ($m in $c['cna']['metrics']) { [void]$sets.Add($m) } }
    foreach ($adp in $c['adp']) { foreach ($m in $adp['metrics']) { [void]$sets.Add($m) } }
    foreach ($m in $sets) {
        foreach ($k in 'cvssV3_1', 'cvssV4_0', 'cvssV3_0') {
            $d = $m[$k]
            if (-not $d -or $null -eq $d['baseScore']) { continue }
            $s = [double]$d['baseScore']
            if ($null -eq $best -or $s -gt $best) { $best = $s; $text = [string]$d['baseSeverity'] }
        }
    }
    return @{ cvss = $best; sev = $(if ($null -ne $best) { ConvertTo-VdSeverity $text $best } else { 'Unknown' }) }
}

# One CVE record in the same compact shape as an NVD item. $null when the record cannot be used.
function ConvertTo-VdCveOrgCompact($Record, [datetime]$Oldest = [datetime]::MinValue) {
    $meta = $Record['cveMetadata']
    if (-not $meta -or [string]$meta['state'] -ne 'PUBLISHED') { return $null }
    $id = [string]$meta['cveId']
    if ($id -notmatch '^CVE-\d{4}-\d+$') { return $null }
    # The cheap tests first: most records in a daily file are old ones that were edited.
    $pub = [datetime]::MinValue
    if (-not [datetime]::TryParse([string]$meta['datePublished'], [ref]$pub) -or $pub -lt $Oldest) { return $null }
    $cna = $Record['containers']['cna']
    if (-not $cna) { return $null }
    $sc = Get-VdCveOrgScore $Record
    if ($null -eq $sc.cvss) { return $null }
    $rows = ConvertTo-VdCveOrgRows $cna['affected']
    if ($rows.Count -eq 0) { return $null }
    $desc = ''
    foreach ($d in $cna['descriptions']) { if (([string]$d['lang']).ToLowerInvariant().StartsWith('en')) { $desc = [string]$d['value']; break } }
    if ($desc.Length -gt 600) { $desc = $desc.Substring(0, 597) + '...' }
    return @{ id = $id; desc = $desc; cvss = $sc.cvss; sev = $sc.sev; published = [string]$meta['datePublished']; cpes = $rows; via = 'cveorg' }
}

# Reading a daily file in PowerShell alone takes about a minute. This compiled copy of the three functions
# above does it in seconds. When it cannot be compiled, the PowerShell functions are used: same result, slower.
$script:VdCveOrgSource = @'
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Text;
using System.Text.RegularExpressions;
using System.Web.Script.Serialization;
namespace BworldSecure {
    public static class CveOrgReader {
        static readonly CultureInfo Inv = CultureInfo.InvariantCulture;
        static readonly Regex NameRx = new Regex("[^a-z0-9+]+");
        static readonly Regex VerRx = new Regex(@"^[vV]?(\d[0-9A-Za-z.\-_+]*)$");
        static readonly Regex LeRx = new Regex(@"^(?:<=|up to|through)\s*(\S+)$", RegexOptions.IgnoreCase);
        static readonly Regex LtRx = new Regex(@"^(?:<|before|prior to)\s*(\S+)$", RegexOptions.IgnoreCase);
        static readonly Regex ZeroRx = new Regex(@"^0(\.0)*$");
        static readonly Regex DigitsRx = new Regex(@"^\d+$");
        static readonly Regex FileRx = new Regex(@"^CVE-\d{4}-\d+\.json$", RegexOptions.IgnoreCase);
        static readonly Regex IdRx = new Regex(@"^CVE-\d{4}-\d+$", RegexOptions.IgnoreCase);
        static readonly Regex SplitRx = new Regex(@"\d+|[A-Za-z]+");
        static readonly HashSet<string> NoName = new HashSet<string> { "", "n_a", "na", "unknown", "unspecified", "none", "multiple", "various" };
        static readonly Dictionary<string, string[]> Os = new Dictionary<string, string[]> {
            { "apple|macos", new[] { "macos" } }, { "apple|ios_and_ipados", new[] { "iphone_os", "ipados" } },
            { "apple|ios", new[] { "iphone_os" } }, { "apple|ipados", new[] { "ipados" } } };

        static object Get(object o, string key) {
            Dictionary<string, object> d = o as Dictionary<string, object>;
            object v;
            return (d != null && d.TryGetValue(key, out v)) ? v : null;
        }
        static string S(object o) { return o == null ? "" : Convert.ToString(o, Inv); }
        static IEnumerable<object> Each(object o) {
            object[] a = o as object[];
            if (a != null) return a;
            return new object[0];
        }
        static string Name(string t) {
            t = NameRx.Replace(t.ToLowerInvariant(), "_").Trim('_');
            return NoName.Contains(t) ? "" : t;
        }
        static string Ver(string t) {
            Match m = VerRx.Match(t.Trim());
            return m.Success ? m.Groups[1].Value : "";
        }
        // Numbers compare as numbers. Letters sort below numbers. Missing parts count as 0.
        static int Cmp(string a, string b) {
            MatchCollection pa = SplitRx.Matches(a), pb = SplitRx.Matches(b);
            int n = Math.Max(pa.Count, pb.Count);
            for (int i = 0; i < n; i++) {
                string x = i < pa.Count ? pa[i].Value : null, y = i < pb.Count ? pb[i].Value : null;
                bool xn = x == null || char.IsDigit(x[0]), yn = y == null || char.IsDigit(y[0]);
                if (xn && yn) {
                    string xs = x == null ? "0" : x.TrimStart('0'), ys = y == null ? "0" : y.TrimStart('0');
                    if (xs == "") xs = "0"; if (ys == "") ys = "0";
                    if (xs.Length != ys.Length) return xs.Length < ys.Length ? -1 : 1;
                    int c = string.CompareOrdinal(xs, ys);
                    if (c != 0) return c < 0 ? -1 : 1;
                } else if (xn) return 1;
                else if (yn) return -1;
                else { int c = string.Compare(x, y, StringComparison.OrdinalIgnoreCase); if (c != 0) return c < 0 ? -1 : 1; }
            }
            return 0;
        }
        static string Severity(string text, double score) {
            string t = text.ToLowerInvariant();
            if (t.StartsWith("critical")) return "Critical";
            if (t.StartsWith("high") || t.StartsWith("important")) return "High";
            if (t.StartsWith("medium") || t.StartsWith("moderate")) return "Medium";
            if (t.StartsWith("low")) return "Low";
            if (score >= 9) return "Critical"; if (score >= 7) return "High"; if (score >= 4) return "Medium"; if (score > 0) return "Low";
            return "Unknown";
        }
        static Dictionary<string, object> Row(string vendor, string product) {
            return new Dictionary<string, object> { { "part", "a" }, { "vendor", vendor }, { "product", product }, { "ver", "*" }, { "upd", "*" },
                { "vsi", "" }, { "vse", "" }, { "vei", "" }, { "vee", "" } };
        }
        static List<object> Rows(object affected) {
            List<object> rows = new List<object>(); HashSet<string> seen = new HashSet<string>(); int looked = 0;
            List<string[]> bare = new List<string[]>();
            foreach (object a in Each(affected)) {
                if (rows.Count >= 40 || looked >= 400) break;
                string product = Name(S(Get(a, "product")));
                if (product == "") continue;
                string vendor = Name(S(Get(a, "vendor")));
                string[] osNames; Os.TryGetValue(vendor + "|" + product, out osNames);
                bool aff = string.Equals(S(Get(a, "defaultStatus")), "affected", StringComparison.OrdinalIgnoreCase), got = false;
                foreach (object v in Each(Get(a, "versions"))) {
                    if (rows.Count >= 40 || looked >= 400) break;
                    looked++;
                    if (!string.Equals(S(Get(v, "status")), "affected", StringComparison.OrdinalIgnoreCase)) continue;
                    aff = true;
                    string vt = S(Get(v, "versionType")).ToLowerInvariant();
                    if (vt == "git" || vt == "original_commit_for_fix") continue;
                    string raw = S(Get(v, "version")).Trim(), lt = S(Get(v, "lessThan")).Trim(), le = S(Get(v, "lessThanOrEqual")).Trim();
                    if (lt == "" && le == "") {
                        Match m = LeRx.Match(raw);
                        if (m.Success) { le = m.Groups[1].Value; raw = ""; }
                        else { m = LtRx.Match(raw); if (m.Success) { lt = m.Groups[1].Value; raw = ""; } }
                    }
                    string start = Ver(raw);
                    if (ZeroRx.IsMatch(start)) start = "";
                    Dictionary<string, object> e = Row(vendor, product);
                    if (lt != "" || le != "") {
                        string end = Ver(lt + le);
                        if (end != "") {
                            if (le != "" && start != "" && Cmp(start, end) == 0) e["ver"] = end;
                            else {
                                if (lt != "") e["vee"] = end; else e["vei"] = end;
                                if (start != "" && Cmp(start, end) < 0) e["vsi"] = start;
                            }
                        }
                        else if ((lt + le) == "*" && start != "") e["vsi"] = start;
                        else continue;
                    }
                    else if (start != "") e["ver"] = start;
                    else continue;
                    string key = vendor + "|" + product + "|" + e["ver"] + "|" + e["vsi"] + "|" + e["vei"] + "|" + e["vee"];
                    got = true;
                    if (!seen.Add(key)) continue;
                    if (osNames != null) {
                        foreach (string on in osNames) { Dictionary<string, object> o = new Dictionary<string, object>(e); o["part"] = "o"; o["product"] = on; rows.Add(o); }
                    }
                    else rows.Add(e);
                }
                if (osNames == null && aff && !got && vendor != "microsoft") bare.Add(new[] { vendor, product });
            }
            Branches(rows);
            // Products with no version to compare. Left out when another entry gave the same product a version.
            HashSet<string> have = new HashSet<string>();
            foreach (object o in rows) { Dictionary<string, object> e = (Dictionary<string, object>)o; have.Add(e["vendor"] + "|" + e["product"]); }
            foreach (string[] b in bare) {
                if (rows.Count >= 40) break;
                if (!have.Add(b[0] + "|" + b[1])) continue;
                rows.Add(Row(b[0], b[1]));
            }
            return rows;
        }
        static string End(Dictionary<string, object> e) { return (string)e["vee"] + (string)e["vei"]; }
        static void Branches(List<object> rows) {
            Dictionary<string, List<Dictionary<string, object>>> by = new Dictionary<string, List<Dictionary<string, object>>>();
            foreach (object o in rows) {
                Dictionary<string, object> e = (Dictionary<string, object>)o;
                if ((string)e["vsi"] != "" || (string)e["ver"] != "*" || End(e) == "") continue;
                string k = e["part"] + "|" + e["vendor"] + "|" + e["product"];
                List<Dictionary<string, object>> l;
                if (!by.TryGetValue(k, out l)) { l = new List<Dictionary<string, object>>(); by[k] = l; }
                l.Add(e);
            }
            foreach (List<Dictionary<string, object>> list in by.Values) {
                if (list.Count < 2) continue;
                for (int i = 1; i < list.Count; i++) {
                    Dictionary<string, object> x = list[i]; int j = i - 1;
                    while (j >= 0 && Cmp(End(list[j]), End(x)) > 0) { list[j + 1] = list[j]; j--; }
                    list[j + 1] = x;
                }
                for (int i = 1; i < list.Count; i++) {
                    string[] prev = End(list[i - 1]).Split('.'), cur = End(list[i]).Split('.');
                    int n = 0;
                    while (n < cur.Length && n < prev.Length && string.Equals(cur[n], prev[n], StringComparison.OrdinalIgnoreCase)) n++;
                    if (n >= cur.Length - 1 || !DigitsRx.IsMatch(cur[n])) continue;
                    list[i]["vsi"] = string.Join(".", cur, 0, n + 1);
                }
            }
        }
        static bool Score(object rec, out double best, out string text) {
            best = 0; text = ""; bool any = false;
            object c = Get(rec, "containers");
            List<object> sets = new List<object>();
            sets.AddRange(Each(Get(Get(c, "cna"), "metrics")));
            foreach (object adp in Each(Get(c, "adp"))) sets.AddRange(Each(Get(adp, "metrics")));
            foreach (object m in sets) {
                foreach (string k in new[] { "cvssV3_1", "cvssV4_0", "cvssV3_0" }) {
                    object d = Get(m, k); object bs = Get(d, "baseScore");
                    if (bs == null) continue;
                    double s;
                    if (!double.TryParse(S(bs), NumberStyles.Float, Inv, out s)) continue;
                    if (!any || s > best) { best = s; text = S(Get(d, "baseSeverity")); any = true; }
                }
            }
            return any;
        }
        public static Dictionary<string, object> Compact(object rec, DateTime oldest) {
            object meta = Get(rec, "cveMetadata");
            if (meta == null || S(Get(meta, "state")) != "PUBLISHED") return null;
            string id = S(Get(meta, "cveId"));
            if (!IdRx.IsMatch(id)) return null;
            string published = S(Get(meta, "datePublished"));
            DateTime pub;
            if (!DateTime.TryParse(published, Inv, DateTimeStyles.None, out pub) || pub < oldest) return null;
            object cna = Get(Get(rec, "containers"), "cna");
            if (cna == null) return null;
            double score; string sevText;
            if (!Score(rec, out score, out sevText)) return null;
            List<object> rows = Rows(Get(cna, "affected"));
            if (rows.Count == 0) return null;
            string desc = "";
            foreach (object d in Each(Get(cna, "descriptions"))) {
                if (S(Get(d, "lang")).ToLowerInvariant().StartsWith("en")) { desc = S(Get(d, "value")); break; }
            }
            if (desc.Length > 600) desc = desc.Substring(0, 597) + "...";
            return new Dictionary<string, object> { { "id", id }, { "desc", desc }, { "cvss", score }, { "sev", Severity(sevText, score) },
                { "published", published }, { "cpes", rows.ToArray() }, { "via", "cveorg" } };
        }
        public const int MaxRecordChars = 8 * 1024 * 1024;
        public const int MaxRecords = 400000;
        public const long MaxTotalChars = 4L * 1024 * 1024 * 1024;
        public static object[] ReadZip(string zipPath, DateTime oldest) {
            List<object> items = new List<object>();
            JavaScriptSerializer ser = new JavaScriptSerializer(); ser.MaxJsonLength = int.MaxValue; ser.RecursionLimit = 256;
            // Limits: a record over 8 MB is skipped. A file with too many records, or too much text in all, is refused.
            char[] buf = new char[MaxRecordChars + 1];
            long total = 0; int count = 0;
            using (ZipArchive z = ZipFile.OpenRead(zipPath)) {
                foreach (ZipArchiveEntry en in z.Entries) {
                    if (!FileRx.IsMatch(en.Name)) continue;
                    if (++count > MaxRecords) throw new InvalidDataException("The file has more records than a daily file can have.");
                    if (en.Length > MaxRecordChars * 4L) continue;
                    int n;
                    using (StreamReader sr = new StreamReader(en.Open(), Encoding.UTF8)) n = sr.ReadBlock(buf, 0, buf.Length);
                    if (n > MaxRecordChars) continue;
                    total += n;
                    if (total > MaxTotalChars) throw new InvalidDataException("The file unpacks to more text than a daily file can have.");
                    try {
                        string text = new string(buf, 0, n);
                        Dictionary<string, object> it = Compact(ser.DeserializeObject(text), oldest);
                        if (it != null) items.Add(it);
                    } catch (Exception) { }
                }
            }
            return items.ToArray();
        }
    }
}
'@
function Initialize-VdCveOrgReader {
    if ($null -ne $script:VdCveOrgFast) { return $script:VdCveOrgFast }
    try {
        if (-not ('BworldSecure.CveOrgReader' -as [type])) {
            Add-Type -TypeDefinition $script:VdCveOrgSource -Language CSharp -ReferencedAssemblies 'System', 'System.Core', 'System.IO.Compression', 'System.IO.Compression.FileSystem', 'System.Web.Extensions' -ErrorAction Stop
        }
        $script:VdCveOrgFast = $true
    } catch { $script:VdCveOrgFast = $false; Write-VdLog "CVE.org: the fast reader is not available, using the slow one: $($_.Exception.Message)" 'WARN' }
    return $script:VdCveOrgFast
}

function Read-VdCveOrgZip([string]$ZipPath, [datetime]$Oldest) {
    if (Initialize-VdCveOrgReader) { return , @([BworldSecure.CveOrgReader]::ReadZip($ZipPath, $Oldest)) }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $items = New-Object System.Collections.ArrayList
    # The same limits as the fast reader.
    $maxChars = 8MB; $buf = New-Object char[] ($maxChars + 1); [long]$total = 0; $count = 0
    $z = [IO.Compression.ZipFile]::OpenRead($ZipPath)
    try {
        foreach ($en in $z.Entries) {
            if ($en.Name -notmatch '^CVE-\d{4}-\d+\.json$') { continue }
            if (++$count -gt 400000) { throw 'The file has more records than a daily file can have.' }
            if ($en.Length -gt $maxChars * 4) { continue }
            $sr = New-Object IO.StreamReader($en.Open(), [Text.Encoding]::UTF8)
            try { $n = $sr.ReadBlock($buf, 0, $buf.Length) } finally { $sr.Close() }
            if ($n -gt $maxChars) { continue }
            $total += $n
            if ($total -gt 4GB) { throw 'The file unpacks to more text than a daily file can have.' }
            $it = $null
            try {
                $text = New-Object string ($buf, 0, $n)
                $it = ConvertTo-VdCveOrgCompact (ConvertFrom-VdJson $text) $Oldest
            } catch { continue }
            if ($it) { [void]$items.Add($it) }
        }
    } finally { $z.Dispose() }
    return , $items.ToArray()
}

# Adds the CVE.org product data to the NVD map: new CVEs that NVD has not returned, and product rows for
# CVEs that NVD returned without any. A CVE that NVD has product rows for is left alone. Microsoft CVEs
# are left to the Microsoft feed.
function Test-VdCpeRowVersioned($E) {
    return [bool]($E['vsi'] -or $E['vse'] -or $E['vei'] -or $E['vee'] -or ([string]$E['ver'] -notin '', '*', '-'))
}

# NVD sometimes names a product and gives no version, while the CVE.org record gives one.
# The CVE.org rows with a version are added, so that the installed version can be compared.
function Add-VdCveOrgVersions($Nv, $It) {
    $have = @($Nv['cpes'])
    if ($have.Count -eq 0) { return $false }
    foreach ($e in $have) { if (Test-VdCpeRowVersioned $e) { return $false } }
    $add = @(@($It['cpes']) | Where-Object { Test-VdCpeRowVersioned $_ })
    if ($add.Count -eq 0) { return $false }
    $Nv['cpes'] = $have + $add
    return $true
}

function Get-VdCveOrg {
    param($Cfg, $NvdMap, $MsrcVulns)
    $out = @{ Enabled = $false; Added = 0; Filled = 0; NoVersion = 0; Versioned = 0; Days = 0; Errors = (New-Object System.Collections.ArrayList) }
    $days = [Math]::Min(120, [Math]::Max(0, [int]$Cfg.General.NvdRecentDays))
    if (-not $Cfg.General.CveOrgEnabled -or $days -eq 0) { return $out }
    $out.Enabled = $true
    $wantSev = @{}
    foreach ($s in ([string]$Cfg.General.NvdSeverities).Split(',')) { $t = $s.Trim().ToUpperInvariant(); if ($t) { $wantSev[$t] = 1 } }
    $now = (Get-Date).ToUniversalTime(); $today = $now.Date
    $oldest = $today.AddDays(-125)
    $base = 'https://github.com/CVEProject/cvelistV5/releases/download'
    # Raise this number when the code above reads a record in a new way. Saved daily files with another number are read again.
    $parser = 4
    $read = { param($p) $j = ConvertFrom-VdJson ([IO.File]::ReadAllText($p, [Text.Encoding]::UTF8)); if ([int]$j['p'] -ne $parser) { throw 'old format' }; , @($j['items']) }
    $usable = { param($p) if (-not (Test-Path $p)) { return $false }; if ($script:VdPreferCache) { return $true }; $fs = [IO.File]::OpenRead($p); try { $b = New-Object byte[] 64; $n = $fs.Read($b, 0, 64) } finally { $fs.Close() }; return ([Text.Encoding]::ASCII.GetString($b, 0, $n) -match ('"p":\s*' + $parser + '\b')) }
    $found = @{}; $failed = 0; $inRow = 0; $lastErr = ''

    for ($i = $days; $i -ge 0; $i--) {
        $d = $today.AddDays(-$i).ToString('yyyy-MM-dd')
        $done = Join-Path $script:VdCache "cveorg-$d.json"
        $part = Join-Path $script:VdCache "cveorg-part-$d.json"
        $items = $null
        try {
            if (& $usable $done) { $items = & $read $done }
            elseif ($script:VdPreferCache -or $inRow -ge 3) { if (& $usable $part) { $items = & $read $part } }
            elseif ((& $usable $part) -and ((Get-Date) - (Get-Item $part).LastWriteTime).TotalHours -lt 2) { $items = & $read $part }
            else {
                # A closed day has one file. Today has one file an hour, each with all changes since midnight.
                $tries = New-Object System.Collections.ArrayList
                if ($i -gt 0) { [void]$tries.Add(@{ u = "$base/cve_${d}_at_end_of_day/${d}_delta_CVEs_at_end_of_day.zip"; save = $done }) }
                else { for ($h = $now.Hour; $h -ge [Math]::Max(0, $now.Hour - 3); $h--) { $hh = '{0:00}00Z' -f $h; [void]$tries.Add(@{ u = "$base/cve_${d}_$hh/${d}_delta_CVEs_at_$hh.zip"; save = $part }) } }
                $zip = Join-Path $script:VdCache "cveorg-$d.zip.part"
                foreach ($t in $tries) {
                    try {
                        Invoke-VdRequest -Uri $t.u -OutFile $zip -Retries 1 -MaxBytes 300MB | Out-Null
                        Write-VdLog "CVE.org: reading the records that changed on $d"
                        $items = Read-VdCveOrgZip $zip $oldest
                        Write-VdTextFile $t.save ('{"p":' + $parser + ',"items":' + (ConvertTo-VdJson $items) + '}')
                        if ($t.save -eq $done -and (Test-Path $part)) { Remove-Item $part -Force -ErrorAction SilentlyContinue }
                        $inRow = 0
                        break
                    } catch {
                        $msg = $_.Exception.Message
                        # 404: CVE.org has not published this file (yet). Not an error.
                        if ($msg -notmatch '^HTTP 404 ') { $failed++; $inRow++; $lastErr = $msg; Write-VdLog "CVE.org: $d was not downloaded: $msg" 'WARN'; break }
                    } finally { if (Test-Path $zip) { Remove-Item $zip -Force -ErrorAction SilentlyContinue } }
                }
                if ($null -eq $items -and (& $usable $part)) { $items = & $read $part }
            }
        } catch { $failed++; $lastErr = $_.Exception.Message; Write-VdLog "CVE.org: $d was not read: $lastErr" 'WARN' }
        if ($null -eq $items) { continue }
        $out.Days++
        foreach ($it in $items) { $found[[string]$it['id']] = $it }
    }
    if ($failed) { [void]$out.Errors.Add("$failed of $($days + 1) daily files were not read. Last error: $lastErr") }

    $from = $today.AddDays(-$days)
    foreach ($id in $found.Keys) {
        $it = $found[$id]
        if ($NvdMap[$id] -and (Add-VdCveOrgVersions $NvdMap[$id] $it)) { $out.Versioned++; continue }
        if ($MsrcVulns -and $MsrcVulns.ContainsKey($id)) { continue }
        if (-not $wantSev.ContainsKey(([string]$it['sev']).ToUpperInvariant())) { continue }
        $pub = [datetime]::MinValue
        if (-not [datetime]::TryParse([string]$it['published'], [ref]$pub) -or $pub -lt $from) { continue }
        $nv = $NvdMap[$id]
        if ($nv) {
            if (@($nv['cpes']).Count -gt 0) { continue }
            $nv['cpes'] = $it['cpes']; $nv['via'] = 'cveorg'
            if ($null -eq $nv['cvss']) { $nv['cvss'] = $it['cvss']; $nv['sev'] = $it['sev'] }
            $out.Filled++
        } else { $NvdMap[$id] = $it; $out.Added++ }
        # Counted for the log and the Coverage tab: records that name a product and give no version to compare.
        $bare = $true
        foreach ($e in $it['cpes']) { if ($e['vsi'] -or $e['vse'] -or $e['vei'] -or $e['vee'] -or ([string]$e['ver'] -notin '', '*', '-')) { $bare = $false; break } }
        if ($bare) { $out.NoVersion++ }
    }

    # Files older than the longest window are of no more use.
    foreach ($f in Get-ChildItem $script:VdCache -Filter 'cveorg-*.json' -ErrorAction SilentlyContinue) {
        if ($f.Name -match '(\d{4}-\d\d-\d\d)\.json$' -and [datetime]$Matches[1] -lt $oldest) { Remove-Item $f.FullName -Force -ErrorAction SilentlyContinue }
        elseif ($f.Name -like 'cveorg-part-*' -and $f.LastWriteTime -lt (Get-Date).AddDays(-3)) { Remove-Item $f.FullName -Force -ErrorAction SilentlyContinue }
    }
    return $out
}

# ---------------------------------------------------------------- FIRST EPSS
function Get-VdEpss {
    param([hashtable]$Wanted)
    $gz = Join-Path $script:VdCache 'epss.csv.gz'
    $fresh = (Test-Path $gz) -and (((Get-Date) - (Get-Item $gz).LastWriteTime).TotalHours -lt 20)
    $err = $null
    if (-not $fresh) {
        try { Invoke-VdRequest -Uri 'https://epss.empiricalsecurity.com/epss_scores-current.csv.gz' -OutFile "$gz.part" -MaxBytes 200MB | Out-Null; Move-Item "$gz.part" $gz -Force }
        catch { $err = $_.Exception.Message; Write-VdLog "EPSS download failed: $err" 'WARN' }
    }
    $map = @{}; $date = $null
    if (-not (Test-Path $gz)) { return @{ Map = $map; Date = $null; Error = $err } }
    $fs = [IO.File]::OpenRead($gz)
    try {
        $z = New-Object IO.Compression.GZipStream($fs, [IO.Compression.CompressionMode]::Decompress)
        $sr = New-Object IO.StreamReader($z)
        $lines = 0
        while ($null -ne ($line = $sr.ReadLine())) {
            # The real file has one line for each CVE. Far more lines means a wrong file.
            if (++$lines -gt 5000000) { $err = 'The EPSS file has more lines than expected. The rest was not read.'; Write-VdLog "EPSS: $err" 'WARN'; break }
            if ($line.StartsWith('#')) { if ($line -match 'score_date:([0-9-]+)') { $date = $Matches[1] }; continue }
            $i = $line.IndexOf(',')
            if ($i -lt 0) { continue }
            $cve = $line.Substring(0, $i)
            if (-not $Wanted.ContainsKey($cve)) { continue }
            $f = $line.Split(',')
            $map[$cve] = @([double]::Parse($f[1], [Globalization.CultureInfo]::InvariantCulture), [double]::Parse($f[2], [Globalization.CultureInfo]::InvariantCulture))
        }
        $sr.Close()
    } finally { $fs.Close() }
    return @{ Map = $map; Date = $date; Error = $err }
}
