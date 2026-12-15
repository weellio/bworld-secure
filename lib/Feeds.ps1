# Vulnerability feeds: CISA KEV, Microsoft MSRC (CVRF), NVD 2.0, FIRST EPSS.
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

# ---------------------------------------------------------------- FIRST EPSS
function Get-VdEpss {
    param([hashtable]$Wanted)
    $gz = Join-Path $script:VdCache 'epss.csv.gz'
    $fresh = (Test-Path $gz) -and (((Get-Date) - (Get-Item $gz).LastWriteTime).TotalHours -lt 20)
    $err = $null
    if (-not $fresh) {
        try { Invoke-VdRequest -Uri 'https://epss.empiricalsecurity.com/epss_scores-current.csv.gz' -OutFile "$gz.part" | Out-Null; Move-Item "$gz.part" $gz -Force }
        catch { $err = $_.Exception.Message; Write-VdLog "EPSS download failed: $err" 'WARN' }
    }
    $map = @{}; $date = $null
    if (-not (Test-Path $gz)) { return @{ Map = $map; Date = $null; Error = $err } }
    $fs = [IO.File]::OpenRead($gz)
    try {
        $z = New-Object IO.Compression.GZipStream($fs, [IO.Compression.CompressionMode]::Decompress)
        $sr = New-Object IO.StreamReader($z)
        while ($null -ne ($line = $sr.ReadLine())) {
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
