# Code scan, server side: builds the library advisory pack from OSV, publishes the scanner kit,
# and reads the result files that the scanner saves. Dot-source after Common.ps1. Windows PowerShell 5.1 compatible.
#
# data\cache\osv\<ecosystem>.zip   the OSV download for one ecosystem
# data\codepack\<ecosystem>.tsv    one line per package and advisory: name, id, cve, severity, kev, ranges, summary
# data\codepack\index.json         when the pack was made, and its counts
# data\code.json                   what the Code tab shows

$script:VdCodeEcos = @('npm', 'PyPI', 'NuGet', 'Maven', 'Go', 'crates.io', 'Packagist', 'RubyGems', 'Pub', 'Hex', 'GitHub Actions', 'SwiftURL')
$script:VdCodePackDir = Join-Path $script:VdData 'codepack'
$script:VdCodeScanDir = Join-Path $script:VdRoot 'codescan'

function Get-VdCodeEcoFile([string]$Eco) { return (($Eco.ToLowerInvariant() -replace '[^a-z0-9]+', '-').Trim('-')) }

# The same rule as in Scan-Code.ps1. Both sides must agree on the key of a package.
function ConvertTo-VdPackageKey([string]$Eco, [string]$Name) {
    $n = $Name.Trim().ToLowerInvariant()
    if ($Eco -eq 'PyPI') { $n = $n -replace '[-_.]+', '-' }
    if ($Eco -eq 'SwiftURL') { $n = ($n -replace '^[a-z]+://', '') -replace '\.git$', '' }
    return $n
}

function ConvertTo-VdCodeSeverity([string]$S) {
    switch ($S.ToUpperInvariant()) { 'CRITICAL' { return 'Critical' } 'HIGH' { return 'High' } 'MODERATE' { return 'Medium' } 'MEDIUM' { return 'Medium' } 'LOW' { return 'Low' } default { return 'Unknown' } }
}

# One OSV advisory (parsed JSON) to pack rows for one ecosystem. Returns @{ key = row } where key = package|cve-or-id.
# A row is @{ name; id; cve; sev; kev; ranges = list of 'introduced~fixed~last' or '=version'; sum }.
function ConvertTo-VdOsvRows($J, [string]$Eco, $KevMap) {
    $out = @{}
    if (-not $J -or $J['withdrawn']) { return $out }
    $id = [string]$J['id']
    if (-not $id) { return $out }
    $cve = ''
    foreach ($a in @($J['aliases'])) { if ([string]$a -match '^CVE-\d{4}-\d+$') { $cve = [string]$a; break } }
    if (-not $cve -and $id -match '^CVE-\d{4}-\d+$') { $cve = $id }
    $mal = $id.StartsWith('MAL-')
    $sev = if ($mal) { 'Malware' } else { 'Unknown' }
    if (-not $mal -and $J['database_specific'] -and $J['database_specific']['severity']) { $sev = ConvertTo-VdCodeSeverity ([string]$J['database_specific']['severity']) }
    $kev = if ($cve -and $KevMap -and $KevMap.ContainsKey($cve)) { 1 } else { 0 }
    $sum = [string]$J['summary']
    if (-not $sum) { $sum = [string]$J['details'] }
    $sum = ($sum -replace '[\t\r\n]+', ' ').Trim()
    if ($sum.Length -gt 160) { $sum = $sum.Substring(0, 157) + '...' }
    foreach ($af in @($J['affected'])) {
        if (-not $af -or -not $af['package'] -or [string]$af['package']['ecosystem'] -ne $Eco) { continue }
        $name = ConvertTo-VdPackageKey $Eco ([string]$af['package']['name'])
        if (-not $name -or $name.Contains("`t")) { continue }
        $ranges = New-Object System.Collections.ArrayList
        foreach ($r in @($af['ranges'])) {
            if (-not $r -or [string]$r['type'] -eq 'GIT') { continue }
            $intro = $null
            foreach ($e in @($r['events'])) {
                if (-not $e) { continue }
                if ($e.ContainsKey('introduced')) { if ($null -ne $intro) { [void]$ranges.Add("$intro~~") }; $intro = [string]$e['introduced'] }
                elseif ($e.ContainsKey('fixed')) { [void]$ranges.Add("$(if ($null -ne $intro) { $intro } else { '0' })~$([string]$e['fixed'])~"); $intro = $null }
                elseif ($e.ContainsKey('last_affected')) { [void]$ranges.Add("$(if ($null -ne $intro) { $intro } else { '0' })~~$([string]$e['last_affected'])"); $intro = $null }
            }
            if ($null -ne $intro) { [void]$ranges.Add("$intro~~") }
        }
        if (-not $ranges.Count) { foreach ($v in (@($af['versions']) | Select-Object -First 200)) { if ($v) { [void]$ranges.Add("=$v") } } }
        if (-not $ranges.Count) { continue }
        $key = "$name|$(if ($cve) { $cve } else { $id })"
        if ($out.ContainsKey($key)) { foreach ($x in $ranges) { if ($out[$key].ranges -notcontains $x) { [void]$out[$key].ranges.Add($x) } } }
        else { $out[$key] = @{ name = $name; id = $id; cve = $cve; sev = $sev; kev = $kev; ranges = $ranges; sum = $sum } }
    }
    return $out
}

function ConvertTo-VdPackLine($Row) {
    $clean = { param($s) ([string]$s) -replace '[\t\r\n;]', ' ' }
    return (@($Row.name, $Row.id, $Row.cve, $Row.sev, [string]$Row.kev, ((@($Row.ranges) | ForEach-Object { & $clean $_ }) -join ';'), $Row.sum) -join "`t")
}

# Builds one ecosystem file from its OSV zip. Returns the counts.
function Build-VdCodePackFile([string]$Zip, [string]$Tsv, [string]$Eco, $KevMap) {
    Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction SilentlyContinue
    $rows = @{}; $adv = 0; $mal = 0
    $ser = New-VdSerializer
    $pkgRe = New-Object Text.RegularExpressions.Regex('"package"\s*:\s*\{[^}]*\}')
    $nameRe = New-Object Text.RegularExpressions.Regex('"name"\s*:\s*"((?:[^"\\]|\\.)*)"')
    $ecoNeedle = '"ecosystem"'
    $za = [IO.Compression.ZipFile]::OpenRead($Zip)
    try {
        foreach ($en in $za.Entries) {
            if (-not $en.Name.EndsWith('.json')) { continue }
            $sr = New-Object IO.StreamReader($en.Open())
            try { $text = $sr.ReadToEnd() } finally { $sr.Close() }
            # Most malware advisories cover every version. Those need no full parse.
            if ($en.Name.StartsWith('MAL-') -and -not $text.Contains('"fixed"') -and -not $text.Contains('"last_affected"') -and -not $text.Contains('"versions"') -and -not $text.Contains('"withdrawn"')) {
                $id = $en.Name.Substring(0, $en.Name.Length - 5)
                foreach ($m in $pkgRe.Matches($text)) {
                    $p = $m.Value
                    if (-not $p.Contains($ecoNeedle) -or $p -notmatch ('"ecosystem"\s*:\s*"' + [regex]::Escape($Eco) + '"')) { continue }
                    $nm = $nameRe.Match($p)
                    if (-not $nm.Success -or $nm.Groups[1].Value.Contains('\')) { continue }
                    $name = ConvertTo-VdPackageKey $Eco $nm.Groups[1].Value
                    $key = "$name|$id"
                    if (-not $rows.ContainsKey($key)) { $rows[$key] = @{ name = $name; id = $id; cve = ''; sev = 'Malware'; kev = 0; ranges = @('0~~'); sum = 'Malicious package' }; $mal++ }
                }
                continue
            }
            try { $j = $ser.DeserializeObject($text) } catch { continue }
            $got = ConvertTo-VdOsvRows $j $Eco $KevMap
            foreach ($key in $got.Keys) {
                $new = $got[$key]
                if ($rows.ContainsKey($key)) {
                    $old = $rows[$key]
                    # The same CVE from two sources: keep the GitHub advisory, which has the severity.
                    if ($old.id -ne $new.id) { if ($new.id.StartsWith('GHSA-') -and -not $old.id.StartsWith('GHSA-')) { $rows[$key] = $new }; continue }
                    foreach ($x in $new.ranges) { if ($old.ranges -notcontains $x) { $old.ranges = @($old.ranges) + $x } }
                    continue
                }
                $rows[$key] = $new
                if ($new.sev -eq 'Malware') { $mal++ } else { $adv++ }
            }
        }
    } finally { $za.Dispose() }
    $sb = New-Object Text.StringBuilder
    foreach ($key in ($rows.Keys | Sort-Object)) { [void]$sb.Append((ConvertTo-VdPackLine $rows[$key])).Append("`n") }
    Write-VdTextFile $Tsv $sb.ToString()
    return @{ rows = $rows.Count; advisories = $adv; malware = $mal }
}

# Downloads what changed and rebuilds those ecosystem files. Returns the index.
function Update-VdCodePack($KevMap, [bool]$UseCache) {
    $cache = Join-Path $script:VdCache 'osv'
    foreach ($d in $cache, $script:VdCodePackDir) { if (-not (Test-Path $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null } }
    $indexPath = Join-Path $script:VdCodePackDir 'index.json'
    $index = Read-VdJsonFile $indexPath
    if (-not $index -or -not $index['ecos']) { $index = @{ ecos = @{} } }
    $kevN = if ($KevMap) { $KevMap.Count } else { 0 }
    foreach ($eco in $script:VdCodeEcos) {
        $f = Get-VdCodeEcoFile $eco
        $zip = Join-Path $cache "$f.zip"; $tsv = Join-Path $script:VdCodePackDir "$f.tsv"
        $err = $null
        $fresh = (Test-Path $zip) -and (((Get-Date) - (Get-Item $zip).LastWriteTime).TotalHours -lt 20)
        if (-not $fresh -and -not ($UseCache -and (Test-Path $zip))) {
            Set-VdStatus @{ phase = "Code scan: downloading library advisories for $eco" }
            try {
                Invoke-VdRequest -Uri ('https://osv-vulnerabilities.storage.googleapis.com/' + [Uri]::EscapeDataString($eco) + '/all.zip') -OutFile "$zip.part" | Out-Null
                Move-Item "$zip.part" $zip -Force
            } catch { $err = $_.Exception.Message; Write-VdLog "Code scan: download for $eco failed: $err" 'WARN' }
        }
        if (-not (Test-Path $zip)) { $index['ecos'][$eco] = @{ rows = 0; error = $(if ($err) { $err } else { 'not downloaded' }) }; continue }
        $old = $index['ecos'][$eco]
        $stamp = (Get-Item $zip).LastWriteTimeUtc.ToString('yyyy-MM-ddTHH:mm:ssZ')
        # Rebuild when the download is new, or when the known exploited list changed size.
        if ((Test-Path $tsv) -and $old -and [string]$old['zip'] -eq $stamp -and [int]$old['kev'] -eq $kevN) { if ($err) { $old['error'] = $err } else { $old.Remove('error') }; continue }
        Set-VdStatus @{ phase = "Code scan: reading library advisories for $eco" }
        try {
            $t = Get-Date
            $c = Build-VdCodePackFile $zip $tsv $eco $KevMap
            $c['zip'] = $stamp; $c['kev'] = $kevN
            if ($err) { $c['error'] = $err }
            $index['ecos'][$eco] = $c
            Write-VdLog "Code scan: $eco has $($c.advisories) advisories and $($c.malware) malicious packages ($([int]((Get-Date) - $t).TotalSeconds) s)"
        } catch { $index['ecos'][$eco] = @{ rows = 0; error = $_.Exception.Message }; Write-VdLog "Code scan: advisories for $eco not read: $($_.Exception.Message)" 'WARN' }
    }
    $index['made'] = Get-VdIsoNow
    Write-VdJsonFile $indexPath $index
    return $index
}

# ---------------------------------------------------------------- the scanner kit on a share
function Test-VdKitPath([string]$Path) {
    if ($Path -notmatch '^(?:[A-Za-z]:\\|\\\\[^\\]+\\[^\\]+)') { return 'The kit folder must be a full path, such as \\server\share\CodeScan or D:\Share\CodeScan.' }
    if ($Path.IndexOfAny([IO.Path]::GetInvalidPathChars()) -ge 0 -or $Path -match '[<>|?*"]') { return 'The kit folder has a character that is not allowed in a path.' }
    $full = [IO.Path]::GetFullPath($Path).TrimEnd('\')
    $root = [IO.Path]::GetFullPath($script:VdRoot).TrimEnd('\')
    if ($full -eq $root -or $full.StartsWith($root + '\', [StringComparison]::OrdinalIgnoreCase)) { return 'Pick a kit folder outside the Bworld Secure folder.' }
    return $null
}

# Copies the scanner and the pack. Only writes its own files and never deletes anything in the folder.
function Publish-VdCodeKit($Cfg) {
    $path = ([string]$Cfg.Code.KitPath).Trim()
    if (-not $path) { throw 'Fill in the kit folder first.' }
    $why = Test-VdKitPath $path; if ($why) { throw $why }
    if (-not (Test-Path (Join-Path $script:VdCodePackDir 'index.json'))) { throw 'The library advisories are not downloaded yet. Switch on Code scan, save, and select Run now. Then write the kit.' }
    foreach ($d in $path, (Join-Path $path 'pack'), (Join-Path $path 'results')) { if (-not (Test-Path $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null } }
    $n = 0
    foreach ($f in Get-ChildItem $script:VdCodeScanDir -File) { Copy-Item $f.FullName (Join-Path $path $f.Name) -Force; $n++ }
    foreach ($f in Get-ChildItem $script:VdCodePackDir -File) { Copy-Item $f.FullName (Join-Path (Join-Path $path 'pack') $f.Name) -Force; $n++ }
    $msg = "Kit written to $path ($n files). People start ""Scan my code.cmd"" in it."
    Write-VdLog "Code scan: $msg"
    return $msg
}

# ---------------------------------------------------------------- results
# One result file is what Scan-Code.ps1 saved for one computer and user. It comes from other computers, so nothing in it is trusted:
# sizes are capped, and every value is turned into plain text or a number.
function ConvertTo-VdCodeText($V, [int]$Max) {
    $s = ([string]$V -replace '[\x00-\x1f\x7f]', ' ').Trim()
    if ($s.Length -gt $Max) { $s = $s.Substring(0, $Max) }
    return $s
}
function Read-VdCodeResult([string]$File) {
    if ((Get-Item $File).Length -gt 20MB) { return $null }
    $j = $null
    try { $j = ConvertFrom-VdJson ([IO.File]::ReadAllText($File)) } catch { return $null }
    if (-not $j -or -not ($j -is [System.Collections.IDictionary]) -or -not $j['projects']) { return $null }
    $at = ConvertTo-VdCodeText $j['at'] 30
    if ($at -notmatch '^\d{4}-\d{2}-\d{2}T') { return $null }
    $out = New-Object System.Collections.ArrayList
    foreach ($p in (@($j['projects']) | Select-Object -First 2000)) {
        if (-not ($p -is [System.Collections.IDictionary])) { continue }
        $fs = New-Object System.Collections.ArrayList
        foreach ($f in (@($p['findings']) | Select-Object -First 3000)) {
            if (-not ($f -is [System.Collections.IDictionary])) { continue }
            $t = ConvertTo-VdCodeText $f['t'] 10
            if ($t -notin 'vuln', 'malware', 'secret') { continue }
            $sev = ConvertTo-VdCodeText $f['sev'] 10
            if ($sev -notin 'Critical', 'High', 'Medium', 'Low', 'Unknown', 'Malware', 'Secret') { $sev = 'Unknown' }
            [void]$fs.Add(@{ t = $t; eco = (ConvertTo-VdCodeText $f['eco'] 20); pkg = (ConvertTo-VdCodeText $f['pkg'] 200); ver = (ConvertTo-VdCodeText $f['ver'] 60)
                id = (ConvertTo-VdCodeText $f['id'] 40); cve = $(if ([string]$f['cve'] -match '^CVE-\d{4}-\d+$') { [string]$f['cve'] } else { '' }); sev = $sev; kev = $(if ($f['kev']) { 1 } else { 0 })
                fix = (ConvertTo-VdCodeText $f['fix'] 60); file = (ConvertTo-VdCodeText $f['file'] 260); sum = (ConvertTo-VdCodeText $f['sum'] 200); line = $(try { [int]$f['line'] } catch { 0 }) })
        }
        $pat = ConvertTo-VdCodeText $p['at'] 30
        [void]$out.Add(@{ path = (ConvertTo-VdCodeText $p['path'] 300); name = (ConvertTo-VdCodeText $p['name'] 120); remote = (ConvertTo-VdCodeText $p['remote'] 200); git = [bool]$p['git']
            deps = $(try { [int]$p['deps'] } catch { 0 }); ecos = @(@($p['ecos']) | Select-Object -First 20 | ForEach-Object { ConvertTo-VdCodeText $_ 20 }); at = $(if ($pat -match '^\d{4}-\d{2}-\d{2}T') { $pat } else { $at }); findings = $fs.ToArray() })
    }
    return @{ computer = (ConvertTo-VdCodeText $j['computer'] 64); user = (ConvertTo-VdCodeText $j['user'] 100); at = $at; pack = (ConvertTo-VdCodeText $j['pack'] 30); projects = $out.ToArray() }
}

# Reads every result file of a folder. Files older than $KeepDays are left out.
function Get-VdCodeResults([string]$Folder, [int]$KeepDays) {
    $list = New-Object System.Collections.ArrayList
    if (-not $Folder -or -not (Test-Path $Folder)) { return $list.ToArray() }
    $cut = (Get-Date).ToUniversalTime().AddDays(-$KeepDays).ToString('yyyy-MM-ddTHH:mm:ssZ')
    foreach ($f in (Get-ChildItem $Folder -Filter '*.json' -File -ErrorAction SilentlyContinue | Select-Object -First 20000)) {
        $r = $null
        try { $r = Read-VdCodeResult $f.FullName } catch { $r = $null }
        if ($r -and $r.at -ge $cut) { [void]$list.Add($r) }
    }
    return $list.ToArray()
}

# Sample results for demo runs, so the Code tab is not empty.
function New-VdDemoCodeResults {
    $now = (Get-Date).ToUniversalTime()
    $at = { param([int]$h) $now.AddHours(-$h).ToString('yyyy-MM-ddTHH:mm:ssZ') }
    $v = { param($eco, $pkg, $ver, $id, $cve, $sev, $kev, $fix, $file, $sum) @{ t = 'vuln'; eco = $eco; pkg = $pkg; ver = $ver; id = $id; cve = $cve; sev = $sev; kev = $kev; fix = $fix; file = $file; sum = $sum; line = 0 } }
    $log4j = & $v 'Maven' 'org.apache.logging.log4j:log4j-core' '2.14.1' 'GHSA-jfh8-c2jp-5v3q' 'CVE-2021-44228' 'Critical' 1 '2.15.0' 'pom.xml' 'Remote code injection in Log4j'
    $lodash = & $v 'npm' 'lodash' '4.17.15' 'GHSA-35jh-r3h4-6jhm' 'CVE-2021-23337' 'High' 0 '4.17.21' 'package-lock.json' 'Command injection in lodash'
    $axios = & $v 'npm' 'axios' '0.21.1' 'GHSA-cph5-m8f7-6c5x' 'CVE-2021-3749' 'High' 0 '0.21.2' 'package-lock.json' 'Inefficient regular expression in axios'
    $requests = & $v 'PyPI' 'requests' '2.25.1' 'GHSA-j8r2-6x86-q33q' 'CVE-2023-32681' 'Medium' 0 '2.31.0' 'requirements.txt' 'Unintended leak of Proxy-Authorization header in requests'
    $pillow = & $v 'PyPI' 'pillow' '9.0.0' 'GHSA-j7hp-h8jx-5ppr' 'CVE-2023-4863' 'High' 1 '10.0.1' 'requirements.txt' 'libwebp: OOB write in BuildHuffmanTable'
    $json = & $v 'NuGet' 'newtonsoft.json' '12.0.3' 'GHSA-5crp-9r3c-p9vr' 'CVE-2024-21907' 'High' 0 '13.0.1' 'src\Api\Api.csproj' 'Improper handling of exceptional conditions in Newtonsoft.Json'
    $mal = @{ t = 'malware'; eco = 'npm'; pkg = 'colors-helper-pro'; ver = '1.0.2'; id = 'MAL-2026-0001'; cve = ''; sev = 'Malware'; kev = 0; fix = ''; file = 'package.json'; sum = 'Malicious package'; line = 0 }
    $sec = { param($file, $line, $what) @{ t = 'secret'; eco = ''; pkg = $what; ver = ''; id = ''; cve = ''; sev = 'Secret'; kev = 0; fix = ''; file = $file; sum = $what; line = $line } }
    $proj = { param($name, $path, $remote, $git, $deps, $ecos, $h, $fs) @{ name = $name; path = $path; remote = $remote; git = $git; deps = $deps; ecos = @($ecos); at = (& $at $h); findings = @($fs) } }
    return @(
        @{ computer = 'WS-10012'; user = 'CONTOSO\avery'; at = (& $at 5); pack = (& $at 20); projects = @(
            (& $proj 'invoice-bot' 'C:\Users\avery\source\invoice-bot' 'github.com/avery-dev/invoice-bot' $true 412 @('npm') 5 @($lodash, $axios, (& $sec '.env' 3 'OpenAI API key'))),
            (& $proj 'sales-dashboard' 'C:\Users\avery\source\sales-dashboard' '' $false 96 @('PyPI') 5 @($requests, $pillow))) },
        @{ computer = 'WS-10047'; user = 'CONTOSO\jordan'; at = (& $at 28); pack = (& $at 44); projects = @(
            (& $proj 'hr-export' 'C:\Projects\hr-export' 'dev.azure.com/contoso/HR/_git/hr-export' $true 58 @('NuGet') 28 @($json, (& $sec 'appsettings.json' 12 'Connection string with a password'))),
            (& $proj 'legacy-reports' 'C:\Projects\legacy-reports' 'dev.azure.com/contoso/Finance/_git/legacy-reports' $true 143 @('Maven') 28 @($log4j))) },
        @{ computer = 'WS-10101'; user = 'CONTOSO\sam'; at = (& $at 50); pack = (& $at 68); projects = @(
            (& $proj 'quote-helper' 'C:\Users\sam\Desktop\quote-helper' '' $false 231 @('npm', 'PyPI') 50 @($mal, $axios)),
            (& $proj 'team-site' 'C:\Users\sam\Documents\team-site' 'github.com/contoso/team-site' $true 310 @('npm') 50 @())) }
    )
}

# Writes data\code.json for the Code tab. $Sets = result sets from the kit folder and from the folders the server scanned itself.
function Write-VdCodeData($Sets, $Index, [bool]$Demo, [string[]]$Notes) {
    $out = @{ generated = (Get-VdIsoNow); demo = $Demo; packMade = $(if ($Index) { [string]$Index['made'] } else { '' }); ecos = $(if ($Index) { $Index['ecos'] } else { @{} }); sets = @($Sets); notes = @($Notes) }
    Write-VdJsonFile (Join-Path $script:VdData 'code.json') $out
}

# Folders the server scans itself: one full path per line.
function ConvertTo-VdCodeFolders([string]$Text) {
    return @(([string]$Text -split '[\r\n;]+') | ForEach-Object { $_.Trim().Trim('"') } | Where-Object { $_ } | Select-Object -First 50)
}
function Test-VdCodeFoldersText([string]$Text) {
    foreach ($f in (ConvertTo-VdCodeFolders $Text)) {
        if ($f -notmatch '^(?:[A-Za-z]:\\|\\\\[^\\]+\\[^\\]+)' -or $f -match '[<>|?*"]') { return "Company code folders: '$f' is not a full path. Use one path per line, such as D:\Repos or \\server\share\Repos." }
    }
    return $null
}

# Scans the company folders with the same scanner that people get in the kit.
function Invoke-VdCodeScan([string[]]$Folders) {
    $scanner = Join-Path $script:VdCodeScanDir 'Scan-Code.ps1'
    $r = & $scanner -Path $Folders -Pack $script:VdCodePackDir -Quiet -NoSave -PassThru
    if ($r -and $r.projects) { $r.user = 'Company code folders' }
    return $r
}

# Alerts for what is new in the code results: a malicious package, or a library with a known exploited CVE.
function Get-VdCodeAlerts($Sets, [bool]$Demo) {
    $path = Join-Path $script:VdData $(if ($Demo) { 'code-state-demo.json' } else { 'code-state.json' })
    $prev = Read-VdJsonFile $path
    $seen = @{}; $new = New-Object System.Collections.ArrayList
    foreach ($s in @($Sets)) {
        foreach ($p in @($s.projects)) {
            foreach ($f in @($p.findings)) {
                if ($f.t -ne 'malware' -and -not ($f.t -eq 'vuln' -and $f.kev)) { continue }
                $k = "$($s.computer)|$($p.path)|$($f.pkg)|$($f.id)".ToLowerInvariant()
                if ($seen.ContainsKey($k)) { continue }
                $seen[$k] = 1
                if ($prev -and $prev['seen'] -and $prev['seen'].ContainsKey($k)) { continue }
                if ($new.Count -ge 30) { continue }
                $title = if ($f.t -eq 'malware') { "Malicious package $($f.pkg) in project $($p.name) on $($s.computer)" }
                         else { "Library $($f.pkg) $($f.ver) with a known exploited vulnerability ($($f.cve)) in project $($p.name) on $($s.computer)" }
                [void]$new.Add((New-VdEvent 'code' 'Critical' $title @{ dev = [string]$s.computer; cve = [string]$f.cve }))
            }
        }
    }
    Write-VdJsonFile $path @{ seen = $seen; at = (Get-VdIsoNow) }
    return $new.ToArray()
}
