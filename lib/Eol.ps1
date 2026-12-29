# End of support dates, from endoflife.date. One small file per product, kept for a week.
# The list of products is fixed. A request names a product, never a device and never what is installed.
# When the site cannot be reached, the saved copy is used. With no saved copy, the list in lib\eol-seed.json is used.
# Needs lib\Common.ps1 and lib\Feeds.ps1.

$script:VdEolSlugs = @('windows', 'windows-server', 'mssqlserver', 'office', 'dotnet', 'dotnetfx', 'oracle-jdk', 'python', 'nodejs', 'postgresql',
    'mysql', 'mongodb', 'msexchange', 'sharepoint', 'visual-studio', 'powershell', 'tomcat', 'php', 'citrix-vad')
$script:VdEolSeedPath = Join-Path $PSScriptRoot 'eol-seed.json'

# A date, 'ended' (support is over and the feed gives no date) or '' (still supported, or not known).
function ConvertTo-VdEolDate($V) {
    if ($V -is [bool]) { if ($V) { return 'ended' } else { return '' } }
    $s = [string]$V
    if ($s -match '^\d{4}-\d{2}-\d{2}$') { return $s }
    return ''
}

function ConvertTo-VdEolCycles($List) {
    $out = New-Object System.Collections.ArrayList
    foreach ($c in @($List)) {
        if (-not $c) { continue }
        $cy = ([string]$c['cycle']).Trim().ToLowerInvariant()
        if (-not $cy -or $cy.Length -gt 40) { continue }
        $x = ConvertTo-VdEolDate $c['extendedSupport']; if ($x -eq 'ended') { $x = '' }
        $link = [string]$c['link']; if ($link -notmatch '^https://[A-Za-z0-9./_?=&%#:+~-]+$' -or $link.Length -gt 300) { $link = '' }
        [void]$out.Add(@{ cycle = $cy; eol = (ConvertTo-VdEolDate $c['eol']); ext = $x; latest = ([string]$c['latest']).Trim(); link = $link })
    }
    return , $out.ToArray()
}

function Get-VdEol($Cfg) {
    $r = @{ Enabled = [bool]$Cfg.General.EolEnabled; Products = @{}; Error = $null; Fresh = 0; Cached = 0; Seed = 0 }
    if (-not $r.Enabled) { return $r }
    $seed = $null; $down = $false
    foreach ($slug in $script:VdEolSlugs) {
        $text = $null
        $name = "eol-$slug.json"
        if ($down) {
            # The site did not answer for an earlier product. Do not wait for it again in this run.
            $path = Join-Path $script:VdCache $name
            if (Test-Path $path) { $text = [IO.File]::ReadAllText($path, [Text.Encoding]::UTF8); $r.Cached++ }
        } else {
            try {
                $dl = Get-VdCachedDownload -Name $name -MaxAgeHours 168 -Fetch {
                    $t = (Invoke-VdRequest -Uri "https://endoflife.date/api/$slug.json" -TimeoutSec 30).Content
                    if ($t -notmatch '^\s*\[\s*\{') { throw 'endoflife.date did not send the expected list.' }
                    $t
                }
                $text = $dl.Text
                if ($dl.Error) { $down = $true; if (-not $r.Error) { $r.Error = [string]$dl.Error } }
                if ($dl.FromCache) { $r.Cached++ } else { $r.Fresh++ }
            } catch { $down = $true; if (-not $r.Error) { $r.Error = [string]$_.Exception.Message } }
        }
        $cycles = $null
        if ($text) { try { $cycles = ConvertTo-VdEolCycles (ConvertFrom-VdJson $text) } catch { $cycles = $null } }
        if (-not $cycles -or -not $cycles.Count) {
            if ($null -eq $seed) { $seed = @{}; try { $sj = Read-VdJsonFile $script:VdEolSeedPath; if ($sj -and $sj['products']) { $seed = $sj['products'] } } catch { $seed = @{} } }
            if ($seed[$slug]) { $cycles = ConvertTo-VdEolCycles $seed[$slug]; if ($text) { $r.Cached-- }; $r.Seed++ }
        }
        if ($cycles -and $cycles.Count) { $r.Products[$slug] = $cycles }
    }
    return $r
}

# ---------------------------------------------------------------- Windows
# Microsoft gives Enterprise and Education a longer time than Home and Pro, and LTSC longer again.
# The kind of one feed row, from the end of its name: 11-24h2-e, 11-24h2-w, 10-21h2-e-lts, 10-21h2-iot-lts, 1809-sac.
function Get-VdEolWinKind([string]$Cycle) {
    if ($Cycle -match '-iot(-lts)?$') { return 'iot' }
    if ($Cycle -match '-lts$') { return 'lts' }
    if ($Cycle -match '-(sac|ac)$') { return 'sac' }
    if ($Cycle -match '-e$') { return 'e' }
    if ($Cycle -match '-w$') { return 'w' }
    return 'all'
}

# Key3 is the build without the patch level, such as 10.0.26100. Edition comes from Get-VdWinEdition.
function Find-VdEolWindows($Eol, [bool]$Server, [string]$Key3, [string]$Edition) {
    if (-not $Eol -or -not $Key3) { return $null }
    $slug = if ($Server) { 'windows-server' } else { 'windows' }
    $cycles = $Eol.Products[$slug]
    if (-not $cycles) { return $null }
    $by = @{}
    foreach ($c in $cycles) {
        if ($c.latest -ne $Key3 -and -not $c.latest.StartsWith("$Key3.")) { continue }
        $kind = Get-VdEolWinKind $c.cycle
        if (-not $by.ContainsKey($kind)) { $by[$kind] = $c }
    }
    if (-not $by.Count) { return $null }
    $order = if ($Server) { @('all', 'sac') } else {
        switch ($Edition) { 'iot' { @('iot', 'lts', 'e', 'all') } 'lts' { @('lts', 'e', 'all') } 'e' { @('e', 'all', 'w') } default { @('w', 'all', 'e') } }
    }
    $kind = $null
    foreach ($k in $order) { if ($by.ContainsKey($k)) { $kind = $k; break } }
    if (-not $kind) { return $null }
    $c = $by[$kind]
    if (-not $c.eol) { return $null }
    $hit = @{ slug = $slug; cycle = $c.cycle; eol = $c.eol; ext = $c.ext; link = $c.link; kind = $kind; alt = ''; note = '' }
    # No edition in the inventory: the Home and Pro date is shown, with the later date beside it.
    if (-not $Server -and -not $Edition -and $kind -eq 'w' -and $by.ContainsKey('e') -and $by['e'].eol -and $by['e'].eol -ne $c.eol) { $hit.alt = $by['e'].eol; $hit.note = 'ed' }
    return $hit
}

function Get-VdEolEditionText([string]$Kind) {
    switch ($Kind) { 'e' { return 'Enterprise and Education' } 'w' { return 'Home and Pro' } 'lts' { return 'Enterprise LTSC' } 'iot' { return 'IoT Enterprise' } }
    return ''
}

# ---------------------------------------------------------------- installed software
# Only names that start like a product below are looked at, so a large inventory costs little.
$script:VdEolAppGate = [regex]'(?i)^(Microsoft (SQL Server|Office|Visio|Project|\.NET|Windows Desktop Runtime|ASP\.NET Core|Exchange Server|SharePoint|Visual Studio) |Visual Studio |Java|Python \d|Node\.js$|PostgreSQL \d|MySQL Server \d|MongoDB \d|PowerShell \d|Apache Tomcat \d|PHP \d|Citrix .*Virtual Delivery Agent|Virtual Delivery Agent)'
$script:VdEolSql = @{ '2005' = @('9.0', '9.00'); '2008' = @('10.0', '10.00'); '2008 R2' = @('10.50'); '2012' = @('11.0'); '2014' = @('12.0'); '2016' = @('13.0'); '2017' = @('14.0'); '2019' = @('15.0'); '2022' = @('16.0'); '2025' = @('17.0') }

# What an installed program is, in the words of the feed: the product, the version rows to try, and the name to show.
# prefix = $true: every row that starts with one of the names counts, and the latest date wins (SQL Server service packs).
function Get-VdEolAppRef([string]$Name, [string]$Version) {
    $n = ([string]$Name).Trim()
    if (-not $n -or -not $script:VdEolAppGate.IsMatch($n)) { return $null }
    $vp = @(([string]$Version).Trim().Split('.'))
    $vMajor = if ($vp.Count -ge 1 -and $vp[0] -match '^\d+$') { $vp[0] } else { '' }
    $vMinor = if ($vp.Count -ge 2 -and $vp[1] -match '^\d+$') { $vp[1] } else { '' }
    if ($n -match '(?i)^Microsoft SQL Server (2005|2008 R2|2008|2012|2014|2016|2017|2019|2022|2025)( \((64|32)-bit\))?$') {
        $y = $Matches[1].ToUpperInvariant()
        return @{ slug = 'mssqlserver'; cycles = $script:VdEolSql[$y]; prefix = $true; label = "Microsoft SQL Server $y" }
    }
    if ($n -match '(?i)^Microsoft (Office|Visio|Project) (LTSC )?(Professional Plus|Professional|Standard|Home and Business|Home and Student|Pro) (2007|2010|2013|2016|2019|2021|2024)( - [a-z]{2}-[a-z]{2})?$') {
        $what = (Get-Culture).TextInfo.ToTitleCase($Matches[1].ToLowerInvariant()); $y = $Matches[4]
        $cy = if ($Matches[2] -and $y -eq '2024') { @('2024-ltsc', '2024') } else { @($y) }
        return @{ slug = 'office'; cycles = $cy; prefix = $false; label = "Microsoft $what $(if ($Matches[2]) { 'LTSC ' })$y" }
    }
    if ($n -match '(?i)^Microsoft (\.NET (Core )?(Runtime|SDK)|Windows Desktop Runtime|ASP\.NET Core)\b[^\d]*(\d+)\.(\d+)\.\d+') {
        $ma = [int]$Matches[4]; $mi = $Matches[5]
        if ($ma -ge 5) { return @{ slug = 'dotnet'; cycles = @("$ma"); prefix = $false; label = "Microsoft .NET $ma" } }
        return @{ slug = 'dotnet'; cycles = @("$ma.$mi"); prefix = $false; label = "Microsoft .NET Core $ma.$mi" }
    }
    if ($n -match '(?i)^Microsoft \.NET Framework (\d\.\d(\.\d)?)( \([^)]*\))?$') {
        return @{ slug = 'dotnetfx'; cycles = @($Matches[1]); prefix = $false; label = "Microsoft .NET Framework $($Matches[1])" }
    }
    if ($n -match '(?i)^Java(\(TM\))? (\d+) Update \d+' -or $n -match '(?i)^Java(\(TM\))? SE (?:Development Kit|Runtime Environment) (\d+)') {
        return @{ slug = 'oracle-jdk'; cycles = @($Matches[2]); prefix = $false; label = "Oracle Java $($Matches[2])" }
    }
    if ($n -match '(?i)^Python (\d)\.(\d+)\.\d+') { $cy = "$($Matches[1]).$($Matches[2])"; return @{ slug = 'python'; cycles = @($cy); prefix = $false; label = "Python $cy" } }
    if ($n -match '(?i)^Node\.js$') { if (-not $vMajor) { return $null }; return @{ slug = 'nodejs'; cycles = @($vMajor); prefix = $false; label = "Node.js $vMajor" } }
    if ($n -match '(?i)^PostgreSQL (\d+)(\.(\d+))?') {
        $ma = [int]$Matches[1]; $mi = if ($Matches[3]) { $Matches[3] } else { $vMinor }
        if ($ma -ge 10) { return @{ slug = 'postgresql'; cycles = @("$ma"); prefix = $false; label = "PostgreSQL $ma" } }
        if ($mi -eq '') { return $null }
        return @{ slug = 'postgresql'; cycles = @("$ma.$mi"); prefix = $false; label = "PostgreSQL $ma.$mi" }
    }
    if ($n -match '(?i)^MySQL Server (\d+\.\d+)') { return @{ slug = 'mysql'; cycles = @($Matches[1]); prefix = $false; label = "MySQL Server $($Matches[1])" } }
    if ($n -match '(?i)^MongoDB (\d+\.\d+)\.\d+') { return @{ slug = 'mongodb'; cycles = @($Matches[1]); prefix = $false; label = "MongoDB $($Matches[1])" } }
    if ($n -match '(?i)^Microsoft Exchange Server (2007|2010|2013|2016|2019)\b') { return @{ slug = 'msexchange'; cycles = @($Matches[1]); prefix = $false; label = "Microsoft Exchange Server $($Matches[1])" } }
    if ($n -match '(?i)^Microsoft SharePoint (Server|Foundation) (2007|2010|2013|2016|2019)\b') { return @{ slug = 'sharepoint'; cycles = @($Matches[2]); prefix = $false; label = "Microsoft SharePoint $($Matches[2])" } }
    if ($n -match '(?i)^(Microsoft )?Visual Studio (Community|Professional|Enterprise|Build Tools) (2017|2019|2022|2026)\b') {
        if (-not $vMajor -or $vMinor -eq '') { return $null }
        return @{ slug = 'visual-studio'; cycles = @("$vMajor.$vMinor"); prefix = $false; label = "Visual Studio $($Matches[3]) version $vMajor.$vMinor" }
    }
    if ($n -match '(?i)^PowerShell (\d+)(\.(\d+))?') {
        $ma = $Matches[1]; $mi = if ($Matches[3]) { $Matches[3] } elseif ($vMajor -eq $ma) { $vMinor } else { '' }
        if ($mi -eq '') { return $null }
        return @{ slug = 'powershell'; cycles = @("$ma.$mi"); prefix = $false; label = "PowerShell $ma.$mi" }
    }
    if ($n -match '(?i)^Apache Tomcat (\d+)\.(\d+)') { return @{ slug = 'tomcat'; cycles = @("$($Matches[1]).$($Matches[2])", $Matches[1]); prefix = $false; label = "Apache Tomcat $($Matches[1]).$($Matches[2])" } }
    if ($n -match '(?i)^PHP (\d+\.\d+)') { return @{ slug = 'php'; cycles = @($Matches[1]); prefix = $false; label = "PHP $($Matches[1])" } }
    if ($n -match '(?i)Virtual Delivery Agent') {
        if ($vMajor -match '^\d{4}$') { return @{ slug = 'citrix-vad'; cycles = @($vMajor); prefix = $false; label = "Citrix Virtual Delivery Agent $vMajor" } }
        if ($vMajor -eq '7' -and $vMinor -eq '15') { return @{ slug = 'citrix-vad'; cycles = @('7.15'); prefix = $false; label = 'Citrix Virtual Delivery Agent 7.15' } }
    }
    return $null
}

function Find-VdEolApp($Eol, [string]$Name, [string]$Version) {
    if (-not $Eol) { return $null }
    $ref = Get-VdEolAppRef $Name $Version
    if (-not $ref) { return $null }
    $cycles = $Eol.Products[$ref.slug]
    if (-not $cycles) { return $null }
    $best = $null; $found = 0
    foreach ($want in $ref.cycles) {
        $w = ([string]$want).ToLowerInvariant()
        foreach ($c in $cycles) {
            if ($c.cycle -ne $w -and -not ($ref.prefix -and $c.cycle.StartsWith("$w-"))) { continue }
            $found++
            if (-not $c.eol) { if ($ref.prefix) { return $null } else { continue } }
            # 'ended' sorts below every date, so a row with a date wins.
            if (-not $best -or ($c.eol -ne 'ended' -and ($best.eol -eq 'ended' -or $c.eol -gt $best.eol))) { $best = $c }
        }
        if ($best -and -not $ref.prefix) { break }
    }
    if (-not $best) { return $null }
    return @{ slug = $ref.slug; cycle = $best.cycle; label = $ref.label; eol = $best.eol; ext = $best.ext; link = $best.link; alt = ''
        note = $(if ($ref.prefix -and $found -gt 1) { 'sp' } else { '' }) }
}
