# Bworld Secure: cleaned run log for support.
# Reads a run log, replaces names and IDs with labels, and adds the time per step.
# Nothing is sent anywhere. The page shows the text and the administrator decides what to do with it.

$script:VdLogNamePattern = '^collect-\d{8}-\d{6}\.log$'

# Hosts that are public and the same for everyone. Their names stay in a cleaned log.
$script:VdPublicHosts = @(
    'localhost', '127.0.0.1',
    'www.cisa.gov', 'cisa.gov', 'api.msrc.microsoft.com', 'services.nvd.nist.gov', 'nvd.nist.gov',
    'epss.empiricalsecurity.com', 'api.first.org', 'endoflife.date',
    'login.microsoftonline.com', 'login.microsoftonline.us',
    'graph.microsoft.com', 'graph.microsoft.us', 'dod-graph.microsoft.us',
    'api.securitycenter.microsoft.com', 'api-gcc.securitycenter.microsoft.us', 'api-gov.securitycenter.microsoft.us',
    'api.github.com', 'codeload.github.com', 'github.com', 'release-assets.githubusercontent.com', 'objects.githubusercontent.com',
    'catalog.update.microsoft.com', 'www.catalog.update.microsoft.com', 'support.microsoft.com', 'msrc.microsoft.com'
)
# Folder names of the tool itself. "data\logs" is a path, not DOMAIN\user.
$script:VdOwnFolders = @('data', 'lib', 'web', 'docs', 'tests', 'cache', 'logs', 'update')

function Get-VdLogList {
    if (-not (Test-Path $script:VdLogs)) { return @() }
    $files = Get-ChildItem $script:VdLogs -Filter 'collect-*.log' | Where-Object { $_.Name -match $script:VdLogNamePattern } | Sort-Object Name -Descending | Select-Object -First 30
    return @($files | ForEach-Object { $_.Name })
}

# The values of this installation that must not appear in a cleaned log: @{ value; label; word }
# word = $true: replace only as a whole word (for short or common values such as a database called TOOLS).
function Get-VdLogSecrets($Cfg, [hashtable]$Env) {
    $list = New-Object System.Collections.ArrayList
    $add = {
        param($Value, $Label, $Word)
        $v = ([string]$Value).Trim()
        if ($v.Length -lt 3) { return }
        [void]$list.Add(@{ value = $v; label = $Label; word = [bool]$Word })
    }
    $sql = ([string]$Cfg.Sccm.SqlServer).Trim()
    if ($sql) {
        & $add $sql '<sql-server>' $false
        $sqlHost = ($sql -split '[\\,]')[0]
        & $add $sqlHost '<sql-server>' $true
        & $add ($sqlHost -split '\.')[0] '<sql-server>' $true
    }
    & $add $Cfg.Sccm.Database '<site-database>' $true
    & $add $Cfg.Sccm.ToolsDatabase '<tools-database>' $true
    & $add $Cfg.Sccm.SqlUser '<sql-user>' $true
    & $add $Cfg.Azure.TenantId '<tenant-id>' $false
    & $add $Cfg.Azure.ClientId '<client-id>' $false
    & $add $Cfg.Azure.CertThumbprint '<thumbprint>' $false
    & $add $Cfg.Update.SigningThumbprint '<thumbprint>' $false
    & $add $Cfg.General.ProxyUrl '<proxy>' $false
    & $add (([string]$Cfg.General.ProxyUrl) -replace '^[a-z]+://', '' -replace '[:/].*$', '') '<proxy>' $true
    & $add $Cfg.Email.SmtpServer '<mail-server>' $true
    & $add $Cfg.Email.SmtpUser '<mail-user>' $true
    & $add $Cfg.Report.OrgName '<organization>' $false
    & $add $Cfg.Report.PreparedBy '<name>' $false
    $src = ([string]$Cfg.Update.Source).Trim()
    if ($src -and $src -notmatch '^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$') { & $add $src '<update-source>' $false }
    foreach ($c in @($Cfg.Sccm.CollectionFilter -split '[,;]')) { & $add $c '<collection-word>' $true }
    & $add $Env['USERDNSDOMAIN'] '<domain>' $false
    & $add $Env['COMPUTERNAME'] '<this-server>' $true
    & $add $Env['USERDOMAIN'] '<domain>' $true
    & $add $Env['USERNAME'] '<user>' $true
    # Longest first, so a full name is replaced before a part of it.
    return @($list | Sort-Object { $_.value.Length } -Descending)
}

function ConvertTo-VdCleanText([string]$Text, $Secrets) {
    $opt = [Text.RegularExpressions.RegexOptions]::IgnoreCase
    $t = $Text
    # 1. Values from this installation's settings.
    foreach ($s in @($Secrets)) {
        $pat = [regex]::Escape($s.value)
        if ($s.word) { $pat = '(?<![A-Za-z0-9_])' + $pat + '(?![A-Za-z0-9_])' }
        $label = $s.label
        $t = [regex]::Replace($t, $pat, { param($m) $label }.GetNewClosure(), $opt)
    }
    # 2. Web addresses: keep public hosts, hide the others, and always drop the query (it can hold a key).
    $public = $script:VdPublicHosts
    $t = [regex]::Replace($t, '(https?)://([^\s/?#"''<>]+)([^\s?#"''<>]*)(\?[^\s"''<>]*)?', {
        param($m)
        $h = $m.Groups[2].Value.ToLower() -replace ':\d+$', '' -replace '^.*@', ''
        $q = if ($m.Groups[4].Success) { '?<removed>' } else { '' }
        if ($public -contains $h) { return $m.Groups[1].Value + '://' + $m.Groups[2].Value + $m.Groups[3].Value + $q }
        return $m.Groups[1].Value + '://<host>' + $(if ($m.Groups[3].Value) { '/<path>' } else { '' }) + $q
    }.GetNewClosure(), $opt)
    # 3. Mail addresses.
    $t = [regex]::Replace($t, '[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+', '<email>')
    # 4. File shares and local paths.
    $t = [regex]::Replace($t, '\\\\[A-Za-z0-9_.$-]+(\\[^\s"''<>|]+)*', '<share>')
    $t = [regex]::Replace($t, '(?<![A-Za-z0-9])[A-Za-z]:\\[^\s"''<>|]*', '<path>')
    # 5. Accounts written as DOMAIN\user.
    $own = $script:VdOwnFolders
    $t = [regex]::Replace($t, '(?<![A-Za-z0-9_.\\-])([A-Za-z0-9_-]{2,})\\([A-Za-z0-9_.$-]{2,})(?![\\A-Za-z0-9_])', {
        param($m)
        if ($own -contains $m.Groups[1].Value.ToLower()) { return $m.Value }
        return '<account>'
    }.GetNewClosure())
    # 6. IDs, thumbprints, tokens and network addresses.
    $t = [regex]::Replace($t, '(?<![0-9A-Fa-f])[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}(?![0-9A-Fa-f])', '<id>')
    $t = [regex]::Replace($t, '(?<![0-9A-Za-z])[0-9A-Fa-f]{40}(?![0-9A-Za-z])', '<thumbprint>')
    $t = [regex]::Replace($t, '(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}', '$1 <token>', $opt)
    $t = [regex]::Replace($t, '(?<![A-Za-z0-9_./\\-])[A-Za-z0-9_+/=-]{40,}(?![A-Za-z0-9_./\\-])', '<token>')
    $t = [regex]::Replace($t, '(?<![0-9.])(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}(?![0-9.])', {
        param($m)
        if ($m.Value -eq '127.0.0.1') { return $m.Value }
        return '<ip>'
    })
    $t = [regex]::Replace($t, '(?<![A-Za-z0-9_.-])[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*\.(local|lan|corp|internal|intra|ad)(?![A-Za-z0-9_-])', '<host>', $opt)
    return $t
}

# Seconds between one log line and the next, for every step of 2 seconds or more.
function Get-VdLogTimings([string]$Text) {
    $rows = New-Object System.Collections.ArrayList
    $prev = $null; $prevMsg = ''; $first = $null; $last = $null
    foreach ($line in ($Text -split "`r?`n")) {
        if ($line -notmatch '^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) \[\w+\] (.*)$') { continue }
        $when = [datetime]::ParseExact($Matches[1], 'yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture)
        $msg = $Matches[2]
        if ($null -eq $first) { $first = $when }
        if ($null -ne $prev) {
            $sec = [int]($when - $prev).TotalSeconds
            if ($sec -ge 2) { [void]$rows.Add(@{ seconds = $sec; step = $prevMsg }) }
        }
        $prev = $when; $prevMsg = $msg; $last = $when
    }
    $total = if ($null -ne $first) { [int]($last - $first).TotalSeconds } else { 0 }
    return @{ rows = $rows.ToArray(); total = $total }
}

function Get-VdCleanLog($Cfg, [string]$Name) {
    $names = @(Get-VdLogList)
    if (-not $names.Count) { return @{ ok = $true; logs = @(); name = ''; text = '' } }
    if (-not $Name) { $Name = $names[0] }
    if ($Name -notmatch $script:VdLogNamePattern -or $names -notcontains $Name) { throw 'That run log was not found.' }
    $raw = [IO.File]::ReadAllText((Join-Path $script:VdLogs $Name))
    $envValues = @{ COMPUTERNAME = $env:COMPUTERNAME; USERDOMAIN = $env:USERDOMAIN; USERNAME = $env:USERNAME; USERDNSDOMAIN = $env:USERDNSDOMAIN }
    $clean = ConvertTo-VdCleanText $raw (Get-VdLogSecrets $Cfg $envValues)
    $tm = Get-VdLogTimings $raw
    $onOff = { param($b) if ($b) { 'on' } else { 'off' } }
    $yesNo = { param($b) if ($b) { 'yes' } else { 'no' } }
    $os = try { (Get-CimInstance Win32_OperatingSystem -ErrorAction Stop).Caption } catch { [Environment]::OSVersion.VersionString }
    $head = New-Object System.Collections.ArrayList
    [void]$head.Add("Bworld Secure $script:VdVersion cleaned run log: $Name")
    [void]$head.Add("System: $os, PowerShell $($PSVersionTable.PSVersion)")
    [void]$head.Add(('Sources: SCCM {0}, Intune {1}, Defender {2}, this computer {4}, demo data {3}' -f (& $onOff $Cfg.Sccm.Enabled), (& $onOff $Cfg.Intune.Enabled), (& $onOff $Cfg.Defender.Enabled), (& $onOff $Cfg.General.DemoMode), (& $onOff $Cfg.Local.Enabled)))
    [void]$head.Add(('Options: CM_SysSupport views {0}, NVD key {1}, proxy {2}, SCCM software from {3}' -f (& $yesNo ([string]$Cfg.Sccm.ToolsDatabase).Trim()), (& $yesNo ([string]$Cfg.General.NvdApiKey)), (& $yesNo ([string]$Cfg.General.ProxyUrl).Trim()), $Cfg.Sccm.SoftwareSource))
    [void]$head.Add('')
    [void]$head.Add('Time per step (2 seconds or more):')
    if ($tm.rows.Count) { foreach ($r in $tm.rows) { [void]$head.Add(('{0,6} s  {1}' -f $r.seconds, (ConvertTo-VdCleanText $r.step (Get-VdLogSecrets $Cfg $envValues)))) } }
    else { [void]$head.Add('     (no step took 2 seconds)') }
    [void]$head.Add(('{0,6} s  Total' -f $tm.total))
    [void]$head.Add('')
    [void]$head.Add('Log:')
    return @{ ok = $true; logs = $names; name = $Name; text = (($head -join "`r`n") + "`r`n" + $clean.TrimEnd() + "`r`n") }
}
