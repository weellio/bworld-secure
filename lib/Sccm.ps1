# SCCM / ConfigMgr inventory from the site database (CM_<SiteCode>) over SQL.
# Needs read access to the site database (db_datareader is enough).

function New-VdSqlConnection($Cfg) {
    $s = $Cfg.Sccm
    if (-not $s.SqlServer -or -not $s.Database) { throw 'Enter the SCCM SQL server and site database name in Settings.' }
    $b = New-Object System.Data.SqlClient.SqlConnectionStringBuilder
    $b['Data Source'] = [string]$s.SqlServer
    $b['Initial Catalog'] = [string]$s.Database
    $b['Application Name'] = 'Bworld Secure'
    $b['Connect Timeout'] = 30
    $b['Encrypt'] = [bool]$s.Encrypt
    $b['TrustServerCertificate'] = [bool]$s.TrustServerCertificate
    if ($s.SqlAuth -eq 'Sql') {
        $b['User ID'] = [string]$s.SqlUser
        $b['Password'] = Get-VdSecret $Cfg 'Sccm' 'SqlPassword'
    } else {
        $b['Integrated Security'] = $true
    }
    $c = New-Object System.Data.SqlClient.SqlConnection($b.ConnectionString)
    try { $c.Open() }
    catch {
        $m = $_.Exception.Message
        if ($b['Encrypt'] -and -not $b['TrustServerCertificate'] -and $m -match 'certificate|SSL|TLS|trust') {
            throw "$m The SQL server's certificate is not trusted by this server. Ask the DBA for a trusted certificate, or tick 'Trust the SQL server certificate' in Settings."
        }
        throw
    }
    return $c
}

function Invoke-VdSql {
    param($Cfg, [string]$Query, [hashtable]$Params = @{}, [scriptblock]$OnRow)
    $conn = New-VdSqlConnection $Cfg
    try {
        $cmd = $conn.CreateCommand()
        $cmd.CommandText = $Query
        $cmd.CommandTimeout = 900
        foreach ($k in $Params.Keys) { [void]$cmd.Parameters.AddWithValue($k, $Params[$k]) }
        $rd = $cmd.ExecuteReader()
        $rows = New-Object System.Collections.ArrayList
        try {
            $n = $rd.FieldCount
            while ($rd.Read()) {
                $vals = New-Object object[] $n
                [void]$rd.GetValues($vals)
                for ($i = 0; $i -lt $n; $i++) { if ($vals[$i] -is [DBNull]) { $vals[$i] = $null } }
                if ($OnRow) { & $OnRow $vals } else { [void]$rows.Add($vals) }
            }
        } finally { $rd.Close() }
        return , $rows
    } finally { $conn.Close() }
}

function Test-VdSccm($Cfg) {
    $rows = Invoke-VdSql $Cfg 'SELECT COUNT(*) FROM v_R_System WHERE Client0 = 1 AND ISNULL(Obsolete0,0) = 0'
    $msg = "Connected. $($rows[0][0]) active SCCM clients found."
    $db = Get-VdToolsDb $Cfg
    if ($db) {
        try {
            $n = (Invoke-VdSql $Cfg "SELECT COUNT(DISTINCT Computer_ResourceID) FROM $db.dbo.v_SCCM_ComputerUserOwner")[0][0]
            $msg += " CM_SysSupport views: owner data for $n computers."
        } catch { throw "Connected to SCCM, but the CM_SysSupport views in $db could not be read: $($_.Exception.Message)" }
    }
    return $msg
}

# ---- CM_SysSupport views (optional) ------------------------------------------
# A separate database on the same SQL server (often TOOLS) holds views that add the
# owner's full name, department, office, title and manager, and the friendly Lenovo model.

function Get-VdToolsDb($Cfg) {
    $db = ([string]$Cfg.Sccm.ToolsDatabase).Trim()
    if (-not $db) { return $null }
    if ($db -notmatch '^[A-Za-z0-9_\-]{1,128}$') { throw "The CM_SysSupport database name '$db' is not valid. Use letters, digits, - and _ only." }
    return "[$db]"
}

function ConvertFrom-VdToolsText([string]$s) {
    # The views write 'Unknown', 'N/A' or '-1' for blanks, and '|' for a comma inside a name.
    if (-not $s) { return '' }
    $s = ($s -replace '\s*\|\s*', ', ').Trim()
    if ($s -eq 'Unknown' -or $s -eq 'N/A' -or $s -eq '-1') { return '' }
    return $s
}

function ConvertFrom-VdManagerDn([string]$dn) {
    # CN=Smith\, John,OU=Users,DC=contoso,DC=com -> Smith, John
    if ($dn -match '^CN=((?:\\,|[^,])+)') { return ($Matches[1] -replace '\\,', ',').Trim() }
    return ''
}

function Add-VdSccmToolsDetails($Cfg, [hashtable]$Devices, $Warnings) {
    try { $db = Get-VdToolsDb $Cfg } catch { [void]$Warnings.Add($_.Exception.Message); return }
    if (-not $db) { return }
    Write-VdLog "SCCM: reading owners from the CM_SysSupport views in $db"
    try {
        $q = "SELECT Computer_ResourceID, Model, PrimaryUser_FullName, PrimaryUser_UserID, AssignedUser_FullName, AssignedUser_UserID FROM $db.dbo.v_SCCM_ComputerUserOwner"
        foreach ($r in (Invoke-VdSql $Cfg $q)) {
            $d = $Devices[[string]$r[0]]
            if (-not $d) { continue }
            $m = ConvertFrom-VdToolsText ([string]$r[1])
            if ($m) { $d.model = $m }
            if ($d.ownerId) { continue }
            # Assigned user = the SCCM primary user. Top user = the most frequent console user.
            $top = @((ConvertFrom-VdToolsText ([string]$r[2])), (ConvertFrom-VdToolsText ([string]$r[3])))
            $asg = @((ConvertFrom-VdToolsText ([string]$r[4])), (ConvertFrom-VdToolsText ([string]$r[5])))
            $order = if ($Cfg.Sccm.UsePrimaryUser) { @(, $asg) + @(, $top) } else { @(, $top) + @(, $asg) }
            foreach ($p in $order) {
                if ($p[1]) { $d.owner = if ($p[0]) { $p[0] } else { $p[1] }; $d.ownerId = $p[1].ToLowerInvariant(); break }
            }
        }
    } catch {
        [void]$Warnings.Add("Could not read the CM_SysSupport owner view in ${db}: $($_.Exception.Message)")
        Write-VdLog "SCCM: could not read v_SCCM_ComputerUserOwner: $($_.Exception.Message)" 'WARN'
        return
    }

    # User details. The TOOLS view first; if it fails (for example a manager name it cannot
    # parse), read the same AD attributes from v_R_User in the site database.
    $users = @{}
    $add = {
        param($id, $name, $dept, $title, $office, $mgr)
        $k = ([string]$id).ToLowerInvariant()
        if (-not $k -or $users.ContainsKey($k)) { return }
        $users[$k] = @{ name = $name; dept = $dept; title = $title; office = $office; mgr = $mgr }
    }
    try {
        foreach ($r in (Invoke-VdSql $Cfg "SELECT User_name0, [Full Name], Department, Title, User_Physical_Office, Manager FROM $db.dbo.v_SCCM_Users")) {
            & $add $r[0] (ConvertFrom-VdToolsText ([string]$r[1])) (ConvertFrom-VdToolsText ([string]$r[2])) (ConvertFrom-VdToolsText ([string]$r[3])) (ConvertFrom-VdToolsText ([string]$r[4])) (ConvertFrom-VdToolsText ([string]$r[5]))
        }
    } catch {
        Write-VdLog "SCCM: v_SCCM_Users failed, reading v_R_User instead: $($_.Exception.Message)" 'WARN'
        try {
            foreach ($r in (Invoke-VdSql $Cfg 'SELECT User_Name0, Full_User_Name0, department0, title0, physicalDeliveryOfficeNam, manager FROM v_R_User')) {
                & $add $r[0] ([string]$r[1]).Trim() ([string]$r[2]).Trim() ([string]$r[3]).Trim() ([string]$r[4]).Trim() (ConvertFrom-VdManagerDn ([string]$r[5]))
            }
        } catch {
            [void]$Warnings.Add("Could not read user department, office, title and manager: $($_.Exception.Message)")
            Write-VdLog "SCCM: could not read user details: $($_.Exception.Message)" 'WARN'
        }
    }
    $n = 0
    foreach ($d in $Devices.Values) {
        if (-not $d.ownerId) { continue }
        $n++
        $u = $users[$d.ownerId]
        if (-not $u) { continue }
        if ($u.name -and $d.owner -eq $d.ownerId) { $d.owner = $u.name }
        if ($u.dept) { $d.dept = $u.dept }
        $d.title = $u.title; $d.office = $u.office; $d.mgr = $u.mgr
    }
    Write-VdLog "SCCM: owner found for $n devices, $($users.Count) users with details"
}

function Get-VdSccmInventory($Cfg) {
    Write-VdLog 'SCCM: reading devices'
    $devices = @{}
    $q = @'
SELECT s.ResourceID, s.Name0, s.Operating_System_Name_and0, s.Build01, s.User_Name0, s.Full_Domain_Name0, s.AD_Site_Name0
FROM v_R_System s
WHERE s.Client0 = 1 AND ISNULL(s.Obsolete0, 0) = 0 AND ISNULL(s.Decommissioned0, 0) = 0
'@
    foreach ($r in (Invoke-VdSql $Cfg $q)) {
        $osName = [string]$r[2]
        $devices[[string]$r[0]] = @{
            id = "sccm:$($r[0])"; name = [string]$r[1]; osName = $osName; build = [string]$r[3]
            platform = 'Windows'; isServer = ($osName -match 'Server'); user = [string]$r[4]; domain = [string]$r[5]; site = [string]$r[6]; dept = $null; coll = $null
            serial = $null; lastSeen = $null; model = $null; caption = $null
        }
    }
    Write-VdLog "SCCM: $($devices.Count) active clients"

    # Optional detail. Each query runs alone so one missing view does not stop the run.
    $extras = @(
        # Build01 is 10.0.19045 with no patch level. BuildExt (heartbeat discovery) adds the UBR: 10.0.19045.6456.
        @{ name = 'patch level (BuildExt)'; q = "SELECT ResourceID, BuildExt FROM v_R_System WHERE BuildExt LIKE '%.%.%.%'"; f = 'buildExt' },
        @{ name = 'serial numbers'; q = 'SELECT ResourceID, MAX(SerialNumber0) FROM v_GS_PC_BIOS GROUP BY ResourceID'; f = 'serial' },
        @{ name = 'last active time'; q = 'SELECT ResourceID, LastActiveTime FROM v_CH_ClientSummary'; f = 'lastSeen' },
        @{ name = 'OS caption'; q = 'SELECT ResourceID, MAX(Caption0), MAX(BuildNumber0) FROM v_GS_OPERATING_SYSTEM GROUP BY ResourceID'; f = 'caption' },
        @{ name = 'model'; q = 'SELECT ResourceID, MAX(Model0) FROM v_GS_COMPUTER_SYSTEM GROUP BY ResourceID'; f = 'model' },
        @{ name = 'organizational unit'; q = 'SELECT ResourceID, System_OU_Name0 FROM v_RA_System_SystemOUName'; f = 'ou' },
        @{ name = 'primary user'; q = 'SELECT upm.MachineID, MAX(u.Unique_User_Name0) FROM v_UsersPrimaryMachines upm JOIN v_R_User u ON u.ResourceID = upm.UserResourceID GROUP BY upm.MachineID'; f = 'primary' }
    )
    $warnings = New-Object System.Collections.ArrayList
    foreach ($x in $extras) {
        try {
            Write-VdLog "SCCM: reading $($x.name)"
            foreach ($r in (Invoke-VdSql $Cfg $x.q)) {
                $d = $devices[[string]$r[0]]
                if (-not $d) { continue }
                if ($x.f -eq 'buildExt') { $d.build = ([string]$r[1]).Trim() }
                elseif ($x.f -eq 'lastSeen') { $d.lastSeen = ConvertTo-VdIso $r[1] }
                elseif ($x.f -eq 'caption') {
                    $d.caption = [string]$r[1]
                    if (-not $d.build -and $r[2]) { $d.build = "10.0.$($r[2])" }
                }
                elseif ($x.f -eq 'ou') {
                    # Keep the deepest OU, without the domain part: CONTOSO.COM/WORKSTATIONS/FINANCE -> WORKSTATIONS/FINANCE
                    $ou = [string]$r[1]
                    if (-not $d.dept -or $ou.Length -gt $d.ouFull.Length) { $d.ouFull = $ou; $i = $ou.IndexOf('/'); $d.dept = if ($i -ge 0) { $ou.Substring($i + 1) } else { $ou }; $d.ou = $d.dept }
                }
                elseif ($x.f -eq 'primary') { if ($Cfg.Sccm.UsePrimaryUser -and $r[1]) { $d.user = [string]$r[1] } }
                else { $d[$x.f] = [string]$r[1] }
            }
        } catch { [void]$warnings.Add("Could not read $($x.name): $($_.Exception.Message)"); Write-VdLog "SCCM: could not read $($x.name): $($_.Exception.Message)" 'WARN' }
    }
    foreach ($d in $devices.Values) { if ($d.caption) { $d.osName = $d.caption } }
    Add-VdSccmToolsDetails $Cfg $devices $warnings

    # Collection membership. Built-in collections (IDs starting SMS) are skipped.
    try {
        Write-VdLog 'SCCM: reading collection membership'
        $terms = @(([string]$Cfg.Sccm.CollectionFilter).Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ })
        $q = "SELECT fcm.ResourceID, c.Name FROM v_FullCollectionMembership fcm JOIN v_Collection c ON c.CollectionID = fcm.CollectionID WHERE c.CollectionID NOT LIKE 'SMS%'"
        $keep = @{}
        foreach ($r in (Invoke-VdSql $Cfg $q)) {
            $d = $devices[[string]$r[0]]
            if (-not $d) { continue }
            $cn = [string]$r[1]
            if (-not $keep.ContainsKey($cn)) {
                $ok = $terms.Count -eq 0
                foreach ($tm in $terms) { if ($cn.IndexOf($tm, [StringComparison]::OrdinalIgnoreCase) -ge 0) { $ok = $true; break } }
                $keep[$cn] = $ok
            }
            if ($keep[$cn]) { if (-not $d.coll) { $d.coll = New-Object System.Collections.ArrayList }; [void]$d.coll.Add($cn) }
        }
    } catch { [void]$warnings.Add("Could not read collection membership: $($_.Exception.Message)"); Write-VdLog "SCCM: could not read collections: $($_.Exception.Message)" 'WARN' }

    $src = @{ kind = 'sccm'; name = 'SCCM'; devices = @($devices.Values); warnings = $warnings; distinctApps = @(); cfg = $Cfg; resIds = $devices }

    Write-VdLog 'SCCM: reading distinct installed software'
    try {
        $src.distinctApps = Get-VdSccmDistinctApps $Cfg
        Write-VdLog "SCCM: $($src.distinctApps.Count) distinct name and version pairs"
    } catch { [void]$warnings.Add("Could not read installed software: $($_.Exception.Message)"); Write-VdLog "SCCM software read failed: $($_.Exception.Message)" 'WARN' }
    return $src
}

function Get-VdSccmSoftwareViews($Cfg) {
    if ($Cfg.Sccm.SoftwareSource -eq 'InstalledSoftware') {
        return @(@{ view = 'v_GS_INSTALLED_SOFTWARE'; n = 'ProductName0'; v = 'ProductVersion0'; p = 'Publisher0' })
    }
    return @(
        @{ view = 'v_GS_ADD_REMOVE_PROGRAMS'; n = 'DisplayName0'; v = 'Version0'; p = 'Publisher0' },
        @{ view = 'v_GS_ADD_REMOVE_PROGRAMS_64'; n = 'DisplayName0'; v = 'Version0'; p = 'Publisher0' }
    )
}

function Get-VdSccmDistinctApps($Cfg) {
    $parts = Get-VdSccmSoftwareViews $Cfg | ForEach-Object { "SELECT $($_.n) AS N, $($_.v) AS V, $($_.p) AS P FROM $($_.view)" }
    $q = "SELECT N, V, MAX(P), COUNT(*) FROM (" + ($parts -join ' UNION ALL ') + ") a WHERE N IS NOT NULL GROUP BY N, V"
    $out = New-Object System.Collections.ArrayList
    foreach ($r in (Invoke-VdSql $Cfg $q)) { [void]$out.Add(@{ n = [string]$r[0]; v = [string]$r[1]; p = [string]$r[2]; c = [int]$r[3] }) }
    return $out
}

# Returns rows of @(deviceId, name, version) for the given display names only.
function Get-VdSccmInstalls($Src, [string[]]$Names) {
    $out = New-Object System.Collections.ArrayList
    Write-VdLog "SCCM: reading which devices have the $($Names.Count) matched app names"
    $views = Get-VdSccmSoftwareViews $Src.cfg
    for ($i = 0; $i -lt $Names.Count; $i += 400) {
        $chunk = $Names[$i..([Math]::Min($i + 399, $Names.Count - 1))]
        $params = @{}; $ph = @()
        for ($j = 0; $j -lt $chunk.Count; $j++) { $params["@p$j"] = $chunk[$j]; $ph += "@p$j" }
        $in = $ph -join ','
        $q = ($views | ForEach-Object { "SELECT ResourceID, $($_.n), $($_.v) FROM $($_.view) WHERE $($_.n) IN ($in)" }) -join ' UNION ALL '
        foreach ($r in (Invoke-VdSql $Src.cfg $q $params)) { [void]$out.Add(@("sccm:$($r[0])", [string]$r[1], [string]$r[2])) }
    }
    Write-VdLog "SCCM: $($out.Count) install records for those apps"
    return $out
}

# Returns rows of @(deviceId, kb) where SCCM reports the update as required.
function Get-VdSccmRequiredKbs($Src, [string[]]$Kbs) {
    $out = New-Object System.Collections.ArrayList
    for ($i = 0; $i -lt $Kbs.Count; $i += 400) {
        $chunk = $Kbs[$i..([Math]::Min($i + 399, $Kbs.Count - 1))]
        $params = @{}; $ph = @()
        for ($j = 0; $j -lt $chunk.Count; $j++) { $params["@k$j"] = $chunk[$j]; $ph += "@k$j" }
        $q = @"
SELECT DISTINCT ucs.ResourceID, ui.ArticleID
FROM v_UpdateComplianceStatus ucs
JOIN v_UpdateInfo ui ON ui.CI_ID = ucs.CI_ID
WHERE ucs.Status = 2 AND ISNULL(ui.IsExpired, 0) = 0 AND ui.ArticleID IN ($($ph -join ','))
"@
        foreach ($r in (Invoke-VdSql $Src.cfg $q $params)) { [void]$out.Add(@("sccm:$($r[0])", [string]$r[1])) }
    }
    return $out
}

# The update entries (CI_ID) in SCCM for a list of KB numbers. Returns rows of @(CI_ID, kb, title).
# Later queries filter on CI_ID, which SQL Server can look up much faster than the KB number through the views.
function Get-VdSccmUpdateCis($Cfg, [string[]]$Kbs) {
    $out = New-Object System.Collections.ArrayList
    for ($i = 0; $i -lt $Kbs.Count; $i += 500) {
        $chunk = @($Kbs[$i..([Math]::Min($i + 499, $Kbs.Count - 1))])
        $params = @{}; $names = @()
        for ($j = 0; $j -lt $chunk.Count; $j++) { $params["@k$j"] = $chunk[$j]; $names += "@k$j" }
        $q = "SELECT CI_ID, ArticleID, Title FROM v_UpdateInfo WHERE ArticleID IN ($($names -join ',')) AND ISNULL(IsExpired, 0) = 0"
        foreach ($r in (Invoke-VdSql $Cfg $q $params)) {
            $id = [string]$r[0]
            if ($id -match '^\d+$') { [void]$out.Add(@($id, [string]$r[1], [string]$r[2])) }
        }
    }
    return , $out
}

# Splits a list of numeric IDs into comma lists of 800, for IN (...). The IDs come from SCCM and are digits only.
function Split-VdIdList([string[]]$Ids) {
    $out = New-Object System.Collections.ArrayList
    $clean = @($Ids | Where-Object { $_ -match '^\d+$' } | Sort-Object -Unique)
    for ($i = 0; $i -lt $clean.Count; $i += 800) { [void]$out.Add((@($clean[$i..([Math]::Min($i + 799, $clean.Count - 1))]) -join ',')) }
    return , $out
}

# Download links for the update files SCCM already knows about, for the KBs on the page.
# Read-only: SELECT on v_UpdateInfo, v_CIRelation, v_UpdateContents and CI_ContentFiles.
# A monthly update is a bundle in SCCM. Its files hang on the updates inside the bundle, so both are read.
# Returns @{ '<kb>' = @( @{ t = '<update title>'; f = @( @('<file name>', '<url>') ) } ) }
function Get-VdSccmUpdateFiles($Cfg, [string[]]$Kbs) {
    $out = @{}
    $list = @($Kbs | Where-Object { $_ -match '^\d{6,8}$' } | Sort-Object -Unique)
    if (-not $list.Count) { return $out }
    $cis = Get-VdSccmUpdateCis $Cfg $list
    if (-not $cis.Count) { Write-VdLog "SCCM download links: none of the $($list.Count) KBs is in the SCCM update catalog."; return $out }
    $ciInfo = @{}
    foreach ($c in $cis) { $ciInfo[$c[0]] = @{ kb = $c[1]; t = $c[2] } }
    $byTitle = @{}
    $stat = @{ rows = 0; web = 0; kept = 0; bundle = $true }
    foreach ($in in (Split-VdIdList ([string[]]@($ciInfo.Keys)))) {
        $direct = "SELECT uc.CI_ID AS ParentCI, cf.FileName, cf.SourceURL FROM v_UpdateContents uc JOIN CI_ContentFiles cf ON cf.Content_ID = uc.Content_ID WHERE uc.CI_ID IN ($in)"
        $bundle = "SELECT cr.FromCIID AS ParentCI, cf.FileName, cf.SourceURL FROM v_CIRelation cr JOIN v_UpdateContents uc ON uc.CI_ID = cr.ToCIID JOIN CI_ContentFiles cf ON cf.Content_ID = uc.Content_ID WHERE cr.RelationType = 1 AND cr.FromCIID IN ($in)"
        $rows = $null
        if ($stat.bundle) {
            try { $rows = Invoke-VdSql $Cfg "$direct UNION $bundle" }
            catch { $stat.bundle = $false; Write-VdLog "SCCM download links: the bundle view was not read ($($_.Exception.Message)). Reading direct links only." 'WARN' }
        }
        if ($null -eq $rows) { $rows = Invoke-VdSql $Cfg $direct }
        foreach ($r in $rows) {
            $stat.rows++
            $ci = $ciInfo[[string]$r[0]]
            if (-not $ci) { continue }
            $file = [string]$r[1]; $url = [string]$r[2]
            if ($url -notmatch '^https?://') { continue }
            $stat.web++
            $ext = [IO.Path]::GetExtension($file).ToLowerInvariant()
            if ($ext -notin '.msu', '.msp', '.exe', '.cab', '.msi') { continue }
            if ($file -match 'express') { continue }
            $stat.kept++
            $key = "$($ci.kb)|$($ci.t)"
            if (-not $byTitle.ContainsKey($key)) { $byTitle[$key] = @{ kb = $ci.kb; t = $ci.t; f = New-Object System.Collections.ArrayList } }
            $e = $byTitle[$key]
            if ($e.f.Count -lt 6 -and -not ($e.f | Where-Object { $_[0] -eq $file })) { [void]$e.f.Add(@($file, $url)) }
        }
    }
    foreach ($e in $byTitle.Values) {
        # An .msu holds the whole update. When there is one, the .cab copies are not needed.
        $files = @($e.f)
        if ($files | Where-Object { $_[0] -like '*.msu' }) { $files = @($files | Where-Object { $_[0] -notlike '*.cab' }) }
        if (-not $out.ContainsKey($e.kb)) { $out[$e.kb] = New-Object System.Collections.ArrayList }
        if ($out[$e.kb].Count -lt 12) { [void]$out[$e.kb].Add(@{ t = $e.t; f = $files }) }
    }
    Write-VdLog "SCCM download links: $($cis.Count) update entries, $($stat.rows) file records, $($stat.web) with a web address, $($stat.kept) usable."
    if (-not $out.Count) {
        # Nothing found. Write down what SCCM has for these updates, so the cause shows in the run log.
        try {
            $one = (Split-VdIdList ([string[]]@($ciInfo.Keys)))[0]
            $n1 = (Invoke-VdSql $Cfg "SELECT COUNT(*) FROM v_UpdateContents WHERE CI_ID IN ($one)")[0][0]
            $rel = @(); foreach ($rr in (Invoke-VdSql $Cfg "SELECT RelationType, COUNT(*) FROM v_CIRelation WHERE FromCIID IN ($one) GROUP BY RelationType ORDER BY RelationType")) { $rel += "type $($rr[0]): $($rr[1])" }
            $n2 = (Invoke-VdSql $Cfg "SELECT COUNT(*) FROM v_CIRelation cr JOIN v_UpdateContents uc ON uc.CI_ID = cr.ToCIID WHERE cr.FromCIID IN ($one)")[0][0]
            Write-VdLog "SCCM download links, detail: content records on the update itself $n1, on related updates $n2. Relations: $(if ($rel.Count) { $rel -join ', ' } else { 'none' })."
        } catch { Write-VdLog "SCCM download links, detail not read: $($_.Exception.Message)" }
    }
    return $out
}

# Deployment status for each KB on the page (read-only): the SCCM deployments that contain it, and the
# enforcement state on devices that still need it. Returns kb -> @{ d; n; b; fail; rst }.
#   d    = deployments: @(name, collection)
#   n    = devices that still need the update
#   b    = counts by bucket: failed, restart, progress, none
#   fail = names of devices where the install failed (first 1000)
#   rst  = names of devices waiting for a restart (first 1000)
# $NameById maps an SCCM ResourceID to its device record. Only those devices are counted: the active clients of this run.
function Get-VdSccmDeployStatus($Cfg, [string[]]$Kbs, $NameById) {
    $out = @{}
    $list = @($Kbs | Where-Object { $_ -match '^\d{6,8}$' } | Sort-Object -Unique)
    if (-not $list.Count) { return $out }
    foreach ($kb in $list) { $out[$kb] = @{ d = (New-Object System.Collections.ArrayList); n = 0; b = @{ failed = 0; restart = 0; progress = 0; none = 0 }; fail = (New-Object System.Collections.ArrayList); rst = (New-Object System.Collections.ArrayList) } }
    $cis = Get-VdSccmUpdateCis $Cfg $list
    if (-not $cis.Count) { return $out }
    $kbOfCi = @{}
    foreach ($c in $cis) { $kbOfCi[$c[0]] = $c[1] }
    if (-not $NameById) {
        $NameById = @{}
        foreach ($r in (Invoke-VdSql $Cfg 'SELECT ResourceID, Name0 FROM v_R_System WHERE Client0 = 1 AND ISNULL(Obsolete0, 0) = 0 AND ISNULL(Decommissioned0, 0) = 0')) { $NameById[[string]$r[0]] = @{ name = [string]$r[1] } }
    }
    $stateName = @{}
    foreach ($r in (Invoke-VdSql $Cfg 'SELECT StateID, StateName FROM v_StateNames WHERE TopicType = 402')) { $stateName[[string]$r[0]] = [string]$r[1] }
    $rank = @{ failed = 3; restart = 2; progress = 1; none = 0 }
    $seen = @{}; $rowCount = 0
    $chunks = Split-VdIdList ([string[]]@($kbOfCi.Keys))
    Write-VdLog "SCCM: reading the deployments of $($cis.Count) update entries"
    foreach ($in in $chunks) {
        $q1 = @"
SELECT DISTINCT atc.CI_ID, a.AssignmentName, c.Name
FROM v_CIAssignmentToCI atc
JOIN v_CIAssignment a ON a.AssignmentID = atc.AssignmentID
LEFT JOIN v_Collection c ON c.CollectionID = a.CollectionID
WHERE atc.CI_ID IN ($in)
"@
        foreach ($r in (Invoke-VdSql $Cfg $q1)) {
            $e = $out[[string]$kbOfCi[[string]$r[0]]]
            if (-not $e -or $e.d.Count -ge 20) { continue }
            $dn = [string]$r[1]; $dc = [string]$r[2]
            if (-not ($e.d | Where-Object { $_[0] -eq $dn -and $_[1] -eq $dc })) { [void]$e.d.Add(@($dn, $dc)) }
        }
    }
    Write-VdLog 'SCCM: reading which devices still need those updates'
    foreach ($in in $chunks) {
        $q2 = "SELECT CI_ID, ResourceID, LastEnforcementMessageID FROM v_UpdateComplianceStatus WHERE Status = 2 AND CI_ID IN ($in)"
        # One device can need several update entries for one KB (one per Windows edition). Count it once.
        foreach ($r in (Invoke-VdSql $Cfg $q2)) {
            $rowCount++
            $kb = [string]$kbOfCi[[string]$r[0]]
            $e = $out[$kb]
            $dev = $NameById[[string]$r[1]]
            if (-not $e -or -not $dev) { continue }
            $name = [string]$dev.name
            $bucket = Get-VdDeployBucket ([string]$stateName[[string]$r[2]])
            $k = "$kb|$($r[1])"
            if ($seen.ContainsKey($k)) {
                # Keep the worst state: failed, then restart, then progress.
                if ($rank[$bucket] -le $rank[$seen[$k]]) { continue }
                $e.b[$seen[$k]]--
                if ($seen[$k] -eq 'restart') { $e.rst.Remove($name) }
            } else { $e.n++ }
            $seen[$k] = $bucket
            $e.b[$bucket]++
            if ($bucket -eq 'failed' -and $e.fail.Count -lt 1000) { [void]$e.fail.Add($name) }
            if ($bucket -eq 'restart' -and $e.rst.Count -lt 1000) { [void]$e.rst.Add($name) }
        }
    }
    $inDeploy = @($out.Values | Where-Object { $_.d.Count }).Count
    Write-VdLog "SCCM: $rowCount required-update records. $inDeploy of $($list.Count) KBs are in a deployment."
    return $out
}

# SCCM enforcement state names (topic type 402), sorted into four buckets.
function Get-VdDeployBucket([string]$State) {
    if (-not $State -or $State -match 'unknown') { return 'none' }
    if ($State -match 'fail') { return 'failed' }
    if ($State -match 'restart|reboot') { return 'restart' }
    if ($State -match 'success') { return 'none' }
    return 'progress'
}
