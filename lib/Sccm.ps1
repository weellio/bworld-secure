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
    # The views behind the update health and the replaced updates. A view that cannot be read stops nothing: that part is left out.
    $miss = @()
    foreach ($v in 'v_UpdateScanStatus', 'v_CombinedDeviceResources', 'v_GS_LOGICAL_DISK', 'v_CIRelation') {
        try { [void](Invoke-VdSql $Cfg "SELECT TOP 1 1 FROM $v") } catch { $miss += $v }
    }
    if ($miss.Count) { $msg += " Not readable: $($miss -join ', '). Bworld Secure works without them, but cannot say why an update does not install." }
    else { $msg += ' Update scans, pending restarts, disk space and replaced updates can be read.' }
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

# ---- update health (read-only) --------------------------------------------------
# What can stop an update from installing on a client. Each query runs alone, so one missing view does not stop the run.
#   ub = @{ rb = a restart is waiting (1 Configuration Manager, 2 file rename, 4 Windows Update, 8 Windows feature)
#           fd, sz = free and total space on C: in GB; sc = day of the last update scan; se = error of that scan, as 0x... }
function ConvertTo-VdHex($Code) {
    $v = [int64]$Code
    if ($v -lt 0) { $v += 4294967296 }
    return '0x' + $v.ToString('X8')
}
function Add-VdSccmUpdateHealth($Cfg, [hashtable]$Devices) {
    $n = @{ rb = 0; low = 0; se = 0; sc = 0 }
    $ubOf = {
        param($id)
        $d = $Devices[[string]$id]
        if (-not $d) { return $null }
        if (-not $d.ub) { $d.ub = @{} }
        return $d.ub
    }
    try {
        foreach ($r in (Invoke-VdSql $Cfg 'SELECT MachineID, ClientState FROM v_CombinedDeviceResources WHERE ClientState > 0')) {
            if ($r[1] -is [DBNull]) { continue }
            $bits = ([int]$r[1]) -band 15
            if (-not $bits) { continue }
            $u = & $ubOf $r[0]; if ($null -eq $u) { continue }
            $u.rb = $bits; $n.rb++
        }
    } catch { Write-VdLog "SCCM: pending restarts not read: $($_.Exception.Message)" 'WARN' }
    try {
        foreach ($r in (Invoke-VdSql $Cfg "SELECT ResourceID, MIN(FreeSpace0), MIN(Size0) FROM v_GS_LOGICAL_DISK WHERE DeviceID0 = 'C:' AND DriveType0 = 3 GROUP BY ResourceID")) {
            if ($r[1] -is [DBNull] -or $r[2] -is [DBNull] -or [double]$r[2] -le 0) { continue }
            $u = & $ubOf $r[0]; if ($null -eq $u) { continue }
            $u.fd = [Math]::Round([double]$r[1] / 1024, 1); $u.sz = [Math]::Round([double]$r[2] / 1024)
            if ($u.fd -lt 10) { $n.low++ }
        }
    } catch { Write-VdLog "SCCM: free disk space not read: $($_.Exception.Message)" 'WARN' }
    try {
        foreach ($r in (Invoke-VdSql $Cfg 'SELECT ResourceID, LastScanTime, LastErrorCode FROM v_UpdateScanStatus')) {
            if ($r[1] -isnot [datetime]) { continue }
            $u = & $ubOf $r[0]; if ($null -eq $u) { continue }
            $day = $r[1].ToString('yyyy-MM-dd')
            # A client can have one line per update source. The newest scan counts.
            if ($u.sc -and [string]$u.sc -ge $day) { continue }
            $u.sc = $day
            if ($r[2] -isnot [DBNull] -and [int64]$r[2] -ne 0) { $u.se = ConvertTo-VdHex $r[2] } elseif ($u.ContainsKey('se')) { $u.Remove('se') }
        }
        $old = (Get-Date).AddDays(-14).ToString('yyyy-MM-dd')
        foreach ($d in $Devices.Values) { if ($d.ub) { if ($d.ub.se) { $n.se++ }; if ($d.ub.sc -and [string]$d.ub.sc -lt $old) { $n.sc++ } } }
    } catch { Write-VdLog "SCCM: update scan status not read: $($_.Exception.Message)" 'WARN' }
    Write-VdLog "SCCM: update health - $($n.rb) clients wait for a restart, $($n.low) have under 10 GB free on C:, $($n.se) have a scan error, $($n.sc) have no scan in 14 days"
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
            serial = $null; lastSeen = $null; model = $null; caption = $null; aadId = $null
        }
    }
    Write-VdLog "SCCM: $($devices.Count) active clients"

    # Optional detail. Each query runs alone so one missing view does not stop the run.
    $extras = @(
        # Build01 is 10.0.19045 with no patch level. BuildExt (heartbeat discovery) adds the UBR: 10.0.19045.6456.
        @{ name = 'patch level (BuildExt)'; q = "SELECT ResourceID, BuildExt FROM v_R_System WHERE BuildExt LIKE '%.%.%.%'"; f = 'buildExt' },
        @{ name = 'serial numbers'; q = 'SELECT ResourceID, MAX(SerialNumber0) FROM v_GS_PC_BIOS GROUP BY ResourceID'; f = 'serial' },
        # The Entra device ID of a hybrid joined or co-managed client. It is the surest way to join the Intune record of the same device.
        # Old SCCM versions do not have the column. That is not a problem: serial number and name are used then.
        @{ name = 'Entra device IDs'; q = 'SELECT ResourceID, AADDeviceID FROM v_R_System WHERE AADDeviceID IS NOT NULL'; f = 'aadId'; quiet = $true },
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
        } catch {
            if ($x.quiet) { Write-VdLog "SCCM: $($x.name) not read, so devices are joined by serial number and name: $($_.Exception.Message)" }
            else { [void]$warnings.Add("Could not read $($x.name): $($_.Exception.Message)"); Write-VdLog "SCCM: could not read $($x.name): $($_.Exception.Message)" 'WARN' }
        }
    }
    $nAad = @($devices.Values | Where-Object { $_.aadId }).Count
    Write-VdLog "SCCM: $nAad clients have an Entra device ID"
    foreach ($d in $devices.Values) { if ($d.caption) { $d.osName = $d.caption } }
    Add-VdSccmToolsDetails $Cfg $devices $warnings
    Write-VdLog 'SCCM: reading update health'
    Add-VdSccmUpdateHealth $Cfg $devices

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

# The tables and views in the SCCM database that hold update file names and their web addresses.
# SCCM versions keep them under different names, so the names are read from the database's own list of columns.
# Returns @( @{ name; id } ): the object and its content ID column. CI_ContentFiles is tried first.
function Get-VdSccmFileSources($Cfg) {
    $out = New-Object System.Collections.ArrayList
    $cols = @{}
    try {
        $q = "SELECT TABLE_NAME, COLUMN_NAME FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = 'dbo' AND TABLE_NAME IN (SELECT TABLE_NAME FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = 'dbo' AND COLUMN_NAME = 'SourceURL')"
        foreach ($r in (Invoke-VdSql $Cfg $q)) {
            $t = [string]$r[0]
            if ($t -notmatch '^[A-Za-z0-9_]{1,120}$') { continue }
            if (-not $cols.ContainsKey($t)) { $cols[$t] = @{} }
            $cols[$t][[string]$r[1]] = 1
        }
    } catch { Write-VdLog "SCCM download links: the list of columns was not read: $($_.Exception.Message)" }
    $names = @($cols.Keys | Sort-Object @{ Expression = { if ($_ -eq 'CI_ContentFiles') { 0 } elseif ($_ -match 'ContentFiles') { 1 } else { 2 } } }, @{ Expression = { $_ } })
    foreach ($t in $names) {
        if (-not $cols[$t].ContainsKey('FileName')) { continue }
        $id = if ($cols[$t].ContainsKey('Content_ID')) { 'Content_ID' } elseif ($cols[$t].ContainsKey('ContentID')) { 'ContentID' } else { $null }
        if ($id) { [void]$out.Add(@{ name = $t; id = $id }) }
    }
    if (-not $out.Count) { [void]$out.Add(@{ name = 'CI_ContentFiles'; id = 'Content_ID' }) }
    return , $out
}

# Download links for the update files SCCM already knows about, for the KBs on the page.
# Read-only: SELECT on v_UpdateInfo, v_UpdateContents and the object that holds the file names (CI_ContentFiles on most sites).
# v_UpdateContents already lists the files of the updates inside a monthly bundle under the bundle itself.
# Returns @{ '<kb>' = @( @{ t = '<update title>'; f = @( @('<file name>', '<url>') ) } ) }
function Get-VdSccmUpdateFiles($Cfg, [string[]]$Kbs) {
    $out = @{}
    $list = @($Kbs | Where-Object { $_ -match '^\d{6,8}$' } | Sort-Object -Unique)
    if (-not $list.Count) { return $out }
    $cis = Get-VdSccmUpdateCis $Cfg $list
    if (-not $cis.Count) { Write-VdLog "SCCM download links: none of the $($list.Count) KBs is in the SCCM update catalog."; return $out }
    $ciInfo = @{}
    foreach ($c in $cis) { $ciInfo[$c[0]] = @{ kb = $c[1]; t = $c[2] } }
    $chunks = Split-VdIdList ([string[]]@($ciInfo.Keys))
    $sources = Get-VdSccmFileSources $Cfg
    $rows = New-Object System.Collections.ArrayList
    $used = $null; $tried = @()
    foreach ($src in $sources) {
        $rows.Clear()
        try {
            foreach ($in in $chunks) {
                $q = "SELECT DISTINCT uc.CI_ID, cf.[FileName], cf.[SourceURL] FROM v_UpdateContents uc JOIN dbo.[$($src.name)] cf ON cf.[$($src.id)] = uc.Content_ID WHERE uc.CI_ID IN ($in)"
                foreach ($r in (Invoke-VdSql $Cfg $q)) { [void]$rows.Add($r) }
            }
            $tried += "$($src.name): $($rows.Count)"
        } catch { $tried += "$($src.name): not read"; $rows.Clear() }
        if ($rows.Count) { $used = $src.name; break }
    }
    $byTitle = @{}
    $stat = @{ web = 0; kept = 0 }
    foreach ($r in $rows) {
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
    foreach ($e in $byTitle.Values) {
        # An .msu holds the whole update. When there is one, the .cab copies are not needed.
        $files = @($e.f)
        if ($files | Where-Object { $_[0] -like '*.msu' }) { $files = @($files | Where-Object { $_[0] -notlike '*.cab' }) }
        if (-not $out.ContainsKey($e.kb)) { $out[$e.kb] = New-Object System.Collections.ArrayList }
        if ($out[$e.kb].Count -lt 12) { [void]$out[$e.kb].Add(@{ t = $e.t; f = $files }) }
    }
    Write-VdLog "SCCM download links: $($cis.Count) update entries, $($rows.Count) file records$(if ($used) { " from $used" }), $($stat.web) with a web address, $($stat.kept) usable."
    if (-not $out.Count) {
        # Nothing found. Write down what SCCM has for these updates, so the cause shows in the run log. Counts only, no names of yours.
        Write-VdLog "SCCM download links, detail: file records per place tried: $($tried -join ', ')."
        try {
            $one = $chunks[0]
            $u = (Invoke-VdSql $Cfg "SELECT COUNT(*), COUNT(Content_ID), COUNT(DISTINCT Content_ID), MIN(Content_ID), MAX(Content_ID) FROM v_UpdateContents WHERE CI_ID IN ($one)")[0]
            $msg = "content records $($u[0]), with a content ID $($u[1]), different content IDs $($u[2]) (from $($u[3]) to $($u[4]))"
            foreach ($src in $sources) {
                try {
                    $f = (Invoke-VdSql $Cfg "SELECT COUNT(*), MIN([$($src.id)]), MAX([$($src.id)]), SUM(CASE WHEN [SourceURL] LIKE 'http%' THEN 1 ELSE 0 END) FROM dbo.[$($src.name)]")[0]
                    $msg += ". $($src.name) holds $($f[0]) records (content IDs from $($f[1]) to $($f[2]), $($f[3]) with a web address)"
                } catch { $msg += ". $($src.name) was not read" }
            }
            Write-VdLog "SCCM download links, detail: $msg."
            $uc = @(); foreach ($rr in (Invoke-VdSql $Cfg "SELECT COLUMN_NAME FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = 'dbo' AND TABLE_NAME = 'v_UpdateContents' ORDER BY ORDINAL_POSITION")) { $uc += [string]$rr[0] }
            Write-VdLog "SCCM download links, detail: v_UpdateContents columns: $($uc -join ', ')."
            $other = @(); foreach ($rr in (Invoke-VdSql $Cfg "SELECT DISTINCT TABLE_NAME FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = 'dbo' AND (COLUMN_NAME IN ('SourceURL', 'ContentSource') OR TABLE_NAME LIKE '%ContentFile%') ORDER BY TABLE_NAME")) { $other += [string]$rr[0] }
            Write-VdLog "SCCM download links, detail: objects with file or source columns: $(if ($other.Count) { ($other | Select-Object -First 40) -join ', ' } else { 'none visible to this account' })."
        } catch { Write-VdLog "SCCM download links, detail not read: $($_.Exception.Message)" }
    }
    return $out
}

# Deployment status for each KB on the page (read-only): the SCCM deployments that contain it, and the
# enforcement state on devices that still need it. Returns kb -> @{ d; n; b; fail; rst; sup; sn; supd; ec; fe }.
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
    foreach ($kb in $list) { $out[$kb] = @{ d = (New-Object System.Collections.ArrayList); n = 0; b = @{ failed = 0; restart = 0; progress = 0; none = 0 }; fail = (New-Object System.Collections.ArrayList); rst = (New-Object System.Collections.ArrayList); sup = (New-Object System.Collections.ArrayList); sn = 0; supd = (New-Object System.Collections.ArrayList); ec = @{}; fe = (New-Object System.Collections.ArrayList) } }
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
    # Superseded updates (read-only). A newer update replaces the old one. Where the newer one is installed,
    # SCCM can still list the old one as required, and its deployment as failed. The device is patched.
    #   sup  = KB numbers of the updates that replace this one (newest first, up to 3)
    #   sn   = devices that still need this update in SCCM and have a newer one installed
    #   supd = their names (first 1000)
    try {
        $newer = @{}; $supSeen = @{}
        foreach ($in in $chunks) {
            $q3 = @"
SELECT DISTINCT r.ToCIID, nu.ArticleID, nu.DatePosted
FROM v_CIRelation r
JOIN v_UpdateInfo nu ON nu.CI_ID = r.FromCIID
WHERE r.RelationType = 6 AND ISNULL(nu.IsExpired, 0) = 0 AND r.ToCIID IN ($in)
"@
            foreach ($r in (Invoke-VdSql $Cfg $q3)) {
                $kb = [string]$kbOfCi[[string]$r[0]]; $nk = [string]$r[1]
                if (-not $kb -or $nk -notmatch '^\d{6,8}$' -or $nk -eq $kb) { continue }
                if (-not $newer.ContainsKey($kb)) { $newer[$kb] = @{} }
                $dp = [string]$r[2]; if ($r[2] -is [datetime]) { $dp = $r[2].ToString('yyyy-MM-dd') }
                if (-not $newer[$kb].ContainsKey($nk) -or $dp -gt $newer[$kb][$nk]) { $newer[$kb][$nk] = $dp }
            }
            $q4 = @"
SELECT DISTINCT old.CI_ID, old.ResourceID
FROM v_UpdateComplianceStatus old
JOIN v_CIRelation r ON r.ToCIID = old.CI_ID AND r.RelationType = 6
JOIN v_UpdateComplianceStatus nw ON nw.CI_ID = r.FromCIID AND nw.ResourceID = old.ResourceID AND nw.Status = 3
WHERE old.Status = 2 AND old.CI_ID IN ($in)
"@
            foreach ($r in (Invoke-VdSql $Cfg $q4)) {
                $kb = [string]$kbOfCi[[string]$r[0]]
                $e = $out[$kb]; $dev = $NameById[[string]$r[1]]
                if (-not $e -or -not $dev) { continue }
                $k = "$kb|$($r[1])"
                if ($supSeen.ContainsKey($k)) { continue }
                $supSeen[$k] = 1
                $e.sn++
                if ($e.supd.Count -lt 1000) { [void]$e.supd.Add([string]$dev.name) }
            }
        }
        foreach ($kb in $newer.Keys) {
            $e = $out[$kb]; if (-not $e) { continue }
            foreach ($nk in @($newer[$kb].Keys | Sort-Object { $newer[$kb][$_] } -Descending | Select-Object -First 3)) { [void]$e.sup.Add([string]$nk) }
        }
        $supKbs = @($out.Values | Where-Object { $_.sup.Count }).Count
        Write-VdLog "SCCM: $supKbs of $($list.Count) KBs are replaced by a newer update. $($supSeen.Count) required-update records are on devices that have the newer update."
    } catch { Write-VdLog "SCCM: superseded updates not read: $($_.Exception.Message)" 'WARN' }
    # The error of each failed install (read-only).  ec = error -> devices;  fe = @(device name, error), first 1000
    try {
        $errSeen = @{}
        foreach ($in in $chunks) {
            $q5 = "SELECT CI_ID, ResourceID, LastErrorCode FROM v_UpdateComplianceStatus WHERE Status = 2 AND ISNULL(LastErrorCode, 0) <> 0 AND CI_ID IN ($in)"
            foreach ($r in (Invoke-VdSql $Cfg $q5)) {
                $kb = [string]$kbOfCi[[string]$r[0]]
                $e = $out[$kb]; $dev = $NameById[[string]$r[1]]
                if (-not $e -or -not $dev) { continue }
                $k = "$kb|$($r[1])"
                if ($errSeen.ContainsKey($k)) { continue }
                $errSeen[$k] = 1
                $hex = ConvertTo-VdHex $r[2]
                $e.ec[$hex] = 1 + [int]$e.ec[$hex]
                if ($e.fe.Count -lt 1000) { [void]$e.fe.Add(@([string]$dev.name, $hex)) }
            }
        }
        Write-VdLog "SCCM: $($errSeen.Count) required-update records have an install error code."
    } catch { Write-VdLog "SCCM: install error codes not read: $($_.Exception.Message)" 'WARN' }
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
