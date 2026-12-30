# Custom checks: your own questions to a list of devices, asked directly from this server.
# A check reads one thing: a registry value, a file, a service, a WMI class, the event log, or the end of a text log file.
# It only reads. It runs nothing on a device and changes nothing.
# Needs lib\Common.ps1, lib\Query.ps1 and lib\LiveScan.ps1.

$script:VdCheckDir = Join-Path $script:VdData 'livechecks'
$script:VdCheckSetsPath = Join-Path $script:VdCheckDir 'sets.json'
$script:VdCheckNowPath = Join-Path $script:VdCheckDir 'now.json'
$script:VdCheckJobPath = Join-Path $script:VdCheckDir 'job.json'
$script:VdCheckStopPath = Join-Path $script:VdCheckDir 'stop'
$script:VdCheckTypes = @('reg', 'file', 'svc', 'wmi', 'evt', 'log')
$script:VdCheckOps = @('', 'exists', 'missing', 'eq', 'ne', 'has', 'ge', 'le')
$script:VdCheckMaxChecks = 12
$script:VdCheckMaxSets = 30

function Initialize-VdCheckDir { if (-not (Test-Path $script:VdCheckDir)) { New-Item -ItemType Directory -Path $script:VdCheckDir -Force | Out-Null } }

# ---------------------------------------------------------------- one check, as the page sends it
function Get-VdCheckText($Value, [int]$Max) {
    $s = ([string]$Value -replace '[\x00-\x1f]', ' ').Trim()
    if ($s.Length -gt $Max) { $s = $s.Substring(0, $Max) }
    return $s
}
function Get-VdCheckInt($Value, [int]$Default, [int]$Min, [int]$Max) {
    $n = 0
    if (-not [int]::TryParse(([string]$Value).Trim(), [ref]$n)) { return $Default }
    return [Math]::Max($Min, [Math]::Min($Max, $n))
}
function New-VdCheckId { return ([Guid]::NewGuid().ToString('N').Substring(0, 8)) }
function Test-VdCheckSetId([string]$Id) { return ($Id -cmatch '^[a-z0-9]{1,16}$') }

# A path on the device itself, such as C:\Windows\System32\file.dll. No way up with "..".
# No wildcards, with one exception for a file check: C:\Users\*\ stands for every user profile.
function Test-VdCheckPath([string]$Path, [bool]$AllowProfiles = $false) {
    if ($AllowProfiles -and $Path -match '^[A-Za-z]:\\Users\\\*\\[^*]+$') { $Path = $Path.Remove(9, 1).Insert(9, 'x') }
    return ($Path.Length -le 400 -and $Path -match '^[A-Za-z]:\\[^\x00-\x1f"*?<>|/:]+$' -and $Path -notmatch '(^|\\)\.\.(\\|$)' -and $Path -notmatch '\\\\')
}

# The text of a check for a WMI query. A backslash and a quote must be marked.
function ConvertTo-VdWqlText([string]$Text) { return $Text.Replace('\', '\\').Replace("'", "\'") }

# The same file, read over the administrator share of the device.
function ConvertTo-VdCheckUnc([string]$Name, [string]$Path) { return "\\$Name\$($Path.Substring(0, 1))`$$($Path.Substring(2))" }

function Get-VdCheckLabel($C) {
    switch ([string]$C.t) {
        'reg' { if ($C.name) { return "$($C.hive)\$($C.key) : $($C.name)" } else { return "$($C.hive)\$($C.key)" } }
        'file' { return [string]$C.path }
        'svc' { return "Service $($C.name)" }
        'wmi' { return "$($C.cls): $(@($C.props) -join ', ')" }
        'evt' { return "$($C.log) event log$(if (@($C.ids).Count) { ", ID $(@($C.ids) -join ', ')" }), last $($C.days) days" }
        'log' { return "$($C.path), last $($C.lines) lines" }
    }
    return 'Check'
}

# Makes one check safe and complete, or says what is wrong with it.
function ConvertTo-VdCheck($C) {
    if (-not $C) { throw 'A check is empty.' }
    $t = [string]$C['t']
    if ($t -notin $script:VdCheckTypes) { throw 'A check has an unknown type.' }
    $id = [string]$C['id']; if ($id -cnotmatch '^[a-z0-9]{1,12}$') { $id = New-VdCheckId }
    $op = [string]$C['op']; if ($op -notin $script:VdCheckOps) { $op = '' }
    $o = @{ id = $id; t = $t; label = (Get-VdCheckText $C['label'] 80); op = $op; v = (Get-VdCheckText $C['v'] 200) }
    if ($op -in 'eq', 'ne', 'has', 'ge', 'le' -and $o.v -eq '') { throw 'A check compares with a value, but the value is empty.' }
    if ($t -eq 'reg') {
        $key = (Get-VdCheckText $C['key'] 400).Trim('\')
        $hive = ([string]$C['hive']).ToUpperInvariant()
        if ($key -match '^(HKLM|HKEY_LOCAL_MACHINE)\\(.+)$') { $hive = 'HKLM'; $key = $Matches[2] }
        elseif ($key -match '^(HKU|HKEY_USERS)\\(.+)$') { $hive = 'HKU'; $key = $Matches[2] }
        if ($hive -notin 'HKLM', 'HKU') { $hive = 'HKLM' }
        if (-not $key -or $key -notmatch '^[^"*?<>|/]+$') { throw 'A registry check needs a key, such as SOFTWARE\Microsoft\Windows NT\CurrentVersion.' }
        $o.hive = $hive; $o.key = $key; $o.name = (Get-VdCheckText $C['name'] 200)
    } elseif ($t -eq 'file' -or $t -eq 'log') {
        $p = Get-VdCheckText $C['path'] 400
        if (-not (Test-VdCheckPath $p ($t -eq 'file'))) { throw 'A file check needs a full path on the device, such as C:\Windows\System32\kernel32.dll. Variables such as %windir% do not work. A * works in one place only: C:\Users\*\ stands for every user profile.' }
        $o.path = $p
        if ($t -eq 'log') { $o.lines = (Get-VdCheckInt $C['lines'] 50 1 200); $o.has = (Get-VdCheckText $C['has'] 120) }
    } elseif ($t -eq 'svc') {
        $n = Get-VdCheckText $C['name'] 120
        if (-not $n -or $n -notmatch '^[^''"\\]+$') { throw 'A service check needs the name of the service, such as wuauserv.' }
        $o.name = $n
    } elseif ($t -eq 'wmi') {
        $ns = (Get-VdCheckText $C['ns'] 120).Replace('/', '\').Trim('\'); if (-not $ns) { $ns = 'root\cimv2' }
        if ($ns -notmatch '^root(\\[A-Za-z0-9_]+)*$') { throw 'A WMI check needs a namespace that starts with root, such as root\cimv2.' }
        $cls = Get-VdCheckText $C['cls'] 100
        if ($cls -notmatch '^[A-Za-z_][A-Za-z0-9_]*$') { throw 'A WMI check needs a class, such as Win32_BIOS.' }
        $raw = $C['props']; if ($raw -is [string]) { $raw = $raw -split '[,;\s]+' }
        $props = @(foreach ($p in $raw) { $s = ([string]$p).Trim(); if ($s) { if ($s -notmatch '^[A-Za-z_][A-Za-z0-9_]*$') { throw "A WMI property name cannot be '$s'." }; $s } })
        if (-not $props.Count) { throw 'A WMI check needs at least one property, such as SMBIOSBIOSVersion.' }
        if ($props.Count -gt 8) { throw 'A WMI check takes 8 properties at most.' }
        $where = Get-VdCheckText $C['where'] 300
        if ($where -match '^\s*where\s+(.+)$') { $where = $Matches[1] }
        if ($where -match ';|--') { throw 'The WMI filter cannot hold ";" or "--".' }
        $o.ns = $ns; $o.cls = $cls; $o.props = $props; $o.where = $where; $o.rows = (Get-VdCheckInt $C['rows'] 20 1 50)
    } elseif ($t -eq 'evt') {
        $log = Get-VdCheckText $C['log'] 80; if (-not $log) { $log = 'System' }
        if ($log -notmatch '^[A-Za-z0-9 _.-]+$') { throw 'An event log check needs a log name, such as System or Application.' }
        $src = Get-VdCheckText $C['src'] 120
        if ($src -match '[''"\\]') { throw 'The event source cannot hold a quote or a backslash.' }
        $raw = $C['ids']; if ($raw -is [string]) { $raw = $raw -split '[,;\s]+' }
        $ids = @(foreach ($x in $raw) { $s = ([string]$x).Trim(); if ($s) { $n = 0; if (-not [int]::TryParse($s, [ref]$n) -or $n -lt 0 -or $n -gt 65535) { throw "An event ID cannot be '$s'." }; $n } })
        if ($ids.Count -gt 10) { throw 'An event log check takes 10 event IDs at most.' }
        $lvl = [string]$C['level']; if ($lvl -notin '', 'error', 'warn') { $lvl = '' }
        $o.log = $log; $o.src = $src; $o.ids = $ids; $o.level = $lvl; $o.days = (Get-VdCheckInt $C['days'] 7 1 90); $o.max = (Get-VdCheckInt $C['max'] 50 1 200)
    }
    if (-not $o.label) { $o.label = Get-VdCheckText (Get-VdCheckLabel $o) 80 }
    return $o
}

# ---------------------------------------------------------------- check sets
# The sets a new install starts with. They are examples: change them or delete them.
function Get-VdCheckStarterSets {
    $mk = { param($Id, $Name, $Checks) @{ id = $Id; name = $Name; checks = @(foreach ($c in $Checks) { ConvertTo-VdCheck $c }) } }
    return @(
        (& $mk 'patchhealth' 'Patch health' @(
                @{ id = 'ubr'; t = 'reg'; hive = 'HKLM'; key = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion'; name = 'UBR'; label = 'Patch level (UBR)' },
                @{ id = 'reboot'; t = 'reg'; hive = 'HKLM'; key = 'SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'; name = ''; label = 'No restart waiting'; op = 'missing' },
                @{ id = 'wu'; t = 'svc'; name = 'wuauserv'; label = 'Windows Update service' },
                @{ id = 'fail'; t = 'evt'; log = 'System'; src = 'Microsoft-Windows-WindowsUpdateClient'; ids = @(20); days = 14; max = 50; label = 'Failed update installs, 14 days'; op = 'eq'; v = '0' },
                @{ id = 'disk'; t = 'wmi'; ns = 'root\cimv2'; cls = 'Win32_LogicalDisk'; props = @('FreeSpace'); where = "DeviceID='C:'"; label = 'Free bytes on C:, 10 GB or more'; op = 'ge'; v = '10737418240' }
            )),
        (& $mk 'sccmclient' 'SCCM client' @(
                @{ id = 'svc'; t = 'svc'; name = 'CcmExec'; label = 'SCCM client service'; op = 'eq'; v = 'Running' },
                @{ id = 'ver'; t = 'file'; path = 'C:\Windows\CCM\CcmExec.exe'; label = 'SCCM client version' },
                @{ id = 'wua'; t = 'log'; path = 'C:\Windows\CCM\Logs\WUAHandler.log'; lines = 40; has = ''; label = 'WUAHandler.log' },
                @{ id = 'upd'; t = 'log'; path = 'C:\Windows\CCM\Logs\UpdatesDeployment.log'; lines = 40; has = ''; label = 'UpdatesDeployment.log' }
            )),
        (& $mk 'teamsclassic' 'Classic Teams leftovers' @(
                @{ id = 'prof'; t = 'file'; path = 'C:\Users\*\AppData\Local\Microsoft\Teams\Update.exe'; label = 'No classic Teams in a user profile'; op = 'missing' },
                @{ id = 'mwi'; t = 'file'; path = 'C:\Program Files (x86)\Teams Installer\Teams.exe'; label = 'No Teams Machine-Wide Installer'; op = 'missing' }
            ))
    )
}

function Get-VdCheckSets {
    $f = Read-VdJsonFile $script:VdCheckSetsPath
    if (-not $f -or $null -eq $f['sets']) { return @(Get-VdCheckStarterSets) }
    $out = New-Object System.Collections.ArrayList
    foreach ($s in $f['sets']) {
        if (-not $s -or -not (Test-VdCheckSetId ([string]$s['id']))) { continue }
        $checks = @(foreach ($c in $s['checks']) { try { ConvertTo-VdCheck $c } catch { } })
        [void]$out.Add(@{ id = [string]$s['id']; name = (Get-VdCheckText $s['name'] 60); checks = $checks })
    }
    # A starter set that came with a later version is added once. After the next save, a deleted set stays deleted.
    $offered = if ($null -eq $f['offered']) { @('patchhealth', 'sccmclient') } else { @($f['offered'] | ForEach-Object { [string]$_ }) }
    foreach ($s in (Get-VdCheckStarterSets)) {
        if ($s.id -in $offered -or $out.Count -ge $script:VdCheckMaxSets) { continue }
        if (-not @($out | Where-Object { $_.id -eq $s.id }).Count) { [void]$out.Add($s) }
    }
    return $out.ToArray()
}

function Save-VdCheckSets($Sets) {
    Initialize-VdCheckDir
    Write-VdJsonFile $script:VdCheckSetsPath @{ sets = @($Sets); offered = @(Get-VdCheckStarterSets | ForEach-Object { [string]$_.id }) }
}

# Adds a set, or replaces the one with the same ID.
function Save-VdCheckSet($Set) {
    if (-not $Set) { throw 'The check set is empty.' }
    $name = Get-VdCheckText $Set['name'] 60
    if (-not $name) { throw 'Give the check set a name.' }
    $raw = @($Set['checks'] | Where-Object { $_ })
    if (-not $raw.Count) { throw 'Add at least one check.' }
    if ($raw.Count -gt $script:VdCheckMaxChecks) { throw "A check set takes $($script:VdCheckMaxChecks) checks at most." }
    $seen = @{}
    $checks = @(foreach ($c in $raw) { $x = ConvertTo-VdCheck $c; if ($seen.ContainsKey($x.id)) { $x.id = New-VdCheckId }; $seen[$x.id] = 1; $x })
    $id = [string]$Set['id']
    if (-not (Test-VdCheckSetId $id) -or $id -in 'online', 'wmihealth') { $id = New-VdCheckId }
    $new = @{ id = $id; name = $name; checks = $checks }
    $sets = @(Get-VdCheckSets); $done = $false
    $out = @(foreach ($s in $sets) { if ($s.id -eq $id) { $done = $true; $new } else { $s } })
    if (-not $done) {
        if ($sets.Count -ge $script:VdCheckMaxSets) { throw "There are $($script:VdCheckMaxSets) check sets already. Delete one first." }
        $out += $new
    }
    Save-VdCheckSets $out
    return $new
}

function Remove-VdCheckSet([string]$Id) {
    if (-not (Test-VdCheckSetId $Id)) { throw 'Unknown check set.' }
    Save-VdCheckSets @(Get-VdCheckSets | Where-Object { $_.id -ne $Id })
    $dir = Join-Path $script:VdCheckDir "run-$Id"
    if (Test-Path $dir) { Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue }
}

# ---------------------------------------------------------------- the questions to one device
# Runs in its own thread, so it uses nothing from the rest of Bworld Secure.
# Order: is it online, may we read it, then one read for each check. A check that fails does not stop the next one.
$script:VdCheckProbe = {
    param([string]$Name, [object[]]$Checks, [int]$TimeoutSec)
    $r = @{ n = $Name; status = 'ok'; why = ''; ip = ''; os = ''; ms = 0; checks = @() }
    $sw = [Diagnostics.Stopwatch]::StartNew()
    try {
        Add-Type -AssemblyName System.Management
        # 1. Online. A ping first. Where ping is blocked, the port that WMI uses counts as an answer too.
        $pingFail = ''
        try {
            $ping = New-Object Net.NetworkInformation.Ping
            try { $pr = $ping.Send($Name, 1000) } finally { $ping.Dispose() }
            if ($pr.Status -eq [Net.NetworkInformation.IPStatus]::Success) { $r.ip = $pr.Address.ToString() } else { $pingFail = [string]$pr.Status }
        } catch {
            $e = $_.Exception; $notFound = $false
            while ($e) { if ($e -is [Net.Sockets.SocketException] -and $e.SocketErrorCode -in 'HostNotFound', 'NoData', 'TryAgain') { $notFound = $true }; $e = $e.InnerException }
            if ($notFound) { $r.status = 'notfound'; $r.why = 'The name was not found in DNS.'; return $r }
            $pingFail = 'Failed'
        }
        if ($pingFail) {
            $open = $false
            $tcp = New-Object Net.Sockets.TcpClient
            try {
                $ar = $tcp.BeginConnect($Name, 135, $null, $null)
                if ($ar.AsyncWaitHandle.WaitOne(1500)) { try { $tcp.EndConnect($ar); $open = $tcp.Connected } catch { $open = $false } }
            } catch { $open = $false } finally { $tcp.Close() }
            if (-not $open) { $r.status = 'offline'; $r.why = 'No answer to ping or on port 135. The device is off or not on this network.'; return $r }
        }

        # 2. Access. WMI over DCOM, as the account that runs Bworld Secure.
        $co = New-Object System.Management.ConnectionOptions
        $co.Impersonation = [System.Management.ImpersonationLevel]::Impersonate
        $co.Authentication = [System.Management.AuthenticationLevel]::PacketPrivacy
        $co.EnablePrivileges = $true
        $co.Timeout = [TimeSpan]::FromSeconds($TimeoutSec)
        $scope = New-Object System.Management.ManagementScope("\\$Name\root\cimv2", $co)
        try { $scope.Connect() }
        catch {
            $e = $_.Exception; while ($e.InnerException) { $e = $e.InnerException }
            $hr = 0; try { $hr = [int]$e.HResult } catch { $hr = 0 }
            if ($e -is [UnauthorizedAccessException] -or $hr -eq -2147024891) { $r.status = 'noaccess'; $r.why = 'Access refused. The account that runs Bworld Secure needs administrator rights on this device.' }
            elseif ($hr -eq -2147023174) { $r.status = 'nowmi'; $r.why = 'The device is online, but WMI does not answer (RPC server unavailable). A firewall may block it.' }
            else { $r.status = 'error'; $r.why = "WMI did not connect: $($e.Message)" }
            return $r
        }
        $eo = New-Object System.Management.EnumerationOptions
        $eo.Timeout = [TimeSpan]::FromSeconds($TimeoutSec)
        $imo = New-Object System.Management.InvokeMethodOptions
        $imo.Timeout = [TimeSpan]::FromSeconds($TimeoutSec)
        try {
            $q = New-Object System.Management.ManagementObjectSearcher($scope, (New-Object System.Management.ObjectQuery('SELECT Caption FROM Win32_OperatingSystem')), $eo)
            foreach ($o in $q.Get()) { $r.os = ([string]$o['Caption']).Trim() }
            $q.Dispose()
        } catch { $r.os = '' }

        # 3. The checks.
        $wq = { param($s) ([string]$s).Replace('\', '\\').Replace("'", "\'") }
        $cut = { param($s, $n) $t = ([string]$s -replace '[\x00-\x08\x0b\x0c\x0e-\x1f]', ' '); if ($t.Length -gt $n) { $t.Substring(0, $n) } else { $t } }
        $show = {
            param($v)
            if ($null -eq $v) { return '' }
            if ($v -is [array]) { return (@($v | ForEach-Object { [string]$_ }) -join ', ') }
            $s = [string]$v
            if ($s -match '^\d{14}\.\d{6}[+-]\d{3}$') { try { return [System.Management.ManagementDateTimeConverter]::ToDateTime($s).ToString('yyyy-MM-dd HH:mm:ss') } catch { return $s } }
            return $s
        }
        $reg = $null
        $out = New-Object System.Collections.ArrayList
        foreach ($c in $Checks) {
            if ($Sync) { $Sync["$Name|step"] = [string]$c.label }
            $x = @{ id = [string]$c.id; ok = $true; found = $false; cmp = ''; val = ''; rows = @(); err = '' }
            $rows = New-Object System.Collections.ArrayList
            try {
                $t = [string]$c.t
                if ($t -eq 'reg') {
                    # The registry, read through WMI. This does not need the Remote Registry service.
                    if (-not $reg) {
                        $regScope = New-Object System.Management.ManagementScope("\\$Name\root\default", $co)
                        $regScope.Connect()
                        $reg = New-Object System.Management.ManagementClass($regScope, (New-Object System.Management.ManagementPath('StdRegProv')), $null)
                    }
                    $hive = if ([string]$c.hive -eq 'HKU') { [uint32]2147483651 } else { [uint32]2147483650 }
                    $in = $reg.GetMethodParameters('EnumValues'); $in['hDefKey'] = $hive; $in['sSubKeyName'] = [string]$c.key
                    $o = $reg.InvokeMethod('EnumValues', $in, $imo)
                    $rv = [long]$o['ReturnValue']
                    if ($rv -eq 2) { $x.val = 'Key not found' }
                    elseif ($rv -eq 5) { throw 'Access refused to this registry key.' }
                    elseif ($rv -ne 0) { throw "The registry read returned error $rv." }
                    elseif (-not [string]$c.name) {
                        $x.found = $true; $x.val = 'Key exists'; $x.cmp = 'Key exists'
                        $n = 0; foreach ($vn in $o['sNames']) { if ($n -ge 50) { break }; if ($vn) { [void]$rows.Add((& $cut "Value: $vn" 300)); $n++ } }
                    } else {
                        $names = @($o['sNames']); $types = @($o['Types']); $ty = -1
                        for ($i = 0; $i -lt $names.Count; $i++) { if ([string]$names[$i] -ieq [string]$c.name) { $ty = [int]$types[$i]; break } }
                        if ($ty -lt 0) { $x.val = 'Value not found' }
                        else {
                            $m = @{ 1 = 'GetStringValue'; 2 = 'GetExpandedStringValue'; 3 = 'GetBinaryValue'; 4 = 'GetDWORDValue'; 7 = 'GetMultiStringValue'; 11 = 'GetQWORDValue' }[$ty]
                            $tn = @{ 1 = 'REG_SZ'; 2 = 'REG_EXPAND_SZ'; 3 = 'REG_BINARY'; 4 = 'REG_DWORD'; 7 = 'REG_MULTI_SZ'; 11 = 'REG_QWORD' }[$ty]
                            $x.found = $true
                            if (-not $m) { $x.val = "Type $ty cannot be shown" }
                            else {
                                $in = $reg.GetMethodParameters($m); $in['hDefKey'] = $hive; $in['sSubKeyName'] = [string]$c.key; $in['sValueName'] = [string]$c.name
                                $o2 = $reg.InvokeMethod($m, $in, $imo)
                                if ([long]$o2['ReturnValue'] -ne 0) { throw "The registry read returned error $([long]$o2['ReturnValue'])." }
                                $v = ''
                                if ($ty -eq 1 -or $ty -eq 2) { $v = [string]$o2['sValue'] }
                                elseif ($ty -eq 4 -or $ty -eq 11) { $v = [string]$o2['uValue'] }
                                elseif ($ty -eq 7) { $v = (@($o2['sValue'] | ForEach-Object { [string]$_ }) -join '; ') }
                                elseif ($ty -eq 3) { $b = @($o2['uValue']); $v = (@($b | Select-Object -First 64 | ForEach-Object { ([int]$_).ToString('X2') }) -join ' '); if ($b.Count -gt 64) { $v += " ... ($($b.Count) bytes)" } }
                                $x.val = & $cut $v 300; $x.cmp = $x.val
                                [void]$rows.Add("Type: $tn")
                            }
                        }
                    }
                } elseif ($t -eq 'file' -and ([string]$c.path) -match '^([A-Za-z]:)\\Users\\\*\\(.+)$') {
                    # The same path in every user profile. The folders in Users are listed first, then each one is asked.
                    $drv = $Matches[1]; $rest = $Matches[2]
                    $profs = New-Object System.Collections.ArrayList
                    $q = New-Object System.Management.ManagementObjectSearcher($scope, (New-Object System.Management.ObjectQuery("SELECT Name FROM Win32_Directory WHERE Drive='$drv' AND Path='\\Users\\'")), $eo)
                    foreach ($o in $q.Get()) { if ($profs.Count -lt 300) { [void]$profs.Add([string]$o['Name']) } }
                    $q.Dispose()
                    $hits = 0
                    foreach ($pf in $profs) {
                        $full = "$pf\$rest"; $p = & $wq $full; $got = ''
                        $q = New-Object System.Management.ManagementObjectSearcher($scope, (New-Object System.Management.ObjectQuery("SELECT Name, Version FROM CIM_DataFile WHERE Name='$p'")), $eo)
                        foreach ($o in $q.Get()) { $ver = ([string]$o['Version']).Trim(); $got = if ($ver) { "version $ver" } else { 'file' } }
                        $q.Dispose()
                        if (-not $got) {
                            $q = New-Object System.Management.ManagementObjectSearcher($scope, (New-Object System.Management.ObjectQuery("SELECT Name FROM Win32_Directory WHERE Name='$p'")), $eo)
                            foreach ($o in $q.Get()) { $got = 'folder' }
                            $q.Dispose()
                        }
                        if ($got) { $hits++; if ($rows.Count -lt 50) { [void]$rows.Add((& $cut "$full ($got)" 400)) } }
                    }
                    $x.found = $hits -gt 0; $x.cmp = [string]$hits
                    $x.val = if ($hits) { "In $hits of $($profs.Count) profiles" } else { "In none of $($profs.Count) profiles" }
                } elseif ($t -eq 'file') {
                    $p = & $wq $c.path
                    $q = New-Object System.Management.ManagementObjectSearcher($scope, (New-Object System.Management.ObjectQuery("SELECT Name, Version, FileSize, LastModified FROM CIM_DataFile WHERE Name='$p'")), $eo)
                    foreach ($o in $q.Get()) {
                        $x.found = $true
                        $ver = ([string]$o['Version']).Trim()
                        $x.cmp = $ver; $x.val = if ($ver) { $ver } else { 'File exists' }
                        if ($ver) { [void]$rows.Add("Version: $ver") }
                        [void]$rows.Add("Size: $([string]$o['FileSize']) bytes")
                        [void]$rows.Add("Changed: $(& $show $o['LastModified'])")
                    }
                    $q.Dispose()
                    if (-not $x.found) {
                        $q = New-Object System.Management.ManagementObjectSearcher($scope, (New-Object System.Management.ObjectQuery("SELECT Name FROM Win32_Directory WHERE Name='$p'")), $eo)
                        foreach ($o in $q.Get()) { $x.found = $true; $x.val = 'Folder exists' }
                        $q.Dispose()
                    }
                    if (-not $x.found) { $x.val = 'Not found' }
                } elseif ($t -eq 'svc') {
                    $p = & $wq $c.name
                    $q = New-Object System.Management.ManagementObjectSearcher($scope, (New-Object System.Management.ObjectQuery("SELECT Name, DisplayName, State, StartMode, StartName FROM Win32_Service WHERE Name='$p' OR DisplayName='$p'")), $eo)
                    foreach ($o in $q.Get()) {
                        if ($x.found) { continue }
                        $x.found = $true; $x.val = [string]$o['State']; $x.cmp = $x.val
                        [void]$rows.Add("Name: $([string]$o['Name'])"); [void]$rows.Add((& $cut "Display name: $([string]$o['DisplayName'])" 300))
                        [void]$rows.Add("Start type: $([string]$o['StartMode'])"); [void]$rows.Add((& $cut "Runs as: $([string]$o['StartName'])" 300))
                    }
                    $q.Dispose()
                    if (-not $x.found) { $x.val = 'Not installed' }
                } elseif ($t -eq 'wmi') {
                    $sc = $scope
                    if ([string]$c.ns -ine 'root\cimv2') { $sc = New-Object System.Management.ManagementScope("\\$Name\$([string]$c.ns)", $co); $sc.Connect() }
                    $props = @($c.props | ForEach-Object { [string]$_ })
                    $wql = "SELECT $($props -join ', ') FROM $([string]$c.cls)"
                    if ([string]$c.where) { $wql += " WHERE $([string]$c.where)" }
                    $q = New-Object System.Management.ManagementObjectSearcher($sc, (New-Object System.Management.ObjectQuery($wql)), $eo)
                    $n = 0; $more = $false
                    foreach ($o in $q.Get()) {
                        if ($n -ge [int]$c.rows) { $more = $true; break }
                        $line = (@(foreach ($p in $props) { "$p=$(& $show $o[$p])" }) -join '; ')
                        if ($n -eq 0) { $x.cmp = & $cut (& $show $o[$props[0]]) 300 }
                        [void]$rows.Add((& $cut $line 400)); $n++
                    }
                    $q.Dispose()
                    $x.found = $n -gt 0
                    $x.val = if (-not $n) { 'No rows' } elseif ($props.Count -eq 1 -and $n -eq 1) { $x.cmp } else { "$n $(if ($n -eq 1) { 'row' } else { 'rows' })$(if ($more) { ' or more' })" }
                } elseif ($t -eq 'evt') {
                    $since = [System.Management.ManagementDateTimeConverter]::ToDmtfDateTime((Get-Date).AddDays(-[int]$c.days))
                    $w = "Logfile='$(& $wq $c.log)' AND TimeGenerated >= '$since'"
                    if ([string]$c.src) { $w += " AND SourceName='$(& $wq $c.src)'" }
                    $ids = @($c.ids | ForEach-Object { [int]$_ })
                    if ($ids.Count) { $w += " AND ($(@($ids | ForEach-Object { "EventCode=$_" }) -join ' OR '))" }
                    if ([string]$c.level -eq 'error') { $w += ' AND EventType=1' } elseif ([string]$c.level -eq 'warn') { $w += ' AND (EventType=1 OR EventType=2)' }
                    $eo2 = New-Object System.Management.EnumerationOptions
                    $eo2.Timeout = [TimeSpan]::FromSeconds(90); $eo2.ReturnImmediately = $true; $eo2.Rewindable = $false
                    $q = New-Object System.Management.ManagementObjectSearcher($scope, (New-Object System.Management.ObjectQuery("SELECT TimeGenerated, EventCode, SourceName, Message FROM Win32_NTLogEvent WHERE $w")), $eo2)
                    $n = 0; $more = $false
                    foreach ($o in $q.Get()) {
                        if ($n -ge [int]$c.max) { $more = $true; break }
                        $msg = ([string]$o['Message'] -replace '\s+', ' ').Trim()
                        [void]$rows.Add((& $cut "$(& $show $o['TimeGenerated'])  ID $([string]$o['EventCode'])  $([string]$o['SourceName'])  $msg" 400)); $n++
                    }
                    $q.Dispose()
                    $x.found = $n -gt 0; $x.cmp = [string]$n
                    $x.val = "$n $(if ($n -eq 1) { 'event' } else { 'events' })$(if ($more) { ' or more' })"
                } elseif ($t -eq 'log') {
                    # The end of a text file, read over the administrator share of the device. The file is opened for reading only.
                    $unc = "\\$Name\$(([string]$c.path).Substring(0, 1))`$$(([string]$c.path).Substring(2))"
                    $fs = $null
                    try { $fs = New-Object IO.FileStream($unc, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]'ReadWrite, Delete')) }
                    catch {
                        $e = $_.Exception; while ($e.InnerException) { $e = $e.InnerException }
                        if ($e -is [IO.FileNotFoundException] -or $e -is [IO.DirectoryNotFoundException]) { $x.val = 'File not found' }
                        elseif ($e -is [UnauthorizedAccessException]) { throw "Access refused to the share $($unc.Substring(0, $unc.IndexOf('$') + 1))." }
                        else { throw "The file could not be opened over the share $($unc.Substring(0, $unc.IndexOf('$') + 1)): $($e.Message)" }
                    }
                    if ($fs) {
                        try {
                            $len = $fs.Length; $take = [int][Math]::Min($len, 262144)
                            $head = New-Object byte[] 2; $hn = $fs.Read($head, 0, 2)
                            $start = $len - $take
                            $wide = ($hn -eq 2 -and $head[0] -eq 0xFF -and $head[1] -eq 0xFE)
                            $buf = New-Object byte[] $take
                            [void]$fs.Seek($start, [IO.SeekOrigin]::Begin)
                            $got = 0; while ($got -lt $take) { $k = $fs.Read($buf, $got, $take - $got); if ($k -le 0) { break }; $got += $k }
                        } finally { $fs.Dispose() }
                        if (-not $wide -and $got -ge 64) { $z = 0; for ($i = 1; $i -lt 64; $i += 2) { if ($buf[$i] -eq 0) { $z++ } }; if ($z -ge 24) { $wide = $true } }
                        $off = 0; if ($wide -and ($start % 2) -ne 0) { $off = 1 }
                        $text = if ($wide) { [Text.Encoding]::Unicode.GetString($buf, $off, $got - $off) } else { [Text.Encoding]::UTF8.GetString($buf, 0, $got) }
                        $lines = New-Object System.Collections.ArrayList
                        $first = $true
                        foreach ($ln in $text.Split("`n")) {
                            if ($first) { $first = $false; if ($start -gt 0) { continue } }
                            $s = $ln.Trim([char[]]@(13, 0xFEFF, 32, 9)); if (-not $s) { continue }
                            if ([string]$c.has -and $s.IndexOf([string]$c.has, [StringComparison]::OrdinalIgnoreCase) -lt 0) { continue }
                            [void]$lines.Add($s)
                        }
                        $x.found = $true; $x.cmp = [string]$lines.Count
                        $from = [Math]::Max(0, $lines.Count - [int]$c.lines)
                        for ($i = $from; $i -lt $lines.Count; $i++) { [void]$rows.Add((& $cut $lines[$i] 400)) }
                        $x.val = if ([string]$c.has) { "$($lines.Count) $(if ($lines.Count -eq 1) { 'line' } else { 'lines' }) with the text" } else { "$($rows.Count) $(if ($rows.Count -eq 1) { 'line' } else { 'lines' })" }
                    }
                }
            } catch {
                $e = $_.Exception; while ($e.InnerException) { $e = $e.InnerException }
                $we = Get-VdWmiError $e
                $x.ok = $false; $x.err = & $cut $(if ($we.known) { "$($we.name) ($($we.code)). $($we.text)" } else { $e.Message }) 300
            }
            $x.rows = $rows.ToArray()
            [void]$out.Add($x)
        }
        $r.checks = $out.ToArray()
    } catch {
        $e = $_.Exception; while ($e.InnerException) { $e = $e.InnerException }
        if ($r.status -eq 'ok') { $r.status = 'error'; $r.why = "The read failed: $($e.Message)" }
    } finally { $r.ms = [int]$sw.ElapsedMilliseconds }
    return $r
}

# ---------------------------------------------------------------- is the answer what you expect
# pass, fail, na (the read failed) or nothing (the check only shows the answer).
function Test-VdCheckExpect($Check, $Res) {
    $op = [string]$Check.op
    if (-not $op) { return '' }
    if (-not $Res -or -not $Res.ok) { return 'na' }
    $found = [bool]$Res.found
    if ($op -eq 'exists') { return $(if ($found) { 'pass' } else { 'fail' }) }
    if ($op -eq 'missing') { return $(if ($found) { 'fail' } else { 'pass' }) }
    $a = [string]$Res.cmp; $b = [string]$Check.v
    # A count of zero is still an answer: "no events" can be what you want.
    if (-not $found -and [string]$Check.t -notin 'evt', 'log') { return 'fail' }
    if (-not $found -and [string]$Check.t -eq 'log' -and $a -eq '') { return 'fail' }
    $num = ($a -match '^\d+(\.\d+)*$' -and $b -match '^\d+(\.\d+)*$')
    $ok = $false
    switch ($op) {
        'eq' { $ok = if ($num) { (Compare-VdVersion $a $b) -eq 0 } else { $a -ieq $b } }
        'ne' { $ok = if ($num) { (Compare-VdVersion $a $b) -ne 0 } else { $a -ine $b } }
        'has' { $ok = $a.IndexOf($b, [StringComparison]::OrdinalIgnoreCase) -ge 0 }
        'ge' { $ok = if ($num) { (Compare-VdVersion $a $b) -ge 0 } else { [string]::Compare($a, $b, [StringComparison]::OrdinalIgnoreCase) -ge 0 } }
        'le' { $ok = if ($num) { (Compare-VdVersion $a $b) -le 0 } else { [string]::Compare($a, $b, [StringComparison]::OrdinalIgnoreCase) -le 0 } }
    }
    return $(if ($ok) { 'pass' } else { 'fail' })
}

# One device: the short line for the table, and the long answer that the page asks for when you open the row.
function ConvertTo-VdCheckRow($Checks, $Facts) {
    $by = @{}; foreach ($x in $Facts.checks) { if ($x) { $by[[string]$x.id] = $x } }
    $short = New-Object System.Collections.ArrayList; $long = New-Object System.Collections.ArrayList
    $fail = 0
    if ($Facts.status -eq 'ok') {
        foreach ($c in $Checks) {
            $x = $by[[string]$c.id]
            if (-not $x) { $x = @{ ok = $false; found = $false; cmp = ''; val = ''; rows = @(); err = 'No answer for this check.' } }
            $p = Test-VdCheckExpect $c $x
            if ($p -eq 'fail') { $fail++ }
            $val = [string]$x.val; if ($val.Length -gt 120) { $val = $val.Substring(0, 120) + '...' }
            [void]$short.Add(@{ id = [string]$c.id; val = $val; pass = $p; err = [bool]$x.err })
            [void]$long.Add(@{ id = [string]$c.id; val = [string]$x.val; pass = $p; err = [string]$x.err; rows = @(foreach ($l in $x.rows) { [string]$l }) })
        }
    }
    return @{
        row    = @{ n = [string]$Facts.n; status = [string]$Facts.status; why = [string]$Facts.why; ip = [string]$Facts.ip; ms = [int]$Facts.ms; os = [string]$Facts.os; c = $short.ToArray(); fail = $fail }
        detail = @{ n = [string]$Facts.n; checks = $long.ToArray() }
    }
}

# ---------------------------------------------------------------- demo
# Demo devices do not exist, so a demo run makes up the answers.
function New-VdCheckDemoFacts([string]$Name, $Checks) {
    $h = 0; foreach ($ch in $Name.ToCharArray()) { $h = ($h * 31 + [int]$ch) % 9973 }
    $pct = $h % 100
    $f = @{ n = $Name; status = 'ok'; why = ''; ip = "10.$($h % 200).$($h % 250).$(($h % 253) + 1)"; os = 'Windows (demo)'; ms = 300 + ($h % 2500); checks = @() }
    if ($pct -lt 8) { $f.status = 'offline'; $f.why = 'No answer to ping or on port 135. The device is off or not on this network.'; $f.ms = 2500; return $f }
    if ($pct -lt 11) { $f.status = 'noaccess'; $f.why = 'Access refused. The account that runs Bworld Secure needs administrator rights on this device.'; return $f }
    if ($pct -lt 13) { $f.status = 'notfound'; $f.why = 'The name was not found in DNS.'; $f.ms = 40; return $f }
    $k = 0
    $f.checks = @(foreach ($c in $Checks) {
            $k++; $g = ($h + 37 * $k) % 100
            $x = @{ id = [string]$c.id; ok = $true; found = $true; cmp = ''; val = ''; rows = @(); err = '' }
            switch ([string]$c.t) {
                'reg' {
                    if (-not $c.name -and $g -ge 20) { $x.found = $false; $x.val = 'Key not found' }
                    elseif ($c.name -and $g -lt 6) { $x.found = $false; $x.val = 'Value not found' }
                    elseif ($c.name) { $x.val = [string](1000 + ($h % 4000)); $x.cmp = $x.val; $x.rows = @('Type: REG_DWORD') }
                    else { $x.val = 'Key exists'; $x.cmp = 'Key exists' }
                }
                'file' {
                    if ([string]$c.path -match '\\Users\\\*\\(.+)$') {
                        $n = if ($g -lt 70) { 0 } else { 1 + ($h % 3) }; $tot = 4 + ($h % 5)
                        $x.found = $n -gt 0; $x.cmp = [string]$n
                        $x.val = if ($n) { "In $n of $tot profiles" } else { "In none of $tot profiles" }
                        $x.rows = @(for ($i = 1; $i -le $n; $i++) { "c:\users\demo.user$i\$($Matches[1]) (file)" })
                    } elseif ($g -lt 10 -or ([string]$c.op -eq 'missing' -and $g -lt 80)) { $x.found = $false; $x.val = 'Not found' } else { $x.val = "5.00.$(9000 + ($h % 130)).1000"; $x.cmp = $x.val; $x.rows = @("Version: $($x.val)", "Size: $(200000 + $h) bytes", 'Changed: 2026-11-12 08:14:00') }
                }
                'svc' { $x.val = if ($g -lt 20) { 'Stopped' } else { 'Running' }; $x.cmp = $x.val; $x.rows = @("Name: $($c.name)", 'Start type: Auto', 'Runs as: LocalSystem') }
                'wmi' { $v = [string](([long]($h % 90) + 2) * 1073741824); $x.val = $v; $x.cmp = $v; $x.rows = @("$(@($c.props)[0])=$v") }
                'evt' { $n = if ($g -lt 85) { 0 } else { 1 + ($h % 4) }; $x.found = $n -gt 0; $x.cmp = [string]$n; $x.val = "$n $(if ($n -eq 1) { 'event' } else { 'events' })"; $x.rows = @(for ($i = 0; $i -lt $n; $i++) { "2026-12-2$($i) 03:1$($i):00  ID $(if (@($c.ids).Count) { @($c.ids)[0] } else { 20 })  Demo source  A made-up event for the demo." }) }
                'log' { $x.cmp = '3'; $x.val = '3 lines'; $x.rows = @('A made-up log line for the demo.', 'Another made-up log line.', 'The last made-up log line.') }
            }
            $x
        })
    return $f
}

# ---------------------------------------------------------------- WMI errors in plain words
# What to tell the technician. The tool runs none of this.
$script:VdWmiFix = @{
    fw      = 'Check that the device is on. Then allow the rule group "Windows Management Instrumentation (WMI)" in its firewall, for this server.'
    access  = 'Add the account that runs Bworld Secure to the local Administrators group of the device.'
    svc     = 'On the device, set the service "Windows Management Instrumentation" to Automatic and start it.'
    restart = 'On the device, restart the service "Windows Management Instrumentation". Then test again.'
    repo    = 'On the device, run: winmgmt /verifyrepository . If it says the repository is not consistent, run: winmgmt /salvagerepository . Then restart the device and test again.'
    hang    = 'On the device, restart the service "Windows Management Instrumentation". If it hangs again, run: winmgmt /verifyrepository . If it says the repository is not consistent, run: winmgmt /salvagerepository .'
    later   = 'Test again later.'
}

# The code of an error, a short name for it, and what to try. Used inside the threads that ask the devices too.
function Get-VdWmiError($Exception) {
    $e = $Exception; while ($e -and $e.InnerException) { $e = $e.InnerException }
    $code = 0
    try { if ($e.GetType().FullName -eq 'System.Management.ManagementException') { $code = [int]$e.ErrorCode } else { $code = [int]$e.HResult } } catch { $code = 0 }
    $hex = '0x{0:X8}' -f $code
    $known = @{
        '0x800706BA' = @('RPC unavailable', 'fw'); '0x800706BE' = @('The connection broke', 'restart'); '0x800706BF' = @('The connection broke', 'restart')
        '0x800706D9' = @('WMI does not listen', 'svc'); '0x80070005' = @('Access refused', 'access'); '0x80041003' = @('Access refused', 'access')
        '0x80041010' = @('Class missing', 'repo'); '0x8004100E' = @('Namespace missing', 'repo'); '0x80041013' = @('Provider failed to load', 'repo')
        '0x80041011' = @('Provider missing', 'repo'); '0x80041014' = @('WMI did not start', 'repo'); '0x80041001' = @('WMI failed', 'restart')
        '0x80041002' = @('Not found in WMI', 'repo'); '0x8004100A' = @('WMI critical error', 'repo'); '0x80041006' = @('WMI is out of memory', 'restart')
        '0x80041032' = @('The call was cancelled', 'restart'); '0x00040004' = @('Timed out', 'hang'); '0x800705B4' = @('Timed out', 'hang')
        '0x80080005' = @('The WMI service did not start', 'svc'); '0x80070422' = @('The WMI service is disabled', 'svc'); '0x8007045B' = @('The device is shutting down', 'later')
        '0x800706BB' = @('The device is too busy', 'later'); '0x80041033' = @('WMI is shutting down', 'later'); '0x80010108' = @('The connection was closed', 'restart')
    }
    $fix = @{
        fw      = 'Check that the device is on. Then allow the rule group "Windows Management Instrumentation (WMI)" in its firewall, for this server.'
        access  = 'Add the account that runs Bworld Secure to the local Administrators group of the device.'
        svc     = 'On the device, set the service "Windows Management Instrumentation" to Automatic and start it.'
        restart = 'On the device, restart the service "Windows Management Instrumentation". Then test again.'
        repo    = 'On the device, run: winmgmt /verifyrepository . If it says the repository is not consistent, run: winmgmt /salvagerepository . Then restart the device and test again.'
        hang    = 'On the device, restart the service "Windows Management Instrumentation". If it hangs again, run: winmgmt /verifyrepository . If it says the repository is not consistent, run: winmgmt /salvagerepository .'
        later   = 'Test again later.'
    }
    $msg = ''; if ($e) { $msg = ([string]$e.Message -replace '\s+', ' ').Trim() }
    if ($msg.Length -gt 300) { $msg = $msg.Substring(0, 300) }
    $k = $known[$hex]
    if ($k) { return @{ code = $hex; name = $k[0]; text = $msg; fix = $fix[$k[1]]; known = $true } }
    return @{ code = $(if ($code) { $hex } else { '' }); name = 'WMI error'; text = $msg; fix = $fix['restart']; known = $false }
}

# ---------------------------------------------------------------- the WMI health test
# Four small reads, each timed. A device can pass the first and hang on the second: that is the sign of damaged WMI.
function Get-VdHealthSteps {
    return @(
        @{ id = 'connect'; t = 'health'; label = 'Connect to WMI'; op = 'exists'; v = '' },
        @{ id = 'os'; t = 'health'; label = 'Read the Windows name'; op = 'exists'; v = '' },
        @{ id = 'reg'; t = 'health'; label = 'Read one registry value'; op = 'exists'; v = '' },
        @{ id = 'svc'; t = 'health'; label = 'Read one service'; op = 'exists'; v = '' }
    )
}

# Runs in its own thread. $Sync comes from the thread pool: the probe writes there which step it is on,
# so a device that hangs can still be reported with the step it hung on.
$script:VdHealthProbe = {
    param([string]$Name, [int]$TimeoutSec)
    $r = @{ n = $Name; status = 'ok'; why = ''; ip = ''; os = ''; ms = 0; ping = $false; rpc = $false; steps = @() }
    $steps = New-Object System.Collections.ArrayList
    if ($Sync) { $Sync["$Name|steps"] = $steps }
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $run = {
        param($Id, $Body)
        if ($Sync) { $Sync["$Name|step"] = $Id }
        $t = [Diagnostics.Stopwatch]::StartNew()
        $s = @{ id = $Id; ok = $true; ms = 0; val = ''; code = ''; name = ''; text = ''; fix = '' }
        try { $s.val = [string](& $Body) }
        catch { $x = Get-VdWmiError $_.Exception; $s.ok = $false; $s.code = $x.code; $s.name = $x.name; $s.text = $x.text; $s.fix = $x.fix }
        $s.ms = [int]$t.ElapsedMilliseconds
        [void]$steps.Add($s)
        return $s
    }
    try {
        Add-Type -AssemblyName System.Management
        # Online: a ping, and the port that WMI starts on. Both are tested, so a closed port shows.
        try {
            $ping = New-Object Net.NetworkInformation.Ping
            try { $pr = $ping.Send($Name, 1000) } finally { $ping.Dispose() }
            if ($pr.Status -eq [Net.NetworkInformation.IPStatus]::Success) { $r.ip = $pr.Address.ToString(); $r.ping = $true }
        } catch {
            $e = $_.Exception; $notFound = $false
            while ($e) { if ($e -is [Net.Sockets.SocketException] -and $e.SocketErrorCode -in 'HostNotFound', 'NoData', 'TryAgain') { $notFound = $true }; $e = $e.InnerException }
            if ($notFound) { $r.status = 'notfound'; $r.why = 'The name was not found in DNS.'; return $r }
        }
        $tcp = New-Object Net.Sockets.TcpClient
        try {
            $ar = $tcp.BeginConnect($Name, 135, $null, $null)
            if ($ar.AsyncWaitHandle.WaitOne(1500)) { try { $tcp.EndConnect($ar); $r.rpc = $tcp.Connected } catch { $r.rpc = $false } }
        } catch { $r.rpc = $false } finally { $tcp.Close() }
        if (-not $r.ping -and -not $r.rpc) { $r.status = 'offline'; $r.why = 'No answer to ping or on port 135. The device is off or not on this network.'; return $r }

        $co = New-Object System.Management.ConnectionOptions
        $co.Impersonation = [System.Management.ImpersonationLevel]::Impersonate
        $co.Authentication = [System.Management.AuthenticationLevel]::PacketPrivacy
        $co.Timeout = [TimeSpan]::FromSeconds($TimeoutSec)
        $eo = New-Object System.Management.EnumerationOptions
        $eo.Timeout = [TimeSpan]::FromSeconds($TimeoutSec)
        $imo = New-Object System.Management.InvokeMethodOptions
        $imo.Timeout = [TimeSpan]::FromSeconds($TimeoutSec)
        $scope = New-Object System.Management.ManagementScope("\\$Name\root\cimv2", $co)
        $c = & $run 'connect' { $scope.Connect(); 'Connected' }
        if ($c.ok) {
            $o1 = & $run 'os' {
                $v = ''
                $q = New-Object System.Management.ManagementObjectSearcher($scope, (New-Object System.Management.ObjectQuery('SELECT Caption FROM Win32_OperatingSystem')), $eo)
                foreach ($o in $q.Get()) { $v = ([string]$o['Caption']).Trim() }
                $q.Dispose()
                if (-not $v) { throw 'The query gave no row.' }
                $v
            }
            if ($o1.ok) { $r.os = $o1.val }
            [void](& $run 'reg' {
                    $regScope = New-Object System.Management.ManagementScope("\\$Name\root\default", $co)
                    $regScope.Connect()
                    $reg = New-Object System.Management.ManagementClass($regScope, (New-Object System.Management.ManagementPath('StdRegProv')), $null)
                    $in = $reg.GetMethodParameters('GetStringValue'); $in['hDefKey'] = [uint32]2147483650; $in['sSubKeyName'] = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion'; $in['sValueName'] = 'CurrentBuild'
                    $o = $reg.InvokeMethod('GetStringValue', $in, $imo)
                    if ([long]$o['ReturnValue'] -ne 0) { throw "The registry read returned error $([long]$o['ReturnValue'])." }
                    "Build $([string]$o['sValue'])"
                })
            [void](& $run 'svc' {
                    $v = ''
                    $q = New-Object System.Management.ManagementObjectSearcher($scope, (New-Object System.Management.ObjectQuery("SELECT State FROM Win32_Service WHERE Name='Winmgmt'")), $eo)
                    foreach ($o in $q.Get()) { $v = [string]$o['State'] }
                    $q.Dispose()
                    if (-not $v) { throw 'The query gave no row.' }
                    $v
                })
        }
    } catch {
        $e = $_.Exception; while ($e.InnerException) { $e = $e.InnerException }
        $r.status = 'error'; $r.why = "The test failed: $($e.Message)"
    } finally { $r.ms = [int]$sw.ElapsedMilliseconds; $r.steps = $steps.ToArray() }
    return $r
}

# One device of a health test: the short line for the table and the long answer.
# $Facts.hang is set by the thread pool when the device did not finish within the limit.
function ConvertTo-VdHealthRow($Facts, [int]$LimitSec) {
    $row = @{ n = [string]$Facts.n; status = [string]$Facts.status; why = [string]$Facts.why; ip = [string]$Facts.ip; ms = [int]$Facts.ms; os = [string]$Facts.os; c = @(); fail = 0; health = ''; prob = ''; pstep = ''; code = ''; fix = '' }
    $detail = @{ n = [string]$Facts.n; checks = @() }
    if ($Facts.status -ne 'ok') { return @{ row = $row; detail = $detail } }
    $by = @{}; foreach ($s in $Facts.steps) { if ($s) { $by[[string]$s.id] = $s } }
    $hang = [bool]$Facts.hang
    $hangStep = [string]$Facts.hangStep
    if ($hang -and (-not $hangStep -or $by.ContainsKey($hangStep))) { $hangStep = @(Get-VdHealthSteps | Where-Object { -not $by.ContainsKey($_.id) })[0].id }
    $short = New-Object System.Collections.ArrayList; $long = New-Object System.Collections.ArrayList
    $net = "Ping: $(if ($Facts.ping) { 'answered' } else { 'no answer' }). Port 135: $(if ($Facts.rpc) { 'open' } else { 'closed' })."
    foreach ($d in Get-VdHealthSteps) {
        $s = $by[$d.id]
        $val = 'Not asked'; $pass = ''; $rows = @()
        if ($s -and $s.ok) { $val = "$($s.val), $(([double]$s.ms / 1000).ToString('0.0', [Globalization.CultureInfo]::InvariantCulture)) s"; $pass = 'pass' }
        elseif ($s) {
            $val = [string]$s.name; $pass = 'fail'
            $rows = @("Took $(([double]$s.ms / 1000).ToString('0.0', [Globalization.CultureInfo]::InvariantCulture)) s.") + @(if ($s.code) { "Code: $($s.code)" }) + @(if ($s.text) { "Windows says: $($s.text)" })
            if (-not $row.prob) { $row.prob = [string]$s.name; $row.pstep = [string]$d.label; $row.code = [string]$s.code; $row.fix = [string]$s.fix }
        } elseif ($hang -and $d.id -eq $hangStep) {
            $val = "No answer in $LimitSec s"; $pass = 'fail'
            $rows = @("The device did not finish this step within $LimitSec seconds. The test stopped waiting.")
            if (-not $row.prob) { $row.prob = 'WMI hangs'; $row.pstep = [string]$d.label; $row.fix = $script:VdWmiFix['hang'] }
        }
        if ($d.id -eq 'connect') { $rows = @($net) + $rows }
        if ($pass -eq 'fail') { $row.fail++ }
        [void]$short.Add(@{ id = $d.id; val = $val; pass = $pass; err = $false })
        [void]$long.Add(@{ id = $d.id; val = $val; pass = $pass; err = ''; rows = @($rows) })
    }
    $row.c = $short.ToArray(); $detail.checks = $long.ToArray()
    $row.health = if ($hang) { 'WMI hangs' } elseif ($row.fail) { 'WMI problem' } else { 'Healthy' }
    return @{ row = $row; detail = $detail }
}

function New-VdHealthDemoFacts([string]$Name) {
    $h = 0; foreach ($ch in $Name.ToCharArray()) { $h = ($h * 31 + [int]$ch) % 9973 }
    $pct = $h % 100
    $f = @{ n = $Name; status = 'ok'; why = ''; ip = "10.$($h % 200).$($h % 250).$(($h % 253) + 1)"; os = 'Windows (demo)'; ms = 600 + ($h % 1500); ping = $true; rpc = $true; steps = @() }
    if ($pct -lt 8) { $f.status = 'offline'; $f.why = 'No answer to ping or on port 135. The device is off or not on this network.'; $f.ms = 2500; return $f }
    if ($pct -lt 10) { $f.status = 'notfound'; $f.why = 'The name was not found in DNS.'; $f.ms = 40; return $f }
    $ok = { param($id, $val, $ms) @{ id = $id; ok = $true; ms = $ms; val = $val; code = ''; name = ''; text = ''; fix = '' } }
    $bad = { param($id, $hex, $name, $fix, $text) @{ id = $id; ok = $false; ms = 900; val = ''; code = $hex; name = $name; text = $text; fix = $script:VdWmiFix[$fix] } }
    if ($pct -lt 13) { $f.steps = @((& $bad 'connect' '0x80070005' 'Access refused' 'access' 'Access is denied.')); return $f }
    if ($pct -lt 16) { $f.ping = $true; $f.rpc = $false; $f.steps = @((& $bad 'connect' '0x800706BA' 'RPC unavailable' 'fw' 'The RPC server is unavailable.')); return $f }
    $all = @((& $ok 'connect' 'Connected' (200 + $h % 400)), (& $ok 'os' 'Windows (demo)' (80 + $h % 200)), (& $ok 'reg' 'Build 19045' (60 + $h % 150)), (& $ok 'svc' 'Running' (70 + $h % 150)))
    if ($pct -lt 20) { $f.steps = @($all[0]); $f.hang = $true; $f.hangStep = 'os'; return $f }
    if ($pct -lt 23) { $f.steps = @($all[0], $all[1], (& $bad 'reg' '0x80041013' 'Provider failed to load' 'repo' 'Provider load failure'), $all[3]); return $f }
    if ($pct -lt 25) { $f.steps = @($all[0], (& $bad 'os' '0x80041010' 'Class missing' 'repo' 'Invalid class'), $all[2], (& $bad 'svc' '0x80041010' 'Class missing' 'repo' 'Invalid class')); return $f }
    $f.steps = $all
    return $f
}

# ---------------------------------------------------------------- devices that hung
# A device where WMI hung is left out of the next runs, so it cannot slow them down. You can ask it again.
$script:VdCheckHungPath = Join-Path $script:VdCheckDir 'hung.json'
function Get-VdCheckHung {
    $out = @{}
    $f = Read-VdJsonFile $script:VdCheckHungPath
    if ($f -and $f['devices']) { foreach ($d in $f['devices']) { if ($d -and (Test-VdLiveName ([string]$d['n']))) { $out[([string]$d['n']).ToLowerInvariant()] = @{ n = [string]$d['n']; at = [string]$d['at']; step = (Get-VdCheckText $d['step'] 80) } } } }
    return $out
}
function Save-VdCheckHung($Map) { Initialize-VdCheckDir; Write-VdJsonFile $script:VdCheckHungPath @{ devices = @($Map.Values | Sort-Object { $_.n }) } }
function Clear-VdCheckHung { if (Test-Path $script:VdCheckHungPath) { Remove-Item $script:VdCheckHungPath -Force } }

# ---------------------------------------------------------------- the thread pool, with a hard limit for each device
# Each job is @{ n = name; args = @(...) }. $Script is the text of a probe.
# A device that does not finish within $LimitSec is given up: $OnDone gets no answer and the step it was on.
# Its thread may stay stuck inside Windows. The pool then gets one more place, so the stuck thread does not slow the rest.
function Invoke-VdProbePool {
    param($Jobs, [string]$Script, [int]$Threads, [int]$LimitSec, [scriptblock]$OnDone, [scriptblock]$OnTick, [string]$StopPath, [string[]]$Functions)
    $sync = [hashtable]::Synchronized(@{})
    $iss = [System.Management.Automation.Runspaces.InitialSessionState]::CreateDefault()
    foreach ($fn in $Functions) { $iss.Commands.Add((New-Object System.Management.Automation.Runspaces.SessionStateFunctionEntry($fn, (Get-Item "function:$fn").Definition))) }
    $pool = [RunspaceFactory]::CreateRunspacePool($iss)
    [void]$pool.SetMinRunspaces(1); [void]$pool.SetMaxRunspaces([Math]::Max(1, $Threads))
    $pool.Open()
    # The wrapper notes when the turn of a device really starts. A device that waits in the queue is not on the clock.
    $wrap = 'param($__s, $__n, $__a) $__s["$__n|start"] = [DateTime]::UtcNow; $Sync = $__s; & {' + "`n" + $Script + "`n" + '} @__a'
    $work = New-Object System.Collections.ArrayList
    foreach ($j in $Jobs) {
        $ps = [PowerShell]::Create()
        $ps.RunspacePool = $pool
        [void]$ps.AddScript($wrap).AddArgument($sync).AddArgument([string]$j.n).AddArgument([object[]]@($j.args))
        [void]$work.Add(@{ ps = $ps; handle = $ps.BeginInvoke(); job = $j })
    }
    $stopped = $false; $given = 0; $last = [DateTime]::UtcNow
    while ($work.Count) {
        if ($StopPath -and (Test-Path $StopPath)) { $stopped = $true; break }
        $now = [DateTime]::UtcNow
        foreach ($w in @($work)) {
            $n = [string]$w.job.n
            if ($w.handle.IsCompleted) {
                $facts = $null
                try { $facts = @($w.ps.EndInvoke($w.handle))[0] } catch { $facts = $null }
                try { $w.ps.Dispose() } catch { }
                $work.Remove($w)
                & $OnDone $w.job $facts $null
            } else {
                $start = $sync["$n|start"]
                if ($start -and ($now - [DateTime]$start).TotalSeconds -gt $LimitSec) {
                    try { [void]$w.ps.BeginStop($null, $null) } catch { }
                    try { [void]$pool.SetMaxRunspaces($pool.GetMaxRunspaces() + 1) } catch { }
                    $given++
                    $steps = @(); try { if ($sync["$n|steps"]) { $steps = @($sync["$n|steps"].ToArray()) } } catch { $steps = @() }
                    $work.Remove($w)
                    & $OnDone $w.job $null @{ step = [string]$sync["$n|step"]; steps = $steps; sec = $LimitSec }
                }
            }
        }
        if ($OnTick -and ($now - $last).TotalMilliseconds -gt 1000) { & $OnTick; $last = $now }
        Start-Sleep -Milliseconds 120
    }
    if ($stopped) { foreach ($w in $work) { try { [void]$w.ps.BeginStop($null, $null) } catch { } } }
    # Do not wait for threads that still hang on a device.
    try { [void]$pool.BeginClose($null, $null) } catch { }
    return @{ stopped = $stopped; given = $given }
}

# ---------------------------------------------------------------- start, stop and status, for the page
function Get-VdCheckRunDir([string]$SetId) { return (Join-Path $script:VdCheckDir "run-$SetId") }

function Get-VdCheckRun([string]$SetId) {
    if (-not (Test-VdCheckSetId $SetId)) { return $null }
    $st = Read-VdJsonFile (Join-Path (Get-VdCheckRunDir $SetId) 'run.json')
    if (-not $st) { return $null }
    if ($st['state'] -eq 'running') {
        $alive = $false; $n = 0
        if ([int]::TryParse([string]$st['pid'], [ref]$n) -and $n -gt 0) { $p = Get-Process -Id $n -ErrorAction SilentlyContinue; if ($p -and $p.ProcessName -like 'powershell*') { $alive = $true } }
        if (-not $alive) { $st['state'] = 'failed'; $st['error'] = 'The run stopped before it finished. Look at the newest checks log in data\logs.' }
    }
    return $st
}

# What the page shows: the sets, the saved runs, and one run in full.
function Get-VdCheckStatus($Cfg, [string]$SetId) {
    $now = Read-VdJsonFile $script:VdCheckNowPath
    $cur = if ($now) { [string]$now['set'] } else { '' }
    if (-not (Test-VdCheckSetId $SetId)) { $SetId = $cur }
    $runs = New-Object System.Collections.ArrayList
    if (Test-Path $script:VdCheckDir) {
        foreach ($d in @(Get-ChildItem -Path $script:VdCheckDir -Directory -Filter 'run-*' -ErrorAction SilentlyContinue)) {
            $id = $d.Name.Substring(4)
            $r = Get-VdCheckRun $id; if (-not $r) { continue }
            [void]$runs.Add(@{ set = $id; name = [string]$r['set']['name']; state = [string]$r['state']; started = [string]$r['started']; total = [int]$r['total'] })
        }
    }
    $run = $null; if ($SetId) { $run = Get-VdCheckRun $SetId }
    $busy = $false; if ($cur) { $c = Get-VdCheckRun $cur; $busy = [bool]($c -and $c['state'] -eq 'running') }
    return @{ ok = $true; enabled = [bool]$Cfg.Live.Enabled; max = [int]$Cfg.Live.MaxDevices; anyName = [bool]$Cfg.Live.AnyName; sets = @(Get-VdCheckSets)
        runs = @($runs.ToArray() | Sort-Object { $_.started } -Descending); current = $cur; busy = $busy; shown = $SetId; run = $run
        hung = @((Get-VdCheckHung).Values | Sort-Object { $_.n }); healthSeconds = [int]$Cfg.Live.HealthSeconds }
}

function Get-VdCheckDetailPath([string]$SetId, [string]$Name) { return (Join-Path (Get-VdCheckRunDir $SetId) "d-$($Name.ToLowerInvariant()).json") }

function Get-VdCheckDetail([string]$SetId, [string]$Name) {
    if (-not (Test-VdCheckSetId $SetId) -or -not (Test-VdLiveName $Name)) { return @{ ok = $false; error = 'Unknown device.' } }
    $d = Read-VdJsonFile (Get-VdCheckDetailPath $SetId $Name)
    if (-not $d) { return @{ ok = $false; error = 'There is no saved answer for this device.' } }
    return @{ ok = $true; detail = $d }
}

function Get-VdCheckDetails([string]$SetId) {
    if (-not (Test-VdCheckSetId $SetId)) { return @() }
    $dir = Get-VdCheckRunDir $SetId
    if (-not (Test-Path $dir)) { return @() }
    return @(foreach ($f in @(Get-ChildItem -Path $dir -File -Filter 'd-*.json' -ErrorAction SilentlyContinue)) { $d = Read-VdJsonFile $f.FullName; if ($d) { $d } })
}

# SetId 'online' asks no question: it only tests which devices answer. SetId 'wmihealth' is the WMI health test.
# $Again asks the devices that hung in an earlier run too.
function Start-VdCheckRun($Cfg, $Names, [string]$SetId, [string]$By, [bool]$Again = $false) {
    if (-not $Cfg.Live.Enabled) { return @{ ok = $false; error = 'The live check is switched off. Switch it on in Settings > Live check.' } }
    $st = Get-VdCheckStatus $Cfg ''
    if ($st.busy) { return @{ ok = $false; error = 'Custom checks are running already. Wait for them, or select Stop.' } }
    $set = $null
    if ($SetId -eq 'online') { $set = @{ id = 'online'; name = 'Which devices answer'; checks = @() } }
    elseif ($SetId -eq 'wmihealth') { $set = @{ id = 'wmihealth'; name = 'WMI health test'; checks = @(Get-VdHealthSteps) } }
    else { $set = @(Get-VdCheckSets | Where-Object { $_.id -eq $SetId })[0] }
    if (-not $set) { return @{ ok = $false; error = 'This check set does not exist any more. Reload the page.' } }
    $m = $null; try { $m = Get-VdQueryModel } catch { $m = $null }
    $any = [bool]$Cfg.Live.AnyName
    if (-not $any -and -not $m) { return @{ ok = $false; error = 'There are no results yet. Select Run now first.' } }
    $want = New-Object System.Collections.ArrayList; $seen = @{}; $bad = 0; $out = 0
    foreach ($n in $Names) {
        $s = ([string]$n).Trim()
        if (-not $s) { continue }
        $k = $s.ToLowerInvariant()
        if ($seen.ContainsKey($k)) { continue }
        $seen[$k] = 1
        if (-not (Test-VdLiveName $s)) { $bad++; continue }
        if (-not $any -and -not $m.nameIdx.ContainsKey($s)) { $out++; continue }
        [void]$want.Add($s)
    }
    if (-not $want.Count) {
        if ($out -and -not $bad) { return @{ ok = $false; error = 'None of these devices is in the results. To check other computers, tick "Allow computers that are not in the results" in Settings > Live check.' } }
        return @{ ok = $false; error = 'There is no name in the list that can be used as a computer name. Use one name on each line.' }
    }
    $max = [int]$Cfg.Live.MaxDevices
    if ($want.Count -gt $max) { return @{ ok = $false; error = "This list has $($want.Count) devices. One run takes $max at most. Shorten the list, or raise the limit in Settings > Live check." } }
    Initialize-VdCheckDir
    $dir = Get-VdCheckRunDir $set.id
    if (Test-Path $dir) { Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue }
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    try { if (Test-Path $script:VdCheckStopPath) { Remove-Item $script:VdCheckStopPath -Force } } catch { }
    $demo = [bool]($m -and $m.demo)
    $By = Get-VdCheckText $By 120
    Write-VdJsonFile $script:VdCheckJobPath @{ names = $want.ToArray(); set = $set; by = $By; threads = [int]$Cfg.Live.Threads; again = $Again; limit = [int]$Cfg.Live.HealthSeconds }
    # The first status names this process, so the run counts as running until the new process writes its own status.
    Write-VdJsonFile (Join-Path $dir 'run.json') @{ state = 'running'; pid = $PID; started = (Get-VdIsoNow); finished = ''; total = $want.Count; done = 0; set = $set; by = $By; demo = $demo; error = ''; rows = @() }
    Write-VdJsonFile $script:VdCheckNowPath @{ set = $set.id }
    $file = Join-Path $script:VdRoot 'LiveChecks.ps1'
    Start-Process -FilePath (Join-Path $PSHOME 'powershell.exe') -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$file`"") -WindowStyle Hidden | Out-Null
    Write-VdLog "Custom checks started: '$($set.name)', $(@($set.checks).Count) checks, $($want.Count) devices"
    return @{ ok = $true; total = $want.Count; set = $set.id; skipped = ($bad + $out) }
}

function Stop-VdCheckRun($Cfg) {
    if (-not (Get-VdCheckStatus $Cfg '').busy) { return @{ ok = $false; error = 'No custom checks are running.' } }
    Write-VdTextFile $script:VdCheckStopPath 'stop'
    return @{ ok = $true }
}
