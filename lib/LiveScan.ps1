# Live check: asks devices directly, from this server, and compares each answer with the inventory.
# It only reads: the Windows build, the installed updates, the installed programs and whether a restart is waiting.
# It runs nothing on a device and changes nothing.
# Needs lib\Common.ps1 and lib\Query.ps1.

$script:VdLivePath = Join-Path $script:VdData 'livescan.json'
$script:VdLiveJobPath = Join-Path $script:VdData 'livescan-job.json'
$script:VdLiveStopPath = Join-Path $script:VdData 'livescan.stop'

# A device name that is safe to use as a host name. Nothing else reaches the network.
function Test-VdLiveName([string]$Name) {
    return ([bool]$Name -and $Name.Length -le 253 -and $Name -match '^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$' -and $Name -notmatch '\.\.')
}

# The words of a product name, for matching it with the installed programs list.
function Get-VdLiveWords([string]$Text) {
    return @(foreach ($m in [regex]::Matches(([string]$Text).ToLowerInvariant(), '[a-z0-9]+')) { $m.Value })
}

# ---------------------------------------------------------------- the question to one device
# Runs in its own thread, so it uses nothing from the rest of Bworld Secure.
# Order: is it online, may we read it, then read. A device that is off costs about one second.
$script:VdLiveProbe = {
    param([string]$Name, [string[]]$Want, [int]$TimeoutSec)
    $r = @{ n = $Name; status = 'ok'; why = ''; ip = ''; os = ''; build = ''; boot = ''; kbs = @(); apps = @(); reboot = @(); ms = 0 }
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
            if (-not $open) { $r.status = 'offline'; $r.why = "No answer to ping or on port 135. The device is off or not on this network."; return $r }
        }

        # 2. Access, and 3. read. WMI over DCOM, as the account that runs Bworld Secure.
        $co = New-Object System.Management.ConnectionOptions
        $co.Impersonation = [System.Management.ImpersonationLevel]::Impersonate
        $co.Authentication = [System.Management.AuthenticationLevel]::PacketPrivacy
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
        $version = ''
        $q = New-Object System.Management.ManagementObjectSearcher($scope, (New-Object System.Management.ObjectQuery('SELECT Caption, Version, LastBootUpTime FROM Win32_OperatingSystem')), $eo)
        foreach ($o in $q.Get()) {
            $r.os = ([string]$o['Caption']).Trim(); $version = [string]$o['Version']
            try { $r.boot = [System.Management.ManagementDateTimeConverter]::ToDateTime([string]$o['LastBootUpTime']).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } catch { $r.boot = '' }
        }
        $q.Dispose()
        $kbs = New-Object System.Collections.ArrayList
        try {
            $q = New-Object System.Management.ManagementObjectSearcher($scope, (New-Object System.Management.ObjectQuery('SELECT HotFixID FROM Win32_QuickFixEngineering')), $eo)
            foreach ($o in $q.Get()) { $id = ([string]$o['HotFixID']).Trim().ToUpperInvariant(); if ($id -match '^KB\d+$') { [void]$kbs.Add($id) } }
            $q.Dispose()
        } catch { $r.why = 'The list of installed updates could not be read.' }
        $r.kbs = $kbs.ToArray()

        # The registry, read through WMI. This does not need the Remote Registry service, and nothing on the device is changed.
        $regScope = New-Object System.Management.ManagementScope("\\$Name\root\default", $co)
        $regScope.Connect()
        $reg = New-Object System.Management.ManagementClass($regScope, (New-Object System.Management.ManagementPath('StdRegProv')), $null)
        $imo = New-Object System.Management.InvokeMethodOptions
        $imo.Timeout = [TimeSpan]::FromSeconds($TimeoutSec)
        $hklm = [uint32]2147483650
        $call = {
            param($Method, $Key, $Value)
            $in = $reg.GetMethodParameters($Method)
            $in['hDefKey'] = $hklm; $in['sSubKeyName'] = $Key
            if ($null -ne $Value) { $in['sValueName'] = $Value }
            $reg.InvokeMethod($Method, $in, $imo)
        }
        $ubr = $null
        try { $o = & $call 'GetDWORDValue' 'SOFTWARE\Microsoft\Windows NT\CurrentVersion' 'UBR'; if ([int]$o['ReturnValue'] -eq 0) { $ubr = [string]$o['uValue'] } } catch { $ubr = $null }
        $r.build = if ($version -and $null -ne $ubr) { "$version.$ubr" } else { $version }

        # Is a restart waiting? Two registry keys that exist only then, and the answer of the SCCM client where there is one.
        $rb = New-Object System.Collections.ArrayList
        try { $o = & $call 'EnumKey' 'SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending' $null; if ([int]$o['ReturnValue'] -eq 0) { [void]$rb.Add('Windows servicing') } } catch { }
        try { $o = & $call 'EnumKey' 'SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired' $null; if ([int]$o['ReturnValue'] -eq 0) { [void]$rb.Add('Windows Update') } } catch { }
        try {
            $ccm = New-Object System.Management.ManagementScope("\\$Name\root\ccm\ClientSDK", $co)
            $ccm.Connect()
            $cu = New-Object System.Management.ManagementClass($ccm, (New-Object System.Management.ManagementPath('CCM_ClientUtilities')), $null)
            $o = $cu.InvokeMethod('DetermineIfRebootPending', $null, $imo)
            if ($o -and ([bool]$o['RebootPending'] -or [bool]$o['IsHardRebootPending'])) { [void]$rb.Add('SCCM client') }
        } catch { }
        $r.reboot = $rb.ToArray()

        if ($Want -and $Want.Count) {
            $wanted = @(foreach ($w in $Want) { , @([regex]::Matches(([string]$w).ToLowerInvariant(), '[a-z0-9]+') | ForEach-Object { $_.Value }) })
            $apps = New-Object System.Collections.ArrayList
            $n = 0
            foreach ($root in 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall') {
                $keys = $null
                try { $o = & $call 'EnumKey' $root $null; if ([int]$o['ReturnValue'] -eq 0) { $keys = $o['sNames'] } } catch { $keys = $null }
                foreach ($k in $keys) {
                    if (-not $k) { continue }
                    $n++; if ($n -gt 3000 -or $sw.Elapsed.TotalSeconds -gt 150) { break }
                    $dn = ''
                    try { $o = & $call 'GetStringValue' "$root\$k" 'DisplayName'; if ([int]$o['ReturnValue'] -eq 0) { $dn = [string]$o['sValue'] } } catch { $dn = '' }
                    if (-not $dn) { continue }
                    $have = @{}; foreach ($m in [regex]::Matches($dn.ToLowerInvariant(), '[a-z0-9]+')) { $have[$m.Value] = 1 }
                    $hit = $false
                    foreach ($words in $wanted) { $all = $words.Count -gt 0; foreach ($w in $words) { if (-not $have.ContainsKey($w)) { $all = $false; break } }; if ($all) { $hit = $true; break } }
                    if (-not $hit) { continue }
                    $dv = ''
                    try { $o = & $call 'GetStringValue' "$root\$k" 'DisplayVersion'; if ([int]$o['ReturnValue'] -eq 0) { $dv = [string]$o['sValue'] } } catch { $dv = '' }
                    if ($dn.Length -gt 200) { $dn = $dn.Substring(0, 200) }
                    if ($dv.Length -gt 60) { $dv = $dv.Substring(0, 60) }
                    [void]$apps.Add(@{ name = $dn; ver = $dv })
                }
            }
            $r.apps = $apps.ToArray()
        }
    } catch {
        $e = $_.Exception; while ($e.InnerException) { $e = $e.InnerException }
        if ($r.status -eq 'ok') { $r.status = 'error'; $r.why = "The read failed: $($e.Message)" }
    } finally { $r.ms = [int]$sw.ElapsedMilliseconds }
    return $r
}

# ---------------------------------------------------------------- compare one device with the inventory
function Get-VdLiveTrain([string]$Build) { $p = $Build.Split('.'); if ($p.Count -ge 3) { return ($p[0..2] -join '.') }; return $Build }

# The products of one device that the live check looks for in the installed programs list.
function Get-VdLiveWanted($M, [int]$I) {
    $out = @{}
    foreach ($gi in $M.devs[$I]['g']) {
        $g = $M.grp[[int]$gi]
        if ($g -and ($g['k'] -eq 'app' -or $g['k'] -eq 'dfd') -and $g['prod']) { $out[[string]$g['prod']] = 1 }
    }
    return @($out.Keys)
}

# One line of the comparison. res: same (the inventory is right), newer (the device is ahead of the inventory),
# older (the device is behind the inventory), na (could not be compared).
function New-VdLiveItem([string]$Kind, [string]$What, [string]$Inv, [string]$Live, [string]$Target, [string]$Res, [bool]$Done, [string]$Note, [int]$Cves, [int]$Kev) {
    return @{ k = $Kind; what = $What; inv = $Inv; live = $Live; fix = $Target; res = $Res; done = $Done; note = $Note; cves = $Cves; kev = $Kev }
}

function Compare-VdLiveDevice($M, [int]$I, $Facts) {
    $dv = $M.devs[$I]
    $out = @{ n = [string]$dv['n']; status = [string]$Facts.status; why = [string]$Facts.why; ip = [string]$Facts.ip; ms = [int]$Facts.ms; srv = [bool]$dv['srv']
        src = @(foreach ($s in $dv['src']) { [string]$s }); os = [string]$Facts.os; boot = [string]$Facts.boot; items = @(); res = 'noanswer'; state = ''
        reboot = @(foreach ($x in $Facts.reboot) { if ($x) { [string]$x } }) }
    if ($Facts.status -eq 'skip') { $out.res = 'na'; return $out }
    if ($Facts.status -ne 'ok') { return $out }
    $items = New-Object System.Collections.ArrayList
    $seen = @{}
    $kbs = @{}; foreach ($k in $Facts.kbs) { $kbs[([string]$k).ToUpperInvariant()] = 1 }
    foreach ($gi in $dv['g']) {
        $g = $M.grp[[int]$gi]; if (-not $g) { continue }
        $nC = @($M.gC[[int]$gi]).Count; $nK = @($M.gKev[[int]$gi]).Count
        $kind = [string]$g['k']; $inv = [string]$g['v']
        if ($kind -eq 'os') {
            $live = [string]$Facts.build
            $target = ''
            if ([string]$g['fix'] -match 'build ([\d.]+) or later') { $target = $Matches[1] } elseif ($g['st'] -eq 'current') { $target = $inv }
            $what = [string]$g['l']
            if ($live.Split('.').Count -lt 4 -or $inv.Split('.').Count -lt 4) { [void]$items.Add((New-VdLiveItem 'os' $what $inv $live $target 'na' $false 'The full build number could not be read.' $nC $nK)); continue }
            $cmp = Compare-VdVersion $live $inv
            if ((Get-VdLiveTrain $live) -ne (Get-VdLiveTrain $inv)) {
                $res = if ($cmp -gt 0) { 'newer' } else { 'older' }
                [void]$items.Add((New-VdLiveItem 'os' $what $inv $live $target $res $false 'The device runs another Windows version than the inventory says.' $nC $nK)); continue
            }
            if ($cmp -eq 0) {
                $note = if ($g['st'] -eq 'current') { 'Up to date, as the inventory says.' } elseif ($g['kb']) { "Still needs KB$($g['kb'])." } else { 'As the inventory says.' }
                [void]$items.Add((New-VdLiveItem 'os' $what $inv $live $target 'same' ($g['st'] -eq 'current') $note $nC $nK))
            } elseif ($cmp -gt 0) {
                $done = [bool]($target -and (Compare-VdVersion $live $target) -ge 0)
                $note = if ($done) { 'The update is installed. The inventory has not caught up.' } else { 'Newer than the inventory says, but it still needs the latest update.' }
                [void]$items.Add((New-VdLiveItem 'os' $what $inv $live $target 'newer' $done $note $nC $nK))
            } else {
                [void]$items.Add((New-VdLiveItem 'os' $what $inv $live $target 'older' $false 'The device is on an older build than the inventory says.' $nC $nK))
            }
        } elseif ($kind -eq 'kb') {
            $kb = 'KB' + ([string]$g['kb']).ToUpperInvariant().Replace('KB', '')
            if ($seen["kb|$kb"]) { continue }; $seen["kb|$kb"] = 1
            if ($kbs.ContainsKey($kb)) { [void]$items.Add((New-VdLiveItem 'kb' "$kb, $($g['prod'])" 'Missing' 'Installed' $kb 'newer' $true 'The update is installed. The inventory has not caught up.' $nC $nK)) }
            else { [void]$items.Add((New-VdLiveItem 'kb' "$kb, $($g['prod'])" 'Missing' 'Not in the installed updates list' $kb 'same' $false 'A newer update can replace this one. Then the device is safe, and this line still says missing.' $nC $nK)) }
        } elseif ($kind -eq 'app' -or $kind -eq 'dfd') {
            # Software with only a possible match has no confirmed CVE, so there is nothing to call fixed or still vulnerable.
            if (-not $nC) { continue }
            $prod = [string]$g['prod']
            if ($seen["app|$prod|$inv"]) { continue }; $seen["app|$prod|$inv"] = 1
            $target = ''
            if ([string]$g['fix'] -match 'Update to ([\d][\w.]*) or later') { $target = $Matches[1] }
            $words = @(Get-VdLiveWords $prod); $key = $words -join ' '
            $cand = @(foreach ($a in $Facts.apps) {
                    if (-not $a -or -not $a.ver) { continue }
                    $aw = @(Get-VdLiveWords ([string]$a.name)); $have = @{}; foreach ($w in $aw) { $have[$w] = 1 }
                    $all = $words.Count -gt 0; foreach ($w in $words) { if (-not $have.ContainsKey($w)) { $all = $false; break } }
                    if ($all) { @{ name = [string]$a.name; ver = [string]$a.ver; exact = (($aw -join ' ') -eq $key) } }
                })
            if (-not $cand.Count) { [void]$items.Add((New-VdLiveItem 'app' $prod $inv 'Not found' $target 'na' $false 'Not in the installed programs list of the device. It may be removed, or installed for one user only.' $nC $nK)); continue }
            $exact = @($cand | Where-Object { $_.exact }); if ($exact.Count) { $cand = $exact }
            $hit = @($cand | Where-Object { (Compare-VdVersion $_.ver $inv) -eq 0 })
            if ($hit.Count) { [void]$items.Add((New-VdLiveItem 'app' $prod $inv $hit[0].ver $target 'same' $false 'The same version as the inventory says.' $nC $nK)); continue }
            $best = $cand[0]; foreach ($c in $cand) { if ((Compare-VdVersion $c.ver $best.ver) -gt 0) { $best = $c } }
            if ((Compare-VdVersion $best.ver $inv) -gt 0) {
                $done = [bool]($target -and (Compare-VdVersion $best.ver $target) -ge 0)
                $note = if ($done) { 'The fixed version is installed. The inventory has not caught up.' } elseif ($target) { 'Newer than the inventory says, but still below the fixed version.' } else { 'Newer than the inventory says. Check it against the fix.' }
                [void]$items.Add((New-VdLiveItem 'app' $prod $inv $best.ver $target 'newer' $done $note $nC $nK))
            } else {
                [void]$items.Add((New-VdLiveItem 'app' $prod $inv $best.ver $target 'older' $false 'The device has an older version than the inventory says.' $nC $nK))
            }
        }
    }
    $out.items = $items.ToArray()
    $res = 'na'
    foreach ($it in $out.items) { if ($it.res -eq 'same' -and $res -eq 'na') { $res = 'same' } }
    foreach ($it in $out.items) { if ($it.res -eq 'newer') { $res = 'old' } }
    foreach ($it in $out.items) { if ($it.res -eq 'older') { $res = 'missed' } }
    $out.res = $res
    # What the device itself says: fixed (every line that could be compared has the fix), bad (a line still needs its fix),
    # reboot (a line still needs its fix and a restart is waiting, so an installed update may not count yet).
    $nBad = 0; $nOk = 0
    foreach ($it in $out.items) { if ($it.res -eq 'na') { continue }; if ($it.done) { $nOk++ } else { $nBad++ } }
    $out.state = if ($nBad -and @($out.reboot).Count) { 'reboot' } elseif ($nBad) { 'bad' } elseif ($nOk) { 'fixed' } else { '' }
    return $out
}

# ---------------------------------------------------------------- demo
# Demo devices do not exist, so a demo check makes up the answers. Most agree with the inventory.
function New-VdLiveDemoFacts($M, [int]$I) {
    $dv = $M.devs[$I]; $name = [string]$dv['n']
    $h = 0; foreach ($ch in $name.ToCharArray()) { $h = ($h * 31 + [int]$ch) % 9973 }
    $pct = $h % 100
    $f = @{ n = $name; status = 'ok'; why = ''; ip = "10.$($h % 200).$($h % 250).$(($h % 253) + 1)"; os = [string]$dv['os']; build = ''; boot = (Get-Date).ToUniversalTime().AddDays(-($h % 40)).ToString('yyyy-MM-ddTHH:mm:ssZ'); kbs = @(); apps = @(); reboot = @(); ms = 300 + ($h % 2500) }
    if ($pct -lt 8) { $f.status = 'offline'; $f.why = 'No answer to ping or on port 135. The device is off or not on this network.'; $f.ms = 2500; return $f }
    if ($pct -lt 11) { $f.status = 'noaccess'; $f.why = 'Access refused. The account that runs Bworld Secure needs administrator rights on this device.'; return $f }
    if ($pct -lt 13) { $f.status = 'notfound'; $f.why = 'The name was not found in DNS.'; $f.ms = 40; return $f }
    $kbs = New-Object System.Collections.ArrayList; $apps = New-Object System.Collections.ArrayList
    foreach ($gi in $dv['g']) {
        $g = $M.grp[[int]$gi]; if (-not $g) { continue }
        if ($g['k'] -eq 'os') {
            $f.build = [string]$g['v']
            if ($pct -lt 33 -and [string]$g['fix'] -match 'build ([\d.]+) or later') { $f.build = $Matches[1] }
            elseif ($pct -ge 33 -and $pct -lt 37) { $p = $f.build.Split('.'); if ($p.Count -eq 4) { $u = 0; if ([int]::TryParse($p[3], [ref]$u) -and $u -gt 200) { $p[3] = [string]($u - 97); $f.build = $p -join '.' } } }
        } elseif ($g['k'] -eq 'kb') { if ($h % 5 -eq 0) { [void]$kbs.Add('KB' + [string]$g['kb']) } }
        elseif ($g['k'] -eq 'app' -or $g['k'] -eq 'dfd') {
            $v = [string]$g['v']
            if ($h % 6 -eq 0 -and [string]$g['fix'] -match 'Update to ([\d][\w.]*) or later') { $v = $Matches[1] }
            if ($h % 23 -ne 0) { [void]$apps.Add(@{ name = [string]$g['prod']; ver = $v }) }
        }
    }
    $f.kbs = $kbs.ToArray(); $f.apps = $apps.ToArray()
    if ($h % 4 -eq 0) { $f.reboot = @('Windows Update') }
    return $f
}

# ---------------------------------------------------------------- start, stop and status, for the page
function Get-VdLiveStatus {
    $st = Read-VdJsonFile $script:VdLivePath
    if (-not $st) { return @{ ok = $true; state = 'none' } }
    if ($st['state'] -eq 'running') {
        $alive = $false; $n = 0
        if ([int]::TryParse([string]$st['pid'], [ref]$n) -and $n -gt 0) { $p = Get-Process -Id $n -ErrorAction SilentlyContinue; if ($p -and $p.ProcessName -like 'powershell*') { $alive = $true } }
        if (-not $alive) { $st['state'] = 'failed'; $st['error'] = 'The live check stopped before it finished. Look at the newest live log in data\logs.' }
    }
    $st['ok'] = $true
    return $st
}

function Start-VdLiveScan($Cfg, $Names, [string]$Title, [bool]$Again = $false) {
    if (-not $Cfg.Live.Enabled) { return @{ ok = $false; error = 'The live check is switched off. Switch it on in Settings > Live check.' } }
    if ((Get-VdLiveStatus)['state'] -eq 'running') { return @{ ok = $false; error = 'A live check is running already. Wait for it, or stop it on the Live check tab.' } }
    $m = Get-VdQueryModel
    if (-not $m) { return @{ ok = $false; error = 'There are no results yet. Select Run now first.' } }
    $want = New-Object System.Collections.ArrayList; $seen = @{}
    foreach ($n in $Names) {
        $s = ([string]$n).Trim()
        if (-not $s -or $seen.ContainsKey($s) -or -not (Test-VdLiveName $s) -or -not $m.nameIdx.ContainsKey($s)) { continue }
        $seen[$s] = 1; [void]$want.Add($s)
    }
    if (-not $want.Count) { return @{ ok = $false; error = 'None of these devices is in the results, or their names cannot be used as computer names.' } }
    $max = [int]$Cfg.Live.MaxDevices
    if ($want.Count -gt $max) { return @{ ok = $false; error = "This list has $($want.Count) devices. One live check takes $max at most. Filter the list further, or raise the limit in Settings > Live check." } }
    $Title = ([string]$Title -replace '[\x00-\x1f<>]', ' ').Trim(); if ($Title.Length -gt 120) { $Title = $Title.Substring(0, 120) }
    try { if (Test-Path $script:VdLiveStopPath) { Remove-Item $script:VdLiveStopPath -Force } } catch { }
    Write-VdJsonFile $script:VdLiveJobPath @{ names = $want.ToArray(); title = $Title; by = [Security.Principal.WindowsIdentity]::GetCurrent().Name; threads = [int]$Cfg.Live.Threads; demo = [bool]$m.demo; again = $Again }
    $file = Join-Path $script:VdRoot 'LiveScan.ps1'
    # The first status names this process, so the check counts as running until the new process writes its own status.
    Write-VdJsonFile $script:VdLivePath @{ state = 'running'; pid = $PID; started = (Get-VdIsoNow); total = $want.Count; done = 0; title = $Title; demo = [bool]$m.demo; results = @() }
    Start-Process -FilePath (Join-Path $PSHOME 'powershell.exe') -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$file`"") -WindowStyle Hidden | Out-Null
    Write-VdLog "Live check started for $($want.Count) devices"
    return @{ ok = $true; total = $want.Count }
}

function Stop-VdLiveScan {
    if ((Get-VdLiveStatus)['state'] -ne 'running') { return @{ ok = $false; error = 'No live check is running.' } }
    Write-VdTextFile $script:VdLiveStopPath 'stop'
    return @{ ok = $true }
}
