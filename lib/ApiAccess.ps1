# Who may use the API and the MCP address: keys, masked names, allowed IP ranges.
# Also starts and stops the API process, and does the one-time setup of the network address.
#
# data\api-keys.json     the keys (only a hash of each key is kept) and the secret for masked names
# data\api-usage.json    when each key was last used
# data\api-state.json    written by Api.ps1: is it running, at which address, the last error
# data\api-requests.log  who asked for what

$script:VdApiKeyPath = Join-Path $script:VdData 'api-keys.json'
$script:VdApiUsagePath = Join-Path $script:VdData 'api-usage.json'
$script:VdApiStatePath = Join-Path $script:VdData 'api-state.json'
$script:VdApiLogPath = Join-Path $script:VdData 'api-requests.log'
$script:VdApiCertPath = Join-Path $script:VdData 'api-cert.cer'
$script:VdApiAreas = @('vuln', 'alerts', 'code')
$script:VdApiStore = $null
$script:VdApiProc = $null

# ---------------------------------------------------------------- keys
function Get-VdApiStore {
    $stamp = if (Test-Path $script:VdApiKeyPath) { (Get-Item $script:VdApiKeyPath).LastWriteTimeUtc.Ticks } else { 0 }
    if ($script:VdApiStore -and $script:VdApiStore.stamp -eq $stamp -and $stamp) { return $script:VdApiStore }
    $j = if ($stamp) { Read-VdJsonFile $script:VdApiKeyPath } else { $null }
    if (-not $j -or -not $j['salt']) {
        $b = New-Object byte[] 32
        $rng = [Security.Cryptography.RandomNumberGenerator]::Create(); $rng.GetBytes($b); $rng.Dispose()
        $keys = @(); if ($j) { $keys = @(foreach ($k in $j['list']) { if ($k) { $k } }) }
        Write-VdJsonFile $script:VdApiKeyPath @{ salt = [Convert]::ToBase64String($b); list = $keys }
        $j = Read-VdJsonFile $script:VdApiKeyPath
        $stamp = (Get-Item $script:VdApiKeyPath).LastWriteTimeUtc.Ticks
    }
    $list = New-Object System.Collections.ArrayList; $byHash = @{}
    foreach ($k in $j['list']) {
        if (-not ($k -is [System.Collections.IDictionary]) -or -not $k['hash']) { continue }
        $rec = @{ id = [string]$k['id']; name = [string]$k['name']; hash = [string]$k['hash']; mask = [bool]$k['mask']; areas = @(foreach ($a in $k['areas']) { if ($script:VdApiAreas -contains [string]$a) { [string]$a } })
            created = [string]$k['created']; by = [string]$k['by'] }
        [void]$list.Add($rec); $byHash[$rec.hash] = $rec
    }
    $script:VdApiStore = @{ stamp = $stamp; salt = [string]$j['salt']; list = $list; byHash = $byHash }
    return $script:VdApiStore
}
function Save-VdApiStore([string]$Salt, $Keys) {
    Write-VdJsonFile $script:VdApiKeyPath @{ salt = $Salt; list = @($Keys) }
    $script:VdApiStore = $null
}
function Get-VdApiKeyHash([string]$Plain) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return (($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Plain)) | ForEach-Object { $_.ToString('x2') }) -join '') } finally { $sha.Dispose() }
}
# Makes a key. The key itself is returned once and never kept: only its hash is saved.
function New-VdApiKey([string]$Name, [bool]$Mask, [string[]]$Areas) {
    $Name = ([string]$Name).Trim()
    if ($Name -notmatch '^[A-Za-z0-9][A-Za-z0-9 ._()-]{1,59}$') { throw 'Give the key a name of 2 to 60 letters, numbers, spaces and . _ - ( ). Name the tool or the person that will use it.' }
    $want = @(foreach ($a in $Areas) { if ($script:VdApiAreas -contains [string]$a) { [string]$a } }) | Select-Object -Unique
    $want = @($want)
    if (-not $want.Count) { throw 'Pick at least one thing the key may read.' }
    $st = Get-VdApiStore
    if ($st.list.Count -ge 50) { throw 'There are 50 keys already. Remove one you no longer use.' }
    foreach ($k in $st.list) { if ($k.name -eq $Name) { throw "A key with the name '$Name' exists already. Pick another name." } }
    $b = New-Object byte[] 32
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create(); $rng.GetBytes($b); $rng.Dispose()
    $plain = 'bws_' + ([Convert]::ToBase64String($b).TrimEnd('=').Replace('+', '-').Replace('/', '_'))
    $rec = @{ id = [guid]::NewGuid().ToString('N').Substring(0, 12); name = $Name; hash = (Get-VdApiKeyHash $plain); mask = $Mask; areas = $want; created = (Get-VdIsoNow)
        by = [Security.Principal.WindowsIdentity]::GetCurrent().Name }
    Save-VdApiStore $st.salt (@($st.list) + @($rec))
    Write-VdLog "API key '$Name' made"
    return @{ key = $plain; id = $rec.id }
}
function Remove-VdApiKey([string]$Id) {
    $st = Get-VdApiStore
    $keep = @($st.list | Where-Object { $_.id -ne $Id })
    if ($keep.Count -eq $st.list.Count) { throw 'That key is not in the list.' }
    $gone = @($st.list | Where-Object { $_.id -eq $Id })[0]
    Save-VdApiStore $st.salt $keep
    Write-VdLog "API key '$($gone.name)' removed"
}
# Switches one key between masked names and real names. It works at once, also for a tool that is connected.
function Set-VdApiKeyMask([string]$Id, [bool]$Mask) {
    $st = Get-VdApiStore
    $hit = @($st.list | Where-Object { $_.id -eq $Id })
    if (-not $hit.Count) { throw 'That key is not in the list.' }
    $hit[0].mask = $Mask
    Save-VdApiStore $st.salt @($st.list)
    Write-VdLog "API key '$($hit[0].name)' now gets $(if ($Mask) { 'masked names' } else { 'real names' })"
}
# The list for the page. It never holds a key or its hash.
function Get-VdApiKeyList {
    $used = Read-VdJsonFile $script:VdApiUsagePath
    return @(foreach ($k in (Get-VdApiStore).list) {
        @{ id = $k.id; name = $k.name; mask = $k.mask; areas = @($k.areas); created = $k.created; by = $k.by; lastUsed = $(if ($used -and $used[$k.id]) { [string]$used[$k.id] } else { '' }) }
    })
}
function Test-VdApiKey([string]$Plain) {
    if (-not $Plain -or $Plain.Length -gt 100 -or -not $Plain.StartsWith('bws_')) { return $null }
    return (Get-VdApiStore).byHash[(Get-VdApiKeyHash $Plain)]
}
$script:VdApiUsed = @{}
function Set-VdApiKeyUsed([string]$Id) {
    $now = Get-Date
    if ($script:VdApiUsed[$Id] -and ($now - $script:VdApiUsed[$Id]).TotalMinutes -lt 5) { return }
    $script:VdApiUsed[$Id] = $now
    try {
        $u = Read-VdJsonFile $script:VdApiUsagePath
        $o = @{}; if ($u) { foreach ($k in $u.Keys) { $o[$k] = $u[$k] } }
        $o[$Id] = Get-VdIsoNow
        Write-VdJsonFile $script:VdApiUsagePath $o
    } catch { }
}

# ---------------------------------------------------------------- masked names
# The same device always gets the same masked name. Without the secret in api-keys.json the real name cannot be worked out.
function Get-VdMaskName([string]$Name) {
    if (-not $Name) { return '' }
    $st = Get-VdApiStore
    if (-not $script:VdMaskHmac -or $script:VdMaskSalt -ne $st.salt) {
        $script:VdMaskHmac = New-Object Security.Cryptography.HMACSHA256 (, [Convert]::FromBase64String($st.salt))
        $script:VdMaskSalt = $st.salt; $script:VdMaskCache = @{}
    }
    $k = $Name.ToLowerInvariant()
    $m = $script:VdMaskCache[$k]
    if (-not $m) {
        $h = $script:VdMaskHmac.ComputeHash([Text.Encoding]::UTF8.GetBytes($k))
        $m = 'device-' + (($h[0..4] | ForEach-Object { $_.ToString('x2') }) -join '')
        $script:VdMaskCache[$k] = $m
    }
    return $m
}
# For the administrator: the real name behind a masked name.
function Find-VdMaskedName([string]$Masked) {
    $Masked = ([string]$Masked).Trim().ToLowerInvariant()
    if ($Masked -notmatch '^device-[0-9a-f]{10}$') { throw 'A masked name looks like device-1a2b3c4d5e.' }
    $names = @{}
    $m = Get-VdQueryModel
    if ($m) { foreach ($d in $m.devs) { if ($d['n']) { $names[[string]$d['n']] = 1 } } }
    $code = Get-VdQCode
    if ($code) { foreach ($s in $code['sets']) { if ($s -and $s['computer']) { $names[[string]$s['computer']] = 1 } } }
    foreach ($e in @(Get-VdEvents $false) + @(Get-VdEvents $true)) { if ($e -and $e['dev']) { $names[[string]$e['dev']] = 1 } }
    foreach ($n in $names.Keys) { if ((Get-VdMaskName $n) -eq $Masked) { return $n } }
    throw 'No device in the current data has that masked name.'
}

# ---------------------------------------------------------------- allowed IP ranges
# One per line: 10.20.0.0/16, or one address. Only IPv4. An empty list allows every address the firewall lets in.
function ConvertTo-VdIpNumber([string]$Text) {
    $ip = $null
    if (-not [Net.IPAddress]::TryParse($Text, [ref]$ip) -or $ip.AddressFamily -ne 'InterNetwork') { return -1 }
    $b = $ip.GetAddressBytes()
    return ([long]$b[0] * 16777216) + ([long]$b[1] * 65536) + ([long]$b[2] * 256) + [long]$b[3]
}
function ConvertTo-VdIpRules([string]$Text) {
    $out = New-Object System.Collections.ArrayList
    foreach ($line in (([string]$Text) -split '[\r\n,;]+')) {
        $t = $line.Trim(); if (-not $t) { continue }
        $bits = 32; $addr = $t
        if ($t -match '^(.+)/(\d{1,2})$') { $addr = $Matches[1]; $bits = [int]$Matches[2] }
        $n = ConvertTo-VdIpNumber $addr
        if ($n -lt 0 -or $bits -lt 0 -or $bits -gt 32) { [void]$out.Add(@{ bad = $t }); continue }
        $size = [long][Math]::Pow(2, 32 - $bits)
        $start = $n - ($n % $size)
        [void]$out.Add(@{ from = $start; to = $start + $size - 1 })
    }
    return $out.ToArray()
}
function Test-VdIpRulesText([string]$Text) {
    $rules = @(ConvertTo-VdIpRules $Text)
    if ($rules.Count -gt 100) { return 'Allowed addresses: use 100 lines at most.' }
    foreach ($r in $rules) { if ($r.bad) { return "Allowed addresses: '$($r.bad)' is not an IPv4 address or range. Use one per line, such as 10.20.0.0/16 or 10.20.30.40." } }
    return $null
}
function Test-VdIpAllowed([Net.IPAddress]$Ip, $Rules) {
    if ([Net.IPAddress]::IsLoopback($Ip)) { return $true }
    $rules = @($Rules | Where-Object { $_ -and -not $_.bad })
    if (-not $rules.Count) { return $true }
    if ($Ip.AddressFamily -eq 'InterNetworkV6' -and $Ip.IsIPv4MappedToIPv6) { $Ip = $Ip.MapToIPv4() }
    $n = ConvertTo-VdIpNumber $Ip.ToString()
    if ($n -lt 0) { return $false }
    foreach ($r in $rules) { if ($n -ge $r.from -and $n -le $r.to) { return $true } }
    return $false
}

# ---------------------------------------------------------------- the API process
function Get-VdApiAddress($Cfg) {
    $port = [int]$Cfg.Api.Port
    if (-not $Cfg.Api.Network) { return "http://127.0.0.1:$port" }
    $name = $env:COMPUTERNAME
    try { $name = [Net.Dns]::GetHostEntry('').HostName } catch { }
    return "https://$($name.ToLowerInvariant()):$port"
}
function Stop-VdApi {
    $ids = @()
    if ($script:VdApiProc) { $ids += $script:VdApiProc.Id }
    $st = Read-VdJsonFile $script:VdApiStatePath
    if ($st -and $st['pid'] -and [int]$st['parent'] -eq $PID) { $ids += [int]$st['pid'] }
    foreach ($id in ($ids | Select-Object -Unique)) {
        try { $p = Get-Process -Id $id -ErrorAction Stop; if ($p.ProcessName -like 'powershell*') { $p.Kill(); [void]$p.WaitForExit(3000) } } catch { }
    }
    $script:VdApiProc = $null
}
function Start-VdApi($Cfg) {
    Stop-VdApi
    if (-not $Cfg.Api.Enabled) { try { if (Test-Path $script:VdApiStatePath) { Remove-Item $script:VdApiStatePath -Force } } catch { }; return }
    $exe = (Get-Process -Id $PID).Path
    $file = Join-Path $script:VdRoot 'Api.ps1'
    Write-VdJsonFile $script:VdApiStatePath @{ ok = $false; starting = $true; at = (Get-VdIsoNow); parent = $PID }
    $script:VdApiProc = Start-Process -FilePath $exe -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$file`"", '-ParentPid', "$PID") -WindowStyle Hidden -PassThru
    Write-VdLog "API and MCP: started at $(Get-VdApiAddress $Cfg)"
}
function Get-VdApiStatus($Cfg) {
    $st = Read-VdJsonFile $script:VdApiStatePath
    $running = $false
    if ($script:VdApiProc) { try { $running = -not $script:VdApiProc.HasExited } catch { $running = $false } }
    $err = ''
    if ($Cfg.Api.Enabled -and -not $running) { $err = if ($st -and $st['error']) { [string]$st['error'] } else { 'The API is not running. Save the settings again to start it.' } }
    $recent = @()
    if (Test-Path $script:VdApiLogPath) { try { $recent = @(Get-Content -LiteralPath $script:VdApiLogPath -Tail 25 -Encoding UTF8) } catch { } }
    [array]::Reverse($recent)
    return @{ ok = $true; enabled = [bool]$Cfg.Api.Enabled; running = $running; starting = [bool]($running -and $st -and $st['starting']); network = [bool]$Cfg.Api.Network; address = (Get-VdApiAddress $Cfg)
        error = $err; apiKeys = @(Get-VdApiKeyList); recent = $recent; hasCert = (Test-Path $script:VdApiCertPath); windowsGroup = [string]$Cfg.Api.WindowsGroup; admin = (Test-VdAdmin) }
}

# One-time setup of the network address. It needs administrator rights, so it runs lib\ApiSetup.ps1 elevated.
function Invoke-VdApiSetup($Cfg) {
    if (-not $Cfg.Api.Network) { throw 'Switch on "Answer on the network" first. With it off, the API answers on this computer only and needs no setup.' }
    $result = Join-Path $script:VdData 'api-setup.json'
    if (Test-Path $result) { Remove-Item $result -Force }
    $script = Join-Path $script:VdRoot 'lib\ApiSetup.ps1'
    $user = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    $list = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$script`"", '-Port', "$([int]$Cfg.Api.Port)", '-User', "`"$user`"", '-Result', "`"$result`"", '-CerPath', "`"$($script:VdApiCertPath)`"")
    if ($Cfg.Api.CertThumbprint) { $list += @('-Thumb', [string]$Cfg.Api.CertThumbprint) }
    $exe = (Get-Process -Id $PID).Path
    try {
        if (Test-VdAdmin) { Start-Process -FilePath $exe -ArgumentList $list -WindowStyle Hidden -Wait }
        else { Start-Process -FilePath $exe -ArgumentList $list -Verb RunAs -WindowStyle Hidden -Wait }
    } catch { throw 'The setup needs administrator rights and Windows did not allow it. Close Bworld Secure, right-click "Start Bworld Secure.cmd", select "Run as administrator", and select this button again.' }
    $r = Read-VdJsonFile $result
    if (-not $r) { throw 'The setup did not finish. Close Bworld Secure, right-click "Start Bworld Secure.cmd", select "Run as administrator", and select this button again.' }
    if (-not $r['ok']) { throw "The setup failed: $($r['error'])" }
    if ($r['thumb'] -and [string]$r['thumb'] -ne [string]$Cfg.Api.CertThumbprint) {
        $saved = Get-VdConfig; $saved.Api.CertThumbprint = [string]$r['thumb']; Save-VdConfig $saved
    }
    Write-VdLog "API and MCP: network address set up on port $([int]$Cfg.Api.Port)"
    return [string]$r['message']
}
