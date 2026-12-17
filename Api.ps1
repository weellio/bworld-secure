<#
.SYNOPSIS
  The Bworld Secure API and MCP address. Read-only: it answers questions from the data of the last run, and it can change nothing.
  Started by Serve.ps1 when "API and MCP" is on in Settings. It is a separate process on its own port,
  so the page and its Settings are never reachable from the network.
.DESCRIPTION
  GET  /                 a help page (no data)
  GET  /v1               the list of paths (no data)
  GET  /openapi.json     the same list as an OpenAPI description (no data)
  GET  /v1/...           answers as JSON, or CSV with ?format=csv. Needs a key.
  POST /mcp              the MCP address for AI assistants (Streamable HTTP, JSON answers). Needs a key.
  With "Answer on the network" off it listens on http://127.0.0.1:<port>/ only.
  With it on it listens on https://+:<port>/ , after the one-time setup in Settings.
.PARAMETER ParentPid
  The Serve.ps1 process. When that process ends, this one ends too.
.PARAMETER Loopback
  Listen on this computer only, whatever the settings say. Used by the tests.
.PARAMETER Port
  Use this port in place of the one in the settings. Used by the tests.
.PARAMETER Group
  Use this Windows group in place of the one in the settings. Used by the tests.
#>
param([int]$ParentPid = 0, [switch]$Loopback, [int]$Port = 0, [string]$Group = '')

. (Join-Path $PSScriptRoot 'lib\Common.ps1')
. (Join-Path $PSScriptRoot 'lib\Tracking.ps1')
. (Join-Path $PSScriptRoot 'lib\Events.ps1')
. (Join-Path $PSScriptRoot 'lib\CodePack.ps1')
. (Join-Path $PSScriptRoot 'lib\Query.ps1')
. (Join-Path $PSScriptRoot 'lib\ApiAccess.ps1')
. (Join-Path $PSScriptRoot 'lib\ApiTools.ps1')

$ErrorActionPreference = 'Stop'
Start-VdLog 'api' | Out-Null
$cfg = Get-VdConfig
if (-not $Port) { $Port = [int]$cfg.Api.Port }
$network = [bool]$cfg.Api.Network -and -not $Loopback
# The -Group parameter and $group are one variable: PowerShell ignores letter case in names.
if (-not $group) { $group = [string]$cfg.Api.WindowsGroup }
$group = ([string]$group).Trim()
$ipRules = @(ConvertTo-VdIpRules ([string]$cfg.Api.AllowedIps))
$rate = [int]$cfg.Api.RatePerMinute; if ($rate -lt 1) { $rate = 120 }
$web = Join-Path $PSScriptRoot 'web'
$hits = @{}; $fails = @{}

function Write-ApiState($Obj) { $Obj['pid'] = $PID; $Obj['parent'] = $ParentPid; $Obj['at'] = Get-VdIsoNow; try { Write-VdJsonFile $script:VdApiStatePath $Obj } catch { } }
function Write-ApiRequest([string]$Who, [string]$Ip, [string]$What, [int]$Status) {
    try {
        if ((Test-Path $script:VdApiLogPath) -and (Get-Item $script:VdApiLogPath).Length -gt 5MB) { Move-Item -LiteralPath $script:VdApiLogPath -Destination ($script:VdApiLogPath + '.1') -Force }
        $line = "$(Get-VdIsoNow)`t$Status`t$($Who -replace '[\t\r\n]', ' ')`t$Ip`t$($What -replace '[\t\r\n]', ' ')"
        [IO.File]::AppendAllText($script:VdApiLogPath, $line + "`r`n", (New-Object Text.UTF8Encoding($false)))
    } catch { }
}
function Send-Bytes($Ctx, [int]$Code, [string]$Type, [byte[]]$Bytes, [hashtable]$Headers) {
    $r = $Ctx.Response
    $r.StatusCode = $Code; $r.ContentType = $Type
    $r.Headers['Cache-Control'] = 'no-store'; $r.Headers['X-Content-Type-Options'] = 'nosniff'; $r.Headers['X-Frame-Options'] = 'DENY'
    if ($Headers) { foreach ($k in $Headers.Keys) { $r.AddHeader($k, [string]$Headers[$k]) } }
    $r.ContentLength64 = $Bytes.Length
    try { if ($Bytes.Length -and $Ctx.Request.HttpMethod -ne 'HEAD') { $r.OutputStream.Write($Bytes, 0, $Bytes.Length) } } finally { try { $r.Close() } catch { } }
}
function Send-Json($Ctx, [int]$Code, $Obj, [hashtable]$Headers) { Send-Bytes $Ctx $Code 'application/json; charset=utf-8' ([Text.Encoding]::UTF8.GetBytes((ConvertTo-VdJson $Obj))) $Headers }
function Send-Problem($Ctx, [int]$Code, [string]$Msg, [hashtable]$Headers) { Send-Json $Ctx $Code @{ ok = $false; error = $Msg } $Headers }

# Who is calling: a key, or a Windows account in the allowed group. Returns $null when neither.
function Get-Principal($Ctx) {
    $req = $Ctx.Request
    $key = ''
    $auth = [string]$req.Headers['Authorization']
    if ($auth -match '^(?i)Bearer\s+(\S+)$') { $key = $Matches[1] }
    elseif ($req.Headers['X-API-Key']) { $key = ([string]$req.Headers['X-API-Key']).Trim() }
    if ($key) {
        $rec = Test-VdApiKey $key
        if ($rec) { Set-VdApiKeyUsed $rec.id; return @{ name = "key: $($rec.name)"; mask = [bool]$rec.mask; areas = @($rec.areas) } }
        return $null
    }
    if ($group -and $Ctx.User -and $Ctx.User.Identity -and $Ctx.User.Identity.IsAuthenticated) {
        $ok = $false
        try { $ok = $Ctx.User.IsInRole($group) } catch { $ok = $false }
        if ($ok) { return @{ name = [string]$Ctx.User.Identity.Name; mask = $false; areas = @($script:VdApiAreas) } }
    }
    return $null
}

function Invoke-ApiRequest($Ctx) {
    $req = $Ctx.Request
    $path = $req.Url.AbsolutePath
    $method = $req.HttpMethod
    $ip = $req.RemoteEndPoint.Address
    $ipText = $ip.ToString()
    $base = $req.Url.GetLeftPart([UriPartial]::Authority)

    if (-not (Test-VdIpAllowed $ip $ipRules)) { Write-ApiRequest '-' $ipText "$method $path (address not allowed)" 403; Send-Problem $Ctx 403 'This address may not use the Bworld Secure API.'; return }
    # An address that keeps sending wrong keys waits 10 minutes.
    $now = Get-Date
    $f = $fails[$ipText]
    if ($f -and $f.n -ge 20) { if (($now - $f.first).TotalMinutes -lt 10) { Send-Problem $Ctx 429 'Too many requests without a valid key. Wait 10 minutes.' @{ 'Retry-After' = '600' }; return }; $fails.Remove($ipText) }
    if ($method -notin 'GET', 'HEAD', 'POST') { Send-Problem $Ctx 405 'Only GET is allowed, and POST to /mcp.' @{ Allow = 'GET, POST' }; return }

    # Pages that hold no data need no key.
    if ($method -ne 'POST') {
        if ($path -eq '/') {
            $html = [IO.File]::ReadAllText((Join-Path $web 'api.html')).Replace('{{BASE}}', [System.Net.WebUtility]::HtmlEncode($base)).Replace('{{VERSION}}', $script:VdVersion)
            Send-Bytes $Ctx 200 'text/html; charset=utf-8' ([Text.Encoding]::UTF8.GetBytes($html)) @{ 'Content-Security-Policy' = "default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; base-uri 'none'; form-action 'none'" }
            return
        }
        if ($path -in '/logo.png', '/favicon.png', '/favicon.ico') { Send-Bytes $Ctx 200 'image/png' ([IO.File]::ReadAllBytes((Join-Path $web $(if ($path -eq '/logo.png') { 'logo.png' } else { 'favicon.png' })))) $null; return }
        if ($path -eq '/mcp-bridge.ps1') { Send-Bytes $Ctx 200 'text/plain; charset=utf-8' ([IO.File]::ReadAllBytes((Join-Path $web 'mcp-bridge.ps1'))) @{ 'Content-Disposition' = 'attachment; filename="mcp-bridge.ps1"' }; return }
        if ($path -in '/v1', '/v1/') { Send-Json $Ctx 200 (Get-VdApiIndex $base) $null; return }
        if ($path -eq '/openapi.json') { Send-Json $Ctx 200 (Get-VdOpenApi $base) $null; return }
        if ($path -eq '/v1/health') { Send-Json $Ctx 200 @{ ok = $true; version = $script:VdVersion } $null; return }
    }
    $isMcp = ($path -in '/mcp', '/mcp/')
    if ($method -eq 'POST' -and -not $isMcp) { Send-Problem $Ctx 405 'Only GET is allowed here.' @{ Allow = 'GET' }; return }

    $who = Get-Principal $Ctx
    if (-not $who -and $group -and $Ctx.User -and $Ctx.User.Identity -and $Ctx.User.Identity.IsAuthenticated) {
        Write-ApiRequest ([string]$Ctx.User.Identity.Name) $ipText "$method $path (not in the group)" 403
        Send-Problem $Ctx 403 "Your Windows account is not in the group that may use the Bworld Secure API. Ask the administrator to add you to it, or for a key."
        return
    }
    if (-not $who) {
        if (-not $f) { $f = @{ n = 0; first = $now }; $fails[$ipText] = $f }
        if (($now - $f.first).TotalMinutes -ge 10) { $f.n = 0; $f.first = $now }
        $f.n++
        Write-ApiRequest '-' $ipText "$method $path (no valid key)" 401
        Send-Problem $Ctx 401 'A key is needed. Send the header "Authorization: Bearer <key>". The Bworld Secure administrator makes keys on the API tab.' @{ 'WWW-Authenticate' = 'Bearer realm="Bworld Secure"' }
        return
    }
    # A limit for each caller, so one script cannot keep the API busy.
    $q = $hits[$who.name]
    if (-not $q) { $q = New-Object 'System.Collections.Generic.Queue[datetime]'; $hits[$who.name] = $q }
    while ($q.Count -and ($now - $q.Peek()).TotalSeconds -ge 60) { [void]$q.Dequeue() }
    if ($q.Count -ge $rate) { Write-ApiRequest $who.name $ipText "$method $path (too many requests)" 429; Send-Problem $Ctx 429 "Too many requests. The limit is $rate each minute." @{ 'Retry-After' = '30' }; return }
    $q.Enqueue($now)

    if ($isMcp) {
        # A browser page on another site must not be able to call this address.
        $origin = [string]$req.Headers['Origin']
        if ($origin -and $origin -ne $base) { Write-ApiRequest $who.name $ipText 'MCP (from another website)' 403; Send-Problem $Ctx 403 'Requests from websites are not allowed.'; return }
        if ($method -ne 'POST') { Send-Problem $Ctx 405 'Send MCP messages with POST.' @{ Allow = 'POST' }; return }
        if ($req.ContentLength64 -gt 1MB) { Send-Problem $Ctx 413 'The request is too large.'; return }
        $sr = New-Object IO.StreamReader($req.InputStream, [Text.Encoding]::UTF8)
        $body = $sr.ReadToEnd(); $sr.Close()
        $r = Invoke-VdMcp $body $who
        Write-ApiRequest $who.name $ipText "MCP $($r.tool)" $r.status
        if ($null -eq $r.body) { Send-Bytes $Ctx $r.status 'application/json; charset=utf-8' (New-Object byte[] 0) $null; return }
        Send-Bytes $Ctx $r.status 'application/json; charset=utf-8' ([Text.Encoding]::UTF8.GetBytes($r.body)) $null
        return
    }

    $hit = Resolve-VdApiPath $path $req.QueryString
    if (-not $hit) { Write-ApiRequest $who.name $ipText "$method $path" 404; Send-Problem $Ctx 404 "There is nothing at $path . See $base/v1 for the list of paths."; return }
    $r = Invoke-VdApiTool $hit.tool.name $hit.args $who
    $what = "$method $path$(if ($req.Url.Query) { $req.Url.Query })"
    if ($what.Length -gt 300) { $what = $what.Substring(0, 300) }
    Write-ApiRequest $who.name $ipText $what $r.status
    if ($r.status -ne 200) { Send-Problem $Ctx $r.status $r.error; return }
    if ($hit.tool.list -and [string]$req.QueryString['format'] -eq 'csv') {
        $csv = ConvertTo-VdApiCsv $r.data['items']
        $bytes = [Text.Encoding]::UTF8.GetPreamble() + [Text.Encoding]::UTF8.GetBytes($csv)
        Send-Bytes $Ctx 200 'text/csv; charset=utf-8' $bytes @{ 'Content-Disposition' = "attachment; filename=`"bworld-secure-$($hit.tool.name).csv`"" }
        return
    }
    Send-Json $Ctx 200 $r.data $null
}

$prefix = if ($network) { "https://+:$Port/" } else { "http://127.0.0.1:$Port/" }
$listener = New-Object System.Net.HttpListener
$listener.Prefixes.Add($prefix)
if ($group) {
    # Windows sign-in for the API paths, for callers that send no key. The listener does the sign-in itself, so it needs this small compiled rule.
    try {
        Add-Type -TypeDefinition @'
using System;
using System.Net;
public static class BwsAuthPick {
    public static AuthenticationSchemes Pick(HttpListenerRequest r) {
        string a = r.Headers["Authorization"];
        if (!String.IsNullOrEmpty(r.Headers["X-API-Key"])) return AuthenticationSchemes.Anonymous;
        if (a != null && a.StartsWith("Bearer", StringComparison.OrdinalIgnoreCase)) return AuthenticationSchemes.Anonymous;
        string p = r.Url.AbsolutePath;
        if (r.HttpMethod == "GET" && p.Length > 4 && p.StartsWith("/v1/", StringComparison.OrdinalIgnoreCase) && !p.Equals("/v1/health", StringComparison.OrdinalIgnoreCase)) return AuthenticationSchemes.Negotiate;
        return AuthenticationSchemes.Anonymous;
    }
    public static AuthenticationSchemeSelector Selector() { return new AuthenticationSchemeSelector(Pick); }
}
'@
        $listener.AuthenticationSchemeSelectorDelegate = [BwsAuthPick]::Selector()
    } catch { Write-VdLog "API: Windows sign-in is off, because this computer did not allow the rule for it: $($_.Exception.Message). Keys still work." 'WARN'; $group = '' }
}
try { $listener.Start() }
catch {
    $why = $_.Exception.Message
    $msg = if ($network) { "The API could not listen on $prefix : $why Select ""Set up the network address"" in Settings > API and MCP. Run it again after you change the port." }
           else { "The API could not listen on $prefix : $why Is another program using port $Port? Pick another port in Settings > API and MCP." }
    Write-VdLog $msg 'ERROR'
    Write-ApiState @{ ok = $false; error = $msg }
    exit 2
}
Write-VdLog "API and MCP: listening on $prefix (version $($script:VdVersion))"
Write-ApiState @{ ok = $true; address = $prefix }
# Read the data once now, so the first caller does not wait for it.
try { [void](Get-VdQueryModel) } catch { Write-VdLog "API: the data of the last run could not be read yet: $($_.Exception.Message)" 'WARN' }

$lastCheck = Get-Date
try {
    while ($listener.IsListening) {
        $task = $listener.GetContextAsync()
        while (-not $task.AsyncWaitHandle.WaitOne(1000)) {
            if ($ParentPid -and ((Get-Date) - $lastCheck).TotalSeconds -ge 5) {
                $lastCheck = Get-Date
                if (-not (Get-Process -Id $ParentPid -ErrorAction SilentlyContinue)) { Write-VdLog 'API and MCP: Bworld Secure stopped, so the API stops too.'; $listener.Stop(); exit 0 }
            }
        }
        $ctx = $null
        try { $ctx = $task.GetAwaiter().GetResult() } catch { continue }
        try { Invoke-ApiRequest $ctx }
        catch {
            Write-VdLog "API request $($ctx.Request.HttpMethod) $($ctx.Request.Url.AbsolutePath) failed: $($_.Exception.Message)" 'ERROR'
            try { Send-Problem $ctx 500 'Bworld Secure could not answer. The administrator can find the reason in the run log.' } catch { }
        }
    }
} finally { try { $listener.Close() } catch { } }
