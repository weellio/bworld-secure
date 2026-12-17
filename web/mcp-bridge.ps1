<#
.SYNOPSIS
  Connects an AI tool to the Bworld Secure MCP address, for tools that start an MCP server as a program.
.DESCRIPTION
  Some AI tools cannot use an HTTP address. They start a program and talk to it (this is called stdio).
  This script is that program. It passes each message to Bworld Secure and passes the answer back.
  It reads only. It keeps nothing and writes no file.
.PARAMETER Url
  The MCP address, such as https://server.example:5529/mcp. Or set BWS_URL.
.PARAMETER Key
  Your key. Or set BWS_KEY. Setting BWS_KEY in the settings of the AI tool keeps the key out of the command line.
.EXAMPLE
  powershell -NoProfile -ExecutionPolicy Bypass -File mcp-bridge.ps1 -Url https://server.example:5529/mcp
#>
param([string]$Url = $env:BWS_URL, [string]$Key = $env:BWS_KEY)
$ErrorActionPreference = 'Stop'
if (-not $Url -or -not $Key) { [Console]::Error.WriteLine('Bworld Secure bridge: set BWS_URL to the MCP address and BWS_KEY to your key.'); exit 2 }
if ($Url -notmatch '^https?://') { [Console]::Error.WriteLine('Bworld Secure bridge: BWS_URL must start with https:// or http://.'); exit 2 }
if ($Url -notmatch '^https://' -and $Url -notmatch '^http://(127\.0\.0\.1|localhost)[:/]') { [Console]::Error.WriteLine('Bworld Secure bridge: use an https:// address for another computer. The key would travel unprotected.'); exit 2 }
try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch { }
[Net.ServicePointManager]::Expect100Continue = $false

$utf8 = New-Object Text.UTF8Encoding $false
$in = New-Object IO.StreamReader([Console]::OpenStandardInput(), $utf8)
$out = New-Object IO.StreamWriter([Console]::OpenStandardOutput(), $utf8)
$out.NewLine = "`n"; $out.AutoFlush = $true

function Get-ErrorLine([string]$Line, [string]$Message) {
    # A message with no id is a notice. It gets no answer.
    if ($Line -notmatch '"id"\s*:\s*("(?:[^"\\]|\\.)*"|-?\d+)') { return $null }
    $id = $Matches[1]
    $text = $Message.Replace('\', '\\').Replace('"', '\"') -replace '[\x00-\x1f]', ' '
    return '{"jsonrpc":"2.0","id":' + $id + ',"error":{"code":-32000,"message":"' + $text + '"}}'
}

while ($null -ne ($line = $in.ReadLine())) {
    if (-not $line.Trim()) { continue }
    $answer = $null
    try {
        $req = [Net.HttpWebRequest]::Create($Url)
        $req.Method = 'POST'; $req.ContentType = 'application/json'; $req.Accept = 'application/json, text/event-stream'
        $req.Headers['Authorization'] = "Bearer $Key"
        $req.UserAgent = 'bworld-secure-mcp-bridge'
        $req.Timeout = 120000; $req.AllowAutoRedirect = $false
        $bytes = $utf8.GetBytes($line)
        $req.ContentLength = $bytes.Length
        $s = $req.GetRequestStream(); $s.Write($bytes, 0, $bytes.Length); $s.Close()
        $res = $req.GetResponse()
        try {
            $sr = New-Object IO.StreamReader($res.GetResponseStream(), $utf8)
            $body = $sr.ReadToEnd(); $sr.Close()
        } finally { $res.Close() }
        if ($body.Trim()) { $answer = ($body -replace '[\r\n]+', ' ').Trim() }
    } catch [Net.WebException] {
        $why = $_.Exception.Message
        $r = $_.Exception.Response
        if ($r) {
            $code = [int]$r.StatusCode
            $why = switch ($code) {
                401 { 'Bworld Secure did not accept the key. Ask the administrator for a new key.' }
                403 { 'Bworld Secure refused this computer or this key.' }
                429 { 'Too many requests to Bworld Secure. Wait a minute.' }
                default { "Bworld Secure answered with error $code." }
            }
            $r.Close()
        } else { $why = "Bworld Secure could not be reached at $Url : $why" }
        $answer = Get-ErrorLine $line $why
    } catch {
        $answer = Get-ErrorLine $line "The bridge failed: $($_.Exception.Message)"
    }
    if ($answer) { $out.WriteLine($answer) }
}
