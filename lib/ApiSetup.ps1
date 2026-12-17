<#
.SYNOPSIS
  One-time setup of the Bworld Secure API address on the network. Needs administrator rights.
  Started by the "Set up the network address" button in Settings. It does four things:
    1. Uses the certificate you named, or makes a self-signed one for this server.
    2. Lets the Bworld Secure account listen on https://+:<port>/ .
    3. Ties the certificate to that port.
    4. Opens that one port in Windows Firewall for inbound TCP.
  It changes nothing else. Run it again after you change the port or the certificate.
#>
param([Parameter(Mandatory = $true)][int]$Port, [string]$Thumb, [Parameter(Mandatory = $true)][string]$User, [Parameter(Mandatory = $true)][string]$Result, [string]$CerPath)
$ErrorActionPreference = 'Stop'
function Write-Result($Obj) { [IO.File]::WriteAllText($Result, ($Obj | ConvertTo-Json -Compress), (New-Object Text.UTF8Encoding($false))) }
try {
    if ($Port -lt 1024 -or $Port -gt 65535) { throw 'The port must be between 1024 and 65535.' }
    $made = $false
    $Thumb = ([string]$Thumb -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
    if ($Thumb) {
        $cert = Get-Item -LiteralPath "Cert:\LocalMachine\My\$Thumb" -ErrorAction SilentlyContinue
        if (-not $cert) { throw "No certificate with thumbprint $Thumb is in the computer's Personal store (Local Machine)." }
        if (-not $cert.HasPrivateKey) { throw 'That certificate has no private key on this computer.' }
        if ($cert.NotAfter -lt (Get-Date)) { throw "That certificate ended on $($cert.NotAfter.ToString('yyyy-MM-dd'))." }
    } else {
        $fqdn = $env:COMPUTERNAME
        try { $fqdn = [Net.Dns]::GetHostEntry('').HostName } catch { }
        $names = @($fqdn, $env:COMPUTERNAME) | Select-Object -Unique
        $cert = New-SelfSignedCertificate -DnsName $names -CertStoreLocation 'Cert:\LocalMachine\My' -FriendlyName 'Bworld Secure API' -NotAfter (Get-Date).AddYears(2)
        $Thumb = $cert.Thumbprint; $made = $true
    }
    $url = "https://+:$Port/"
    & netsh http delete urlacl "url=$url" | Out-Null
    $o = & netsh http add urlacl "url=$url" "user=$User"
    if ($LASTEXITCODE -ne 0) { throw "netsh could not reserve $url for $User : $($o -join ' ')" }
    & netsh http delete sslcert "ipport=0.0.0.0:$Port" | Out-Null
    $o = & netsh http add sslcert "ipport=0.0.0.0:$Port" "certhash=$Thumb" 'appid={6f0b7a4e-2c1d-4e8b-9a53-b7d1c0e5a215}'
    if ($LASTEXITCODE -ne 0) { throw "netsh could not tie the certificate to port $Port : $($o -join ' ')" }
    & netsh advfirewall firewall delete rule 'name=Bworld Secure API' | Out-Null
    $o = & netsh advfirewall firewall add rule 'name=Bworld Secure API' dir=in action=allow protocol=TCP "localport=$Port"
    if ($LASTEXITCODE -ne 0) { throw "netsh could not open port $Port in Windows Firewall: $($o -join ' ')" }
    if ($CerPath) { try { [IO.File]::WriteAllBytes($CerPath, $cert.Export([Security.Cryptography.X509Certificates.X509ContentType]::Cert)) } catch { } }
    $msg = "The network address is ready on port $Port. Windows Firewall lets that port in."
    if ($made) { $msg += ' A self-signed certificate was made for this server. Other computers must trust it: download it on the API tab and add it to their trusted root certificates, or use a certificate from your own certificate authority.' }
    Write-Result @{ ok = $true; thumb = $Thumb; made = $made; message = $msg }
} catch {
    Write-Result @{ ok = $false; error = $_.Exception.Message }
    exit 1
}
