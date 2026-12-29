# Intune inventory through Microsoft Graph (app-only sign-in).
# App permissions needed (admin consent): DeviceManagementManagedDevices.Read.All, DeviceManagementApps.Read.All

Add-Type -AssemblyName Microsoft.VisualBasic

function Get-VdGraphHosts([string]$Cloud) {
    switch ($Cloud) {
        'USGovGCC' { return @{ login = 'https://login.microsoftonline.com'; graph = 'https://graph.microsoft.com'; defender = 'https://api-gcc.securitycenter.microsoft.us' } }
        'USGov'    { return @{ login = 'https://login.microsoftonline.us'; graph = 'https://graph.microsoft.us'; defender = 'https://api-gov.securitycenter.microsoft.us' } }
        'USGovDoD' { return @{ login = 'https://login.microsoftonline.us'; graph = 'https://dod-graph.microsoft.us'; defender = 'https://api-gov.securitycenter.microsoft.us' } }
        default    { return @{ login = 'https://login.microsoftonline.com'; graph = 'https://graph.microsoft.com'; defender = 'https://api.securitycenter.microsoft.com' } }
    }
}
function ConvertTo-VdBase64Url([byte[]]$Bytes) { return [Convert]::ToBase64String($Bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_') }

function Get-VdCertificate([string]$Thumbprint) {
    $t = ($Thumbprint -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
    foreach ($store in 'Cert:\LocalMachine\My', 'Cert:\CurrentUser\My') {
        $c = Get-Item "$store\$t" -ErrorAction SilentlyContinue
        if ($c) { return $c }
    }
    throw "Certificate $t was not found in the LocalMachine or CurrentUser personal store."
}

# Certificates on this server that could sign in to the Azure app: those with a private key in the two personal stores.
# Read-only. It lists them and never opens a private key.
function Get-VdCertList {
    $out = New-Object System.Collections.ArrayList
    $seen = @{}
    foreach ($s in @(@('Cert:\LocalMachine\My', 'This computer'), @('Cert:\CurrentUser\My', 'Your account'))) {
        foreach ($c in @(Get-ChildItem -Path $s[0] -ErrorAction SilentlyContinue)) {
            if (-not $c.HasPrivateKey -or $seen.ContainsKey($c.Thumbprint)) { continue }
            $seen[$c.Thumbprint] = 1
            $bits = 0
            try { $bits = [int]$c.PublicKey.Key.KeySize } catch { $bits = 0 }
            [void]$out.Add(@{
                subject = [string]$c.Subject; thumbprint = [string]$c.Thumbprint; store = $s[1]
                expires = $c.NotAfter.ToString('yyyy-MM-dd'); expired = ($c.NotAfter -lt (Get-Date)); notYet = ($c.NotBefore -gt (Get-Date))
                rsa = ([string]$c.PublicKey.Oid.FriendlyName -eq 'RSA'); bits = $bits
            })
        }
    }
    return , @($out | Sort-Object { $_.expires } -Descending)
}

# What to do about a failed sign-in or a failed read, in plain words. Empty when the message is not a known one.
function Get-VdSignInHint([string]$Message) {
    $rules = @(
        @('AADSTS700016', 'Microsoft does not know this application in this tenant. Check the Application (client) ID and the Tenant ID. Both are on the Overview page of the app registration. Check the Cloud too.'),
        @('AADSTS90002|AADSTS900023|AADSTS900021', 'Microsoft does not know this tenant. Check the Tenant ID and the Cloud.'),
        @('AADSTS700027\b|AADSTS700021\b', 'The app registration does not hold this certificate. Ask the security team to upload the .cer file of the certificate under Certificates & secrets. The thumbprint there must be the same as in Settings.'),
        @('AADSTS7000215', 'The client secret is wrong. Paste the secret Value, not the Secret ID.'),
        @('AADSTS7000222', 'The client secret has expired. Ask the security team for a new one.'),
        @('AADSTS700024', 'Check the clock of this server. Sign-in fails when the time is more than a few minutes wrong.'),
        @('AADSTS53003|AADSTS53000', 'A Conditional Access policy blocked the sign-in. Ask the security team to allow this app from this server.'),
        @('AADSTS500011', 'The tenant does not have that Microsoft service, or the Cloud is wrong. For Defender, the tenant needs Defender for Endpoint.'),
        @('was not found in the LocalMachine', 'The certificate is not on this server. Select "Find certificates on this server" and pick it.'),
        @('no usable private key|Keyset does not exist|Access is denied|Access denied', 'This Windows account cannot read the private key of the certificate. Open certlm.msc, right-click the certificate, select All Tasks, then Manage Private Keys, and give this account Read.'),
        @('HTTP 403|HTTP 401|Forbidden|Unauthorized', 'The sign-in worked, but a permission is missing. Ask the security team to add the permissions listed on the Help tab and to select "Grant admin consent". Wait a few minutes, then test again.'),
        @('Network error|could not be resolved|Unable to connect|timed out', 'This server could not reach Microsoft. Check the proxy in Settings > General, and the firewall hosts listed on the Help tab.')
    )
    foreach ($r in $rules) { if ($Message -match $r[0]) { return $r[1] } }
    return ''
}
function Add-VdSignInHint([string]$Message) {
    $hint = Get-VdSignInHint $Message
    if ($hint) { return "$Message`n`nWhat to do: $hint" }
    return $Message
}

function Get-VdGraphToken($Cfg, [string]$Api = 'graph') {
    $i = $Cfg.Azure
    if (-not $i.TenantId -or -not $i.ClientId) { throw 'Enter the tenant ID and app (client) ID under Azure app in Settings.' }
    $h = Get-VdGraphHosts $i.Cloud
    $tokenUrl = "$($h.login)/$($i.TenantId)/oauth2/v2.0/token"
    $resource = $h[$Api]
    $form = @{ client_id = [string]$i.ClientId; scope = "$resource/.default"; grant_type = 'client_credentials' }
    if ($i.AuthMode -eq 'Certificate') {
        if (-not $i.CertThumbprint) { throw 'Enter the certificate thumbprint in Settings.' }
        $cert = Get-VdCertificate $i.CertThumbprint
        $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
        $head = ConvertTo-VdJson @{ alg = 'RS256'; typ = 'JWT'; x5t = (ConvertTo-VdBase64Url $cert.GetCertHash()) }
        $body = ConvertTo-VdJson @{ aud = $tokenUrl; iss = [string]$i.ClientId; sub = [string]$i.ClientId; jti = [guid]::NewGuid().ToString(); nbf = $now; exp = $now + 600 }
        $unsigned = (ConvertTo-VdBase64Url ([Text.Encoding]::UTF8.GetBytes($head))) + '.' + (ConvertTo-VdBase64Url ([Text.Encoding]::UTF8.GetBytes($body)))
        $rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($cert)
        if (-not $rsa) { throw 'The certificate has no usable private key for this account.' }
        $sig = $rsa.SignData([Text.Encoding]::UTF8.GetBytes($unsigned), [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
        $form.client_assertion_type = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer'
        $form.client_assertion = $unsigned + '.' + (ConvertTo-VdBase64Url $sig)
    } else {
        $secret = Get-VdSecret $Cfg 'Azure' 'ClientSecret'
        if (-not $secret) { throw 'Enter the client secret under Azure app in Settings.' }
        $form.client_secret = $secret
    }
    $pairs = $form.Keys | ForEach-Object { [Uri]::EscapeDataString($_) + '=' + [Uri]::EscapeDataString([string]$form[$_]) }
    $r = Invoke-VdRequest -Uri $tokenUrl -Method POST -Body ($pairs -join '&') -ContentType 'application/x-www-form-urlencoded' -Retries 2
    return @{ token = (ConvertFrom-VdJson $r.Content)['access_token']; graph = $resource; base = $resource }
}

function Invoke-VdGraphPaged($Auth, [string]$Path) {
    $uri = if ($Path.StartsWith('http')) { $Path } else { "$($Auth.graph)$Path" }
    $items = New-Object System.Collections.ArrayList
    while ($uri) {
        $j = Invoke-VdJson -Uri $uri -Headers @{ Authorization = "Bearer $($Auth.token)" }
        foreach ($v in $j['value']) { [void]$items.Add($v) }
        $uri = $j['@odata.nextLink']
    }
    return , $items
}

function Test-VdIntune($Cfg) {
    $a = Get-VdGraphToken $Cfg
    $j = Invoke-VdJson -Uri "$($a.graph)/v1.0/deviceManagement/managedDevices?`$top=1&`$select=id" -Headers @{ Authorization = "Bearer $($a.token)" }
    $n = if ($j['@odata.count']) { $j['@odata.count'] } else { @($j['value']).Count }
    $msg = "Signed in to Microsoft Graph. Managed device read works ($n returned on the test page)."
    if ($Cfg.Intune.IncludeUpdateRings) {
        try {
            $all = Invoke-VdGraphPaged $a '/v1.0/deviceManagement/deviceConfigurations'
            $nr = @($all | Where-Object { [string]$_['@odata.type'] -eq '#microsoft.graph.windowsUpdateForBusinessConfiguration' }).Count
            $msg += " Update rings: $nr found."
        } catch { throw "Signed in, but update rings could not be read. The app needs DeviceManagementConfiguration.Read.All: $($_.Exception.Message)" }
    }
    return $msg
}

# Reads the Windows update rings and the devices each ring reports on. Read-only (GET).
# Sets d.ring (ring names) and d.ringState ('error' when a ring reports an error or a conflict) and $Src.rings.
function Add-VdIntuneRings($Auth, $Src) {
    Write-VdLog 'Intune: reading update rings'
    $all = Invoke-VdGraphPaged $Auth '/v1.0/deviceManagement/deviceConfigurations'
    $rings = @($all | Where-Object { [string]$_['@odata.type'] -eq '#microsoft.graph.windowsUpdateForBusinessConfiguration' })
    $byName = @{}
    foreach ($d in $Src.devices) { if ($d.platform -eq 'Windows' -and $d.name) { $byName[$d.name.ToLowerInvariant()] = $d } }
    $out = New-Object System.Collections.ArrayList
    foreach ($r in $rings) {
        $rn = [string]$r['displayName']; $n = 0
        $rows = Invoke-VdGraphPaged $Auth "/v1.0/deviceManagement/deviceConfigurations/$($r['id'])/deviceStatuses?`$top=999"
        foreach ($st in $rows) {
            $state = [string]$st['status']
            if ($state -eq 'notApplicable') { continue }
            $d = $byName[([string]$st['deviceDisplayName']).ToLowerInvariant()]
            if (-not $d) { continue }
            if (-not $d.ringList) { $d.ringList = New-Object System.Collections.ArrayList }
            if ($d.ringList -notcontains $rn) { [void]$d.ringList.Add($rn); $n++ }
            if ($state -in 'error', 'conflict') { $d.ringState = 'error' }
        }
        [void]$out.Add((New-VdRingInfo $rn $r['qualityUpdatesDeferralPeriodInDays'] $r['deadlineForQualityUpdatesInDays'] $r['qualityUpdatesPaused'] $n))
    }
    foreach ($d in $Src.devices) { if ($d.ringList) { $d.ring = (@($d.ringList | Sort-Object) -join ', '); $d.Remove('ringList') } }
    $Src.rings = $out.ToArray()
    Write-VdLog "Intune: $($rings.Count) update rings"
}
function New-VdRingInfo([string]$Name, $Defer, $Deadline, $Paused, [int]$Devices) {
    return @{ n = $Name; defer = $(if ($null -ne $Defer) { [int]$Defer } else { $null }); deadline = $(if ($null -ne $Deadline) { [int]$Deadline } else { $null }); paused = [bool]$Paused; devices = $Devices }
}

function ConvertTo-VdPlatform([string]$Os) {
    switch -Regex ($Os) {
        '^Windows' { return 'Windows' }
        '^iPadOS' { return 'iPadOS' }
        '^iOS' { return 'iOS' }
        '^mac' { return 'macOS' }
        '^Android' { return 'Android' }
        '^Linux' { return 'Linux' }
        default { return $(if ($Os) { $Os } else { 'Other' }) }
    }
}

function Get-VdIntuneInventory($Cfg) {
    $auth = Get-VdGraphToken $Cfg
    Write-VdLog 'Intune: reading managed devices'
    $sel = 'id,deviceName,operatingSystem,osVersion,serialNumber,azureADDeviceId,lastSyncDateTime,complianceState,userPrincipalName,managementAgent,model,manufacturer,freeStorageSpaceInBytes,totalStorageSpaceInBytes'
    $raw = Invoke-VdGraphPaged $auth "/v1.0/deviceManagement/managedDevices?`$select=$sel&`$top=999"
    $devices = New-Object System.Collections.ArrayList
    foreach ($m in $raw) {
        $os = [string]$m['operatingSystem']
        $ver = [string]$m['osVersion']
        [void]$devices.Add(@{
            id = "intune:$($m['id'])"; name = [string]$m['deviceName']; osName = $os; build = $ver
            platform = (ConvertTo-VdPlatform $os); isServer = ($os -match 'Server'); user = [string]$m['userPrincipalName']
            serial = [string]$m['serialNumber']; lastSeen = [string]$m['lastSyncDateTime']; model = [string]$m['model']
            compliance = [string]$m['complianceState']; mgmt = [string]$m['managementAgent']; aadId = [string]$m['azureADDeviceId']
        })
        # Free space, for Windows: a full disk stops an update. Intune reports it for the system drive.
        $tot = 0.0; $free = 0.0
        if ($os -match 'Windows' -and [double]::TryParse([string]$m['totalStorageSpaceInBytes'], [ref]$tot) -and $tot -gt 0 -and [double]::TryParse([string]$m['freeStorageSpaceInBytes'], [ref]$free)) {
            $devices[$devices.Count - 1].ub = @{ fd = [Math]::Round($free / 1GB, 1); sz = [Math]::Round($tot / 1GB) }
        }
    }
    Write-VdLog "Intune: $($devices.Count) managed devices"
    $src = @{ kind = 'intune'; name = 'Intune'; devices = $devices.ToArray(); warnings = (New-Object System.Collections.ArrayList); distinctApps = @(); csv = $null }

    # Department and office come from the device's user in Entra ID (needs User.Read.All).
    if ($Cfg.Intune.IncludeUserDetails) {
        try {
            Write-VdLog 'Intune: reading user department and office'
            $users = @{}
            foreach ($u in (Invoke-VdGraphPaged $auth "/v1.0/users?`$select=userPrincipalName,displayName,jobTitle,department,officeLocation&`$top=999")) {
                $users[([string]$u['userPrincipalName']).ToLowerInvariant()] = $u
            }
            foreach ($d in $src.devices) {
                $u = if ($d.user) { $users[$d.user.ToLowerInvariant()] } else { $null }
                if ($u) { $d.dept = [string]$u['department']; $d.site = [string]$u['officeLocation']; $d.owner = [string]$u['displayName']; $d.title = [string]$u['jobTitle'] }
            }
        } catch { [void]$src.warnings.Add("Could not read user department and office (needs User.Read.All): $($_.Exception.Message)") }
    }
    # Update rings: which ring each Windows device is in, and the ring's deferral and deadline.
    if ($Cfg.Intune.IncludeUpdateRings) {
        try { Add-VdIntuneRings $auth $src }
        catch { [void]$src.warnings.Add("Could not read Intune update rings (needs DeviceManagementConfiguration.Read.All): $($_.Exception.Message)") }
    }
    if ($Cfg.Intune.IncludeApps) {
        try {
            $src.csv = Get-VdIntuneAppCsv $auth
        } catch {
            Write-VdLog "Intune app report export failed, trying detected apps: $($_.Exception.Message)" 'WARN'
            try { $src.csv = Get-VdIntuneDetectedAppsCsv $auth } catch { [void]$src.warnings.Add("Could not read Intune apps: $($_.Exception.Message)") }
        }
        if ($src.csv) {
            Write-VdLog "Intune: reading the app inventory ($([Math]::Round((Get-Item -LiteralPath $src.csv).Length / 1MB, 1)) MB)"
            $list = $null
            if (Initialize-VdAppCsv) {
                try { $src.appIndex = New-Object BworldSecure.AppCsv($src.csv); $list = $src.appIndex.Distinct; Write-VdLog "Intune: $($src.appIndex.Rows) app records" }
                catch { $src.appIndex = $null; $list = $null; Write-VdLog "Intune: the fast reader stopped, using the slow one: $($_.Exception.Message)" 'WARN' }
            } else { Write-VdLog 'Intune: slow reader (this server does not allow the fast one)' }
            if ($null -eq $list) {
                $seen = @{}
                $list = New-Object System.Collections.ArrayList
                Read-VdAppCsv $src.csv { param($dev, $n, $v, $p) $k = "$n|$v"; $e = $seen[$k]; if ($null -eq $e) { $e = @{ n = $n; v = $v; p = $p; c = 0 }; $seen[$k] = $e; [void]$list.Add($e) }; $e.c++ }
            }
            $src.distinctApps = $list
            Write-VdLog "Intune: $($list.Count) distinct name and version pairs"
        }
    }
    return $src
}

# ---------------------------------------------------------------- fast app inventory reader
# The Intune app inventory has one row per app per device: often more than a million rows.
# This small C# helper reads the file once and keeps a compact index, so the run does not read it twice row by row.
# It only reads that one CSV file. Where Add-Type is blocked, the PowerShell reader below is used and the result is the same.
$script:VdAppCsvSource = @'
using System;
using System.Collections;
using System.Collections.Generic;
using System.IO;
using System.Text;
namespace BworldSecure {
    public sealed class AppCsv {
        public readonly ArrayList Distinct = new ArrayList();
        public long Rows;
        readonly List<List<int>> pairDevices = new List<List<int>>();
        readonly List<string> deviceIds = new List<string>();

        // Reads one CSV record. Fields may be quoted, and a quoted field may hold commas, doubled quotes and line breaks.
        // Spaces around a value are removed, as the PowerShell reader does.
        static bool ReadRecord(TextReader r, List<string> fields, StringBuilder sb) {
            fields.Clear(); sb.Length = 0;
            int c = r.Read();
            if (c < 0) return false;
            bool quoted = false, wasQuoted = false;
            while (true) {
                if (quoted) {
                    if (c < 0) { fields.Add(sb.ToString().Trim()); return true; }
                    if (c == '"') { if (r.Peek() == '"') { sb.Append('"'); r.Read(); } else quoted = false; }
                    else sb.Append((char)c);
                } else {
                    if (c < 0 || c == '\n' || c == '\r') {
                        if (c == '\r' && r.Peek() == '\n') r.Read();
                        fields.Add(sb.ToString().Trim());
                        return true;
                    }
                    if (c == ',') { fields.Add(sb.ToString().Trim()); sb.Length = 0; wasQuoted = false; }
                    else if (c == '"' && sb.ToString().Trim().Length == 0) { sb.Length = 0; quoted = true; wasQuoted = true; }
                    else if (!wasQuoted) sb.Append((char)c);
                }
                c = r.Read();
            }
        }
        static string At(List<string> f, int i) { return (i >= 0 && i < f.Count) ? f[i] : ""; }

        public AppCsv(string path) {
            var cmp = StringComparer.CurrentCultureIgnoreCase;
            var pairs = new Dictionary<string, int>(cmp);
            var devs = new Dictionary<string, int>(StringComparer.Ordinal);
            var f = new List<string>(); var sb = new StringBuilder();
            using (var r = new StreamReader(path, Encoding.UTF8, true, 1 << 16)) {
                if (!ReadRecord(r, f, sb)) throw new InvalidDataException("The app CSV is empty.");
                int iDev = -1, iName = -1, iVer = -1, iShort = -1, iPub = -1;
                for (int i = 0; i < f.Count; i++) {
                    string h = f[i].Trim().ToLowerInvariant();
                    if (h == "deviceid") iDev = i; else if (h == "applicationname") iName = i; else if (h == "applicationversion") iVer = i;
                    else if (h == "applicationshortversion") iShort = i; else if (h == "applicationpublisher") iPub = i;
                }
                if (iVer < 0) iVer = iShort;
                if (iDev < 0 || iName < 0) throw new InvalidDataException("The app CSV has unexpected columns: " + string.Join(", ", f.ToArray()));
                while (ReadRecord(r, f, sb)) {
                    if (f.Count == 1 && f[0].Length == 0) continue;
                    string name = At(f, iName);
                    if (name.Length == 0) continue;
                    Rows++;
                    string ver = At(f, iVer), dev = At(f, iDev);
                    string key = name + "|" + ver;
                    int pi;
                    if (!pairs.TryGetValue(key, out pi)) {
                        pi = Distinct.Count; pairs[key] = pi;
                        var e = new Hashtable(cmp); e["n"] = name; e["v"] = ver; e["p"] = At(f, iPub); e["c"] = 0;
                        Distinct.Add(e); pairDevices.Add(new List<int>());
                    }
                    var entry = (Hashtable)Distinct[pi];
                    entry["c"] = (int)entry["c"] + 1;
                    int di;
                    if (!devs.TryGetValue(dev, out di)) { di = deviceIds.Count; devs[dev] = di; deviceIds.Add(dev); }
                    pairDevices[pi].Add(di);
                }
            }
        }

        // Rows of (device id, app name, version) for the app names asked for.
        public ArrayList Installs(IEnumerable names) {
            var want = new HashSet<string>(StringComparer.CurrentCultureIgnoreCase);
            foreach (object n in names) if (n != null) want.Add(n.ToString());
            var outRows = new ArrayList();
            for (int i = 0; i < Distinct.Count; i++) {
                var e = (Hashtable)Distinct[i];
                string name = (string)e["n"];
                if (!want.Contains(name)) continue;
                string ver = (string)e["v"];
                foreach (int di in pairDevices[i]) outRows.Add(new object[] { "intune:" + deviceIds[di], name, ver });
            }
            return outRows;
        }
    }
}
'@
function Initialize-VdAppCsv {
    try {
        if (-not ('BworldSecure.AppCsv' -as [type])) { Add-Type -TypeDefinition $script:VdAppCsvSource -Language CSharp -ErrorAction Stop }
        return $true
    } catch { return $false }
}

# Intune report export "AppInvRawData": one CSV row per app per device.
function Get-VdIntuneAppCsv($Auth) {
    $h = @{ Authorization = "Bearer $($Auth.token)" }
    Write-VdLog 'Intune: requesting app inventory export'
    $job = Invoke-VdJson -Uri "$($Auth.graph)/beta/deviceManagement/reports/exportJobs" -Method POST -Headers $h -Body @{ reportName = 'AppInvRawData'; format = 'csv'; localizationType = 'ReplaceLocalizableValues' }
    $id = $job['id']
    $deadline = (Get-Date).AddMinutes(20)
    while ($true) {
        Start-Sleep -Seconds 5
        $job = Invoke-VdJson -Uri "$($Auth.graph)/beta/deviceManagement/reports/exportJobs('$id')" -Headers @{ Authorization = "Bearer $($Auth.token)" }
        if ($job['status'] -eq 'completed') { break }
        if ($job['status'] -eq 'failed') { throw 'Intune reported the export job as failed.' }
        if ((Get-Date) -gt $deadline) { throw 'The Intune export job did not finish within 20 minutes.' }
    }
    Write-VdLog 'Intune: downloading the app inventory'
    $zip = Join-Path $script:VdCache 'intune-apps.zip'
    $dir = Join-Path $script:VdCache 'intune-apps'
    Invoke-VdRequest -Uri $job['url'] -OutFile $zip | Out-Null
    if (Test-Path $dir) { Remove-Item $dir -Recurse -Force }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [IO.Compression.ZipFile]::ExtractToDirectory($zip, $dir)
    $csv = Get-ChildItem $dir -Filter *.csv | Select-Object -First 1
    if (-not $csv) { throw 'The Intune export contained no CSV file.' }
    return $csv.FullName
}

# Fallback: walk detectedApps and their devices, and write the same CSV columns.
function Get-VdIntuneDetectedAppsCsv($Auth) {
    $apps = Invoke-VdGraphPaged $Auth '/v1.0/deviceManagement/detectedApps?$top=999'
    $path = Join-Path $script:VdCache 'intune-detectedapps.csv'
    $sw = New-Object IO.StreamWriter($path, $false, (New-Object Text.UTF8Encoding($false)))
    try {
        $sw.WriteLine('DeviceId,ApplicationName,ApplicationVersion,ApplicationPublisher')
        $q = { param($s) '"' + ([string]$s).Replace('"', '""') + '"' }
        $i = 0
        foreach ($a in $apps) {
            $i++
            if ($i % 200 -eq 0) { Write-VdLog "Intune: detected apps $i of $($apps.Count)" }
            $devs = Invoke-VdGraphPaged $Auth "/v1.0/deviceManagement/detectedApps/$($a['id'])/managedDevices?`$select=id"
            foreach ($d in $devs) { $sw.WriteLine((& $q $d['id']) + ',' + (& $q $a['displayName']) + ',' + (& $q $a['version']) + ',' + (& $q $a['publisher'])) }
        }
    } finally { $sw.Close() }
    return $path
}

# Streams the app CSV and calls $OnRow with (deviceId, name, version, publisher).
function Read-VdAppCsv([string]$Path, [scriptblock]$OnRow) {
    $p = New-Object Microsoft.VisualBasic.FileIO.TextFieldParser($Path, [Text.Encoding]::UTF8)
    try {
        $p.TextFieldType = 'Delimited'; $p.SetDelimiters(','); $p.HasFieldsEnclosedInQuotes = $true
        $head = $p.ReadFields()
        $ix = @{}
        for ($i = 0; $i -lt $head.Count; $i++) { $ix[$head[$i].Trim().ToLowerInvariant()] = $i }
        $iDev = $ix['deviceid']; $iName = $ix['applicationname']; $iPub = $ix['applicationpublisher']
        $iVer = if ($null -ne $ix['applicationversion']) { $ix['applicationversion'] } else { $ix['applicationshortversion'] }
        if ($null -eq $iDev -or $null -eq $iName) { throw "The app CSV has unexpected columns: $($head -join ', ')" }
        while (-not $p.EndOfData) {
            $f = $p.ReadFields()
            if (-not $f[$iName]) { continue }
            $ver = if ($null -ne $iVer) { $f[$iVer] } else { '' }
            $pub = if ($null -ne $iPub) { $f[$iPub] } else { '' }
            & $OnRow ("intune:" + $f[$iDev]) $f[$iName] $ver $pub
        }
    } finally { $p.Close() }
}

function Get-VdIntuneInstalls($Src, [hashtable]$NameSet) {
    $out = New-Object System.Collections.ArrayList
    if (-not $Src.csv) { return $out }
    if ($Src.appIndex) { return , $Src.appIndex.Installs($NameSet.Keys) }
    Read-VdAppCsv $Src.csv { param($dev, $n, $v, $p) if ($NameSet.ContainsKey($n)) { [void]$out.Add(@($dev, $n, $v)) } }
    return $out
}
