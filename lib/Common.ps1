# Shared helpers: paths, config, secrets, HTTP, JSON, logging, version compare.
# Dot-source this file. Windows PowerShell 5.1 compatible (no PS7 syntax).

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
Add-Type -AssemblyName System.Web.Extensions
Add-Type -AssemblyName System.Security

$script:VdRoot    = Split-Path -Parent $PSScriptRoot
$script:VdData    = Join-Path $script:VdRoot 'data'
$script:VdCache   = Join-Path $script:VdData 'cache'
$script:VdLogs    = Join-Path $script:VdData 'logs'
$script:VdConfigPath = Join-Path $script:VdRoot 'config.json'
foreach ($d in $script:VdData, $script:VdCache, $script:VdLogs) { if (-not (Test-Path $d)) { New-Item -ItemType Directory -Force $d | Out-Null } }

$script:VdSecretKeys = @('General.NvdApiKey', 'Sccm.SqlPassword', 'Azure.ClientSecret', 'Update.GitHubToken', 'Email.SmtpPassword', 'Ai.ApiKey')

# Shown in Settings so you can tell which version is running. Raise it with each release.
$script:VdVersion = '1.40.2'

# ---------------------------------------------------------------- retired products
# Products that the vendor retired. No newer version exists, so the fix is to remove them.
# Keep this list the same as RETIRED in web\app.js. A unit test compares the two.
$script:VdRetired = @(
    @{ id = 'teams-classic'; re = 'teams classic|classic teams|teams \(classic\)|teams machine-wide installer'; why = 'Microsoft retired classic Teams. It stopped working on 2025-07-01. The new Microsoft Teams replaces it.' }
    @{ id = 'flash'; re = 'flash player'; why = 'Adobe ended Flash Player on 2020-12-31. Nothing replaces it.' }
    @{ id = 'shockwave'; re = 'shockwave player'; why = 'Adobe ended Shockwave Player on 2019-04-09. Nothing replaces it.' }
    @{ id = 'silverlight'; re = 'silverlight'; why = 'Microsoft ended Silverlight on 2021-10-12. Nothing replaces it.' }
    @{ id = 'quicktime'; re = 'quicktime'; why = 'Apple ended QuickTime for Windows in 2016. Nothing replaces it.' }
    @{ id = 'skype'; re = '^(?!.*business).*\bskype\b'; why = 'Microsoft retired Skype on 2025-05-05. Microsoft Teams replaces it.' }
)
function Get-VdRetired([string]$Prod) {
    if (-not $Prod) { return $null }
    foreach ($r in $script:VdRetired) { if ($Prod -match "(?i)$($r.re)") { return $r } }
    return $null
}
# The name of the action for one product: Remove for a retired product, Update for the rest.
function Get-VdProductAction([string]$Prod) {
    if (Get-VdRetired $Prod) { return "Remove $Prod" }
    return "Update $Prod"
}
# What to do for one group of a run.
function Get-VdFixText($Group) {
    if ([string]$Group['k'] -ne 'os') {
        $r = Get-VdRetired ([string]$Group['prod'])
        if ($r) { return "Remove it. $($r.why)" }
    }
    if ($Group['fix']) { return [string]$Group['fix'] }
    return 'Update the affected software'
}

# ---------------------------------------------------------------- JSON
function New-VdSerializer {
    $s = New-Object System.Web.Script.Serialization.JavaScriptSerializer
    $s.MaxJsonLength = [int]::MaxValue
    $s.RecursionLimit = 256
    return $s
}
function ConvertFrom-VdJson([string]$Text) { return (New-VdSerializer).DeserializeObject($Text) }

# JavaScriptSerializer cannot write PowerShell-wrapped values, so writing uses this instead.
$script:VdSer = New-VdSerializer
$script:VdInv = [Globalization.CultureInfo]::InvariantCulture
function Add-VdJson([Text.StringBuilder]$Sb, $V) {
    if ($null -eq $V -or $V -is [DBNull]) { [void]$Sb.Append('null'); return }
    $t = $V.GetType()
    if ($t -eq [string] -or $t -eq [char] -or $t -eq [guid]) { [void]$Sb.Append($script:VdSer.Serialize([string]$V)); return }
    if ($t -eq [bool]) { [void]$Sb.Append($(if ($V) { 'true' } else { 'false' })); return }
    if ($t -eq [double] -or $t -eq [single]) {
        if ([double]::IsNaN($V) -or [double]::IsInfinity($V)) { [void]$Sb.Append('null') } else { [void]$Sb.Append(([double]$V).ToString('R', $script:VdInv)) }
        return
    }
    if ($t.IsPrimitive -or $t -eq [decimal]) { [void]$Sb.Append(([IFormattable]$V).ToString($null, $script:VdInv)); return }
    if ($t -eq [datetime]) { [void]$Sb.Append('"' + ([datetime]$V).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') + '"'); return }
    if ($V -is [System.Collections.IDictionary]) {
        [void]$Sb.Append('{'); $first = $true
        foreach ($k in $V.Keys) {
            if (-not $first) { [void]$Sb.Append(',') }; $first = $false
            [void]$Sb.Append($script:VdSer.Serialize([string]$k)); [void]$Sb.Append(':')
            Add-VdJson $Sb $V[$k]
        }
        [void]$Sb.Append('}'); return
    }
    if ($V -is [System.Management.Automation.PSCustomObject]) {
        [void]$Sb.Append('{'); $first = $true
        foreach ($p in $V.PSObject.Properties) {
            if (-not $first) { [void]$Sb.Append(',') }; $first = $false
            [void]$Sb.Append($script:VdSer.Serialize([string]$p.Name)); [void]$Sb.Append(':')
            Add-VdJson $Sb $p.Value
        }
        [void]$Sb.Append('}'); return
    }
    if ($V -is [System.Collections.IEnumerable]) {
        [void]$Sb.Append('['); $first = $true
        foreach ($x in $V) {
            if (-not $first) { [void]$Sb.Append(',') }; $first = $false
            Add-VdJson $Sb $x
        }
        [void]$Sb.Append(']'); return
    }
    [void]$Sb.Append($script:VdSer.Serialize([string]$V))
}
# A compiled writer for the large results file. It gives the same text as Add-VdJson, about 50 times faster.
# If this server does not allow compiling (for example Constrained Language Mode), the PowerShell writer is used.
$script:VdFastJson = $false
$script:VdFastJsonSource = @'
using System;
using System.Collections;
using System.Globalization;
using System.Management.Automation;
using System.Text;
namespace BworldSecure {
    public static class JsonWriter {
        static readonly CultureInfo Inv = CultureInfo.InvariantCulture;
        public static string Write(object value) { StringBuilder sb = new StringBuilder(1 << 20); Add(sb, value); return sb.ToString(); }
        static void Str(StringBuilder sb, string s) {
            sb.Append('"');
            foreach (char c in s) {
                switch (c) {
                    case '"': sb.Append("\\\""); break;
                    case '\\': sb.Append("\\\\"); break;
                    case '\b': sb.Append("\\b"); break;
                    case '\f': sb.Append("\\f"); break;
                    case '\n': sb.Append("\\n"); break;
                    case '\r': sb.Append("\\r"); break;
                    case '\t': sb.Append("\\t"); break;
                    default:
                        if (c < ' ' || c == '<' || c == '>' || c == '&' || c == '\'' || c == '\u0085' || c == '\u2028' || c == '\u2029') {
                            sb.Append("\\u").Append(((int)c).ToString("x4", Inv));
                        } else { sb.Append(c); }
                        break;
                }
            }
            sb.Append('"');
        }
        static void Add(StringBuilder sb, object v) {
            PSObject pso = v as PSObject;
            if (pso != null) {
                if (pso.BaseObject is PSCustomObject) {
                    sb.Append('{'); bool firstP = true;
                    foreach (PSPropertyInfo p in pso.Properties) {
                        if (!firstP) sb.Append(','); firstP = false;
                        Str(sb, p.Name); sb.Append(':'); Add(sb, p.Value);
                    }
                    sb.Append('}'); return;
                }
                v = pso.BaseObject;
            }
            if (v == null || v is DBNull) { sb.Append("null"); return; }
            string s = v as string;
            if (s != null) { Str(sb, s); return; }
            if (v is bool) { sb.Append((bool)v ? "true" : "false"); return; }
            if (v is int) { sb.Append(((int)v).ToString(Inv)); return; }
            if (v is char || v is Guid) { Str(sb, v.ToString()); return; }
            if (v is double || v is float) {
                double d = Convert.ToDouble(v, Inv);
                if (double.IsNaN(d) || double.IsInfinity(d)) sb.Append("null"); else sb.Append(d.ToString("R", Inv));
                return;
            }
            if (v is decimal || v.GetType().IsPrimitive) { sb.Append(((IFormattable)v).ToString(null, Inv)); return; }
            if (v is DateTime) { sb.Append('"').Append(((DateTime)v).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ", Inv)).Append('"'); return; }
            IDictionary dict = v as IDictionary;
            if (dict != null) {
                sb.Append('{'); bool first = true;
                foreach (DictionaryEntry e in dict) {
                    if (!first) sb.Append(','); first = false;
                    object k = e.Key; PSObject pk = k as PSObject; if (pk != null) k = pk.BaseObject;
                    Str(sb, Convert.ToString(k, Inv)); sb.Append(':'); Add(sb, e.Value);
                }
                sb.Append('}'); return;
            }
            IEnumerable en = v as IEnumerable;
            if (en != null) {
                sb.Append('['); bool first = true;
                foreach (object x in en) { if (!first) sb.Append(','); first = false; Add(sb, x); }
                sb.Append(']'); return;
            }
            Str(sb, v.ToString());
        }
    }
}
'@
function Initialize-VdFastJson {
    try {
        if (-not ('BworldSecure.JsonWriter' -as [type])) { Add-Type -TypeDefinition $script:VdFastJsonSource -Language CSharp -ErrorAction Stop }
        $script:VdFastJson = $true
    } catch { $script:VdFastJson = $false }
    return $script:VdFastJson
}
function ConvertTo-VdJson($Object) {
    if ($script:VdFastJson) { try { return [BworldSecure.JsonWriter]::Write($Object) } catch { $script:VdFastJson = $false } }
    $sb = New-Object Text.StringBuilder 65536
    Add-VdJson $sb $Object
    return $sb.ToString()
}
# Turns what ConvertFrom-VdJson returns back into plain hashtables and doubles, the types the rest of the code builds itself.
function ConvertTo-VdPlain($V) {
    if ($V -is [System.Collections.IDictionary]) {
        $h = @{}
        foreach ($k in $V.Keys) {
            $x = $V[$k]
            if ($null -eq $x -or $x -is [string] -or $x -is [int] -or $x -is [bool]) { $h[$k] = $x }
            elseif ($x -is [decimal]) { $h[$k] = [double]$x }
            else { $h[$k] = ConvertTo-VdPlain $x }
        }
        return $h
    }
    if ($V -is [decimal]) { return [double]$V }
    if ($V -is [array]) { $a = New-Object System.Collections.ArrayList; foreach ($x in $V) { [void]$a.Add((ConvertTo-VdPlain $x)) }; return , $a }
    return $V
}
function Read-VdJsonFile([string]$Path) {
    if (-not (Test-Path $Path)) { return $null }
    return ConvertFrom-VdJson ([IO.File]::ReadAllText($Path, [Text.Encoding]::UTF8))
}
function Write-VdTextFile([string]$Path, [string]$Text) {
    # Write to a temp file, then swap, so readers never see half a file.
    $tmp = "$Path.tmp"
    [IO.File]::WriteAllText($tmp, $Text, (New-Object Text.UTF8Encoding($false)))
    if (Test-Path $Path) { Remove-Item $Path -Force }
    Move-Item $tmp $Path -Force
}
function Write-VdJsonFile([string]$Path, $Object) { Write-VdTextFile $Path (ConvertTo-VdJson $Object) }

# ---------------------------------------------------------------- config
function Get-VdDefaultConfig {
    return @{
        Live = @{ Enabled = $false; MaxDevices = 500; Threads = 30; AnyName = $true; HealthSeconds = 30 }
        General = @{ ScheduleTime = '05:30'; ScheduleEvery = 24; StaleDays = 30; MsrcMonths = 3; NvdRecentDays = 30; NvdSeverities = 'CRITICAL,HIGH'; NvdApiKey = ''; CveOrgEnabled = $true; EolEnabled = $true; ProxyUrl = ''; HistoryDays = 365; DemoMode = $false; AppMappings = '' }
        Sccm     = @{ Enabled = $false; SqlServer = ''; Database = ''; SqlAuth = 'Windows'; SqlUser = ''; SqlPassword = ''; SoftwareSource = 'ARP'; UseUpdateCompliance = $true; Encrypt = $true; TrustServerCertificate = $false; CollectionFilter = ''; UsePrimaryUser = $true; ToolsDatabase = '' }
        Azure    = @{ Cloud = 'Global'; TenantId = ''; ClientId = ''; AuthMode = 'Certificate'; ClientSecret = ''; CertThumbprint = '' }
        Intune   = @{ Enabled = $false; IncludeApps = $true; IncludeUserDetails = $true; IncludeUpdateRings = $false }
        Defender = @{ Enabled = $false }
        Local    = @{ Enabled = $false; CheckUpdates = $true }
        Report   = @{ OrgName = ''; PreparedBy = ''; Logo = ''; Color = ''; Accent = ''; Font = ''; Voice = ''; Website = ''; TargetPatchPct = 95; TargetKevPct = 5; TargetDays = 30; SlaCritical = 15; SlaHigh = 30; SlaMedium = 60; SlaLow = 90 }
        Email    = @{ Enabled = $false; SmtpServer = ''; Port = 25; UseSsl = $true; SmtpUser = ''; SmtpPassword = ''; From = ''; To = ''; SendWhen = 'Always'; OnFailure = $true }
        Web      = @{ Port = 5525; SignIn = $true; AdminGroup = ''; ViewerGroup = '' }
        Update   = @{ Source = 'weellio/bworld-secure'; Channel = 'Release'; Branch = 'main'; GitHubToken = ''; SigningThumbprint = '' }
        Snapshot = @{ Enabled = $false; Path = '' }
        Alerts   = @{ Watch = ''; SpikeDevices = 25; EpssPct = 50; KeepDays = 90 }
        Code     = @{ Enabled = $false; KitPath = ''; Folders = ''; ApprovedHosts = ''; KeepDays = 90 }
        Api      = @{ Enabled = $false; Port = 5529; Network = $false; CertThumbprint = ''; WindowsGroup = ''; AllowedIps = ''; RatePerMinute = 120 }
        Ai       = @{ Enabled = $false; Provider = 'Compatible'; Address = 'http://localhost:11434/v1'; Model = ''; ApiKey = '' }
        Siem     = @{ Enabled = $false; Server = ''; Port = 514; Protocol = 'UDP'; Format = 'CEF'; MinSeverity = 'Low'; WriteFile = $false }
    }
}

function Get-VdConfig {
    $cfg = Get-VdDefaultConfig
    $saved = Read-VdJsonFile $script:VdConfigPath
    if ($saved) {
        foreach ($sec in @($cfg.Keys)) {
            if ($saved.ContainsKey($sec)) {
                foreach ($k in @($cfg[$sec].Keys)) {
                    if ($saved[$sec].ContainsKey($k) -and $null -ne $saved[$sec][$k]) { $cfg[$sec][$k] = $saved[$sec][$k] }
                }
            }
        }
    }
    return $cfg
}

function Save-VdConfig($Cfg) {
    $exists = Test-Path $script:VdConfigPath
    Write-VdJsonFile $script:VdConfigPath $Cfg
    if (-not $exists) { Protect-VdConfigFile }
}

# The config holds encrypted secrets. Limit it to SYSTEM and Administrators.
function Protect-VdConfigFile {
    try {
        $acl = New-Object System.Security.AccessControl.FileSecurity
        $acl.SetAccessRuleProtection($true, $false)
        foreach ($sid in 'S-1-5-18', 'S-1-5-32-544') {
            $id = (New-Object System.Security.Principal.SecurityIdentifier($sid)).Translate([System.Security.Principal.NTAccount])
            $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($id, 'FullControl', 'Allow')))
        }
        $me = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($me, 'FullControl', 'Allow')))
        Set-Acl -Path $script:VdConfigPath -AclObject $acl
    } catch { Write-Warning "Could not lock down config.json: $($_.Exception.Message)" }
}

# The program folder holds scripts that the daily run executes as your account.
# Lock it to SYSTEM, Administrators and you, so no other user can read results or change the scripts.
function Protect-VdFolder {
    try {
        $acl = Get-Acl -Path $script:VdRoot
        $me = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
        $want = @('S-1-5-18', 'S-1-5-32-544', $me.Value)
        $have = @($acl.Access | ForEach-Object { try { $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value } catch { '?' } } | Sort-Object -Unique)
        if ($acl.AreAccessRulesProtected -and -not ($have | Where-Object { $_ -notin $want })) { return }
        $new = New-Object System.Security.AccessControl.DirectorySecurity
        $new.SetAccessRuleProtection($true, $false)
        $inh = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
        foreach ($sid in $want) {
            $id = New-Object System.Security.Principal.SecurityIdentifier($sid)
            $new.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($id, 'FullControl', $inh, 'None', 'Allow')))
        }
        Set-Acl -Path $script:VdRoot -AclObject $new
        Write-VdLog "Locked $($script:VdRoot) to SYSTEM, Administrators and $([System.Security.Principal.WindowsIdentity]::GetCurrent().Name)."
    } catch { Write-VdLog "Could not lock the program folder: $($_.Exception.Message)" 'WARN' }
}

# Secrets use DPAPI user scope: only the Windows account that saved a secret can read it.
# The daily run uses the same account. The ACL on config.json is a second layer.
function Protect-VdSecret([string]$Plain) {
    if (-not $Plain) { return '' }
    $bytes = [Text.Encoding]::UTF8.GetBytes($Plain)
    $enc = [Security.Cryptography.ProtectedData]::Protect($bytes, [Text.Encoding]::UTF8.GetBytes('Bworld Secure'), 'CurrentUser')
    return 'dpapi:' + [Convert]::ToBase64String($enc)
}
function Unprotect-VdSecret([string]$Stored) {
    if (-not $Stored) { return '' }
    if (-not $Stored.StartsWith('dpapi:')) { return $Stored }
    $enc = [Convert]::FromBase64String($Stored.Substring(6))
    try {
        $bytes = [Security.Cryptography.ProtectedData]::Unprotect($enc, [Text.Encoding]::UTF8.GetBytes('Bworld Secure'), 'CurrentUser')
    } catch {
        throw 'A saved secret could not be read. It was saved by another Windows account or on another server. Sign in as the account that runs Bworld Secure and enter it again in Settings.' }
    return [Text.Encoding]::UTF8.GetString($bytes)
}
# Re-encrypts secrets saved by versions before 1.1 (machine scope) for this account only. Runs at start.
function Update-VdSecretScope {
    if (-not (Test-Path $script:VdConfigPath)) { return }
    try {
        $cfg = Get-VdConfig; $changed = 0
        foreach ($name in $script:VdSecretKeys) {
            $sec, $key = $name.Split('.')
            $stored = [string]$cfg[$sec][$key]
            if (-not $stored.StartsWith('dpapi:')) { continue }
            $enc = [Convert]::FromBase64String($stored.Substring(6))
            # Windows decrypts a machine-scope secret whatever scope is asked for, so read the scope flag
            # stored in the encrypted data: bytes 40-43, CRYPTPROTECT_LOCAL_MACHINE = 0x4.
            if ($enc.Length -lt 44 -or -not ([BitConverter]::ToUInt32($enc, 40) -band 0x4)) { continue }
            try { $plain = [Text.Encoding]::UTF8.GetString([Security.Cryptography.ProtectedData]::Unprotect($enc, [Text.Encoding]::UTF8.GetBytes('Bworld Secure'), 'LocalMachine')) } catch { continue }
            $cfg[$sec][$key] = Protect-VdSecret $plain; $plain = $null; $changed++
        }
        if ($changed) { Save-VdConfig $cfg; Write-VdLog "Re-encrypted $changed saved secret(s) for this account only." }
    } catch { Write-VdLog "Could not convert saved secrets: $($_.Exception.Message)" 'WARN' }
}
function Get-VdSecret($Cfg, [string]$Section, [string]$Key) { return Unprotect-VdSecret ([string]$Cfg[$Section][$Key]) }

# ---------------------------------------------------------------- logging + status
$script:VdLogFile = $null
function Start-VdLog([string]$Name) {
    $script:VdLogFile = Join-Path $script:VdLogs ("{0}-{1}.log" -f $Name, (Get-Date -Format 'yyyyMMdd-HHmmss'))
    Get-ChildItem $script:VdLogs -Filter "$Name-*.log" | Sort-Object LastWriteTime -Descending | Select-Object -Skip 30 | Remove-Item -Force -ErrorAction SilentlyContinue
    return $script:VdLogFile
}
function Write-VdLog([string]$Message, [string]$Level = 'INFO') {
    $line = '{0} [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level, $Message
    Write-Host $line
    if ($script:VdLogFile) { [IO.File]::AppendAllText($script:VdLogFile, $line + "`r`n") }
}
function Set-VdStatus([hashtable]$Fields) {
    $path = Join-Path $script:VdData 'status.json'
    $st = Read-VdJsonFile $path
    if (-not $st) { $st = @{} }
    foreach ($k in $Fields.Keys) { $st[$k] = $Fields[$k] }
    $st['updated'] = (Get-Date).ToUniversalTime().ToString('o')
    Write-VdJsonFile $path $st
}

# ---------------------------------------------------------------- HTTP
$script:VdProxy = $null
function Initialize-VdProxy($Cfg) {
    $url = [string]$Cfg.General.ProxyUrl
    if ($url) {
        $p = New-Object System.Net.WebProxy($url, $true)
        $p.UseDefaultCredentials = $true
        $script:VdProxy = $p
    } else {
        $p = [System.Net.WebRequest]::GetSystemWebProxy()
        $p.Credentials = [System.Net.CredentialCache]::DefaultNetworkCredentials
        $script:VdProxy = $p
    }
}

function Get-VdWebException($ErrorRecord) {
    $ex = $ErrorRecord.Exception
    while ($ex -and -not ($ex -is [System.Net.WebException])) { $ex = $ex.InnerException }
    return $ex
}

# Copies a download and stops it when it is larger than the limit, so a wrong or tampered file cannot fill the disk or the memory.
function Copy-VdLimitedStream($From, $To, [long]$MaxBytes, [string]$HostName) {
    $buf = New-Object byte[] 81920
    [long]$total = 0
    while (($n = $From.Read($buf, 0, $buf.Length)) -gt 0) {
        $total += $n
        if ($total -gt $MaxBytes) { throw "The download from $HostName is larger than $([int]($MaxBytes / 1MB)) MB. It was stopped." }
        $To.Write($buf, 0, $n)
    }
}
# A zip file that unpacks to far more than expected is refused before anything is written.
function Assert-VdZipSize([string]$ZipPath, [long]$MaxBytes, [int]$MaxEntries) {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $z = [IO.Compression.ZipFile]::OpenRead($ZipPath)
    try {
        [long]$total = 0; $count = 0
        foreach ($en in $z.Entries) {
            $count++; $total += $en.Length
            if ($en.FullName -match '(^|[\\/])\.\.([\\/]|$)' -or $en.FullName -match '^[\\/]|^[A-Za-z]:') { throw 'The zip file has a file path that leads outside its folder. It was not unpacked.' }
        }
        if ($count -gt $MaxEntries) { throw "The zip file has $count files. That is more than the $MaxEntries allowed. It was not unpacked." }
        if ($total -gt $MaxBytes) { throw "The zip file unpacks to more than $([int]($MaxBytes / 1MB)) MB. It was not unpacked." }
    } finally { $z.Dispose() }
}

# Returns @{ Status; Content } or writes to OutFile. Retries 429, 5xx and network errors.
# MaxBytes stops a download that is too large. Default: 4 GB to a file, 400 MB as text.
function Invoke-VdRequest {
    param(
        [Parameter(Mandatory)][string]$Uri,
        [string]$Method = 'GET',
        [hashtable]$Headers = @{},
        [string]$Body,
        [string]$ContentType,
        [string]$OutFile,
        [int]$Retries = 4,
        [int]$TimeoutSec = 300,
        [long]$MaxBytes = 0
    )
    if ($MaxBytes -le 0) { $MaxBytes = if ($OutFile) { 4GB } else { 400MB } }
    $hostName = ([Uri]$Uri).Host
    $attempt = 0
    while ($true) {
        $attempt++
        $req = [System.Net.HttpWebRequest]::Create($Uri)
        $req.Method = $Method
        $req.Timeout = $TimeoutSec * 1000
        $req.ReadWriteTimeout = $TimeoutSec * 1000
        $req.AutomaticDecompression = [System.Net.DecompressionMethods]::GZip -bor [System.Net.DecompressionMethods]::Deflate
        $req.UserAgent = 'BworldSecure/1.0 (+PowerShell)'
        if ($script:VdProxy) { $req.Proxy = $script:VdProxy }
        foreach ($k in $Headers.Keys) {
            if ($k -eq 'Accept') { $req.Accept = $Headers[$k] }
            elseif ($k -eq 'Content-Type') { $req.ContentType = $Headers[$k] }
            else { $req.Headers[$k] = $Headers[$k] }
        }
        $resp = $null
        try {
            if ($PSBoundParameters.ContainsKey('Body')) {
                if ($ContentType) { $req.ContentType = $ContentType }
                $bytes = [Text.Encoding]::UTF8.GetBytes($Body)
                $req.ContentLength = $bytes.Length
                $rs = $req.GetRequestStream(); $rs.Write($bytes, 0, $bytes.Length); $rs.Close()
            }
            $resp = $req.GetResponse()
        } catch {
            $wex = Get-VdWebException $_
            $eresp = if ($wex) { $wex.Response } else { $null }
            if (-not $eresp) {
                if ($attempt -le $Retries) { Start-Sleep -Seconds ([Math]::Min(60, 5 * $attempt)); continue }
                throw "Network error calling $(([Uri]$Uri).Host): $($_.Exception.Message)"
            }
            $code = [int]$eresp.StatusCode
            $ra = $eresp.Headers['Retry-After']
            $sr = New-Object IO.StreamReader($eresp.GetResponseStream()); $etext = $sr.ReadToEnd(); $sr.Close(); $eresp.Close()
            if (($code -eq 429 -or $code -ge 500 -or ($code -eq 403 -and $Uri -like '*nvd.nist.gov*')) -and $attempt -le $Retries) {
                $wait = 6 * $attempt
                $n = 0; if ($ra -and [int]::TryParse($ra, [ref]$n)) { $wait = [Math]::Min(120, [Math]::Max(1, $n)) }
                Start-Sleep -Seconds $wait
                continue
            }
            if ($etext.Length -gt 400) { $etext = $etext.Substring(0, 400) }
            throw "HTTP $code from $(([Uri]$Uri).Host): $etext"
        }
        try {
            $stream = $resp.GetResponseStream()
            if ($OutFile) {
                $fs = [IO.File]::Create($OutFile)
                $full = $false
                try { Copy-VdLimitedStream $stream $fs $MaxBytes $hostName; $full = $true }
                finally { $fs.Close(); if (-not $full) { Remove-Item -LiteralPath $OutFile -Force -ErrorAction SilentlyContinue } }
                return @{ Status = [int]$resp.StatusCode; Content = $null }
            }
            $ms = New-Object IO.MemoryStream
            try {
                Copy-VdLimitedStream $stream $ms $MaxBytes $hostName
                $ms.Position = 0
                $sr = New-Object IO.StreamReader($ms, [Text.Encoding]::UTF8)
                $text = $sr.ReadToEnd()
            } finally { $ms.Dispose() }
            return @{ Status = [int]$resp.StatusCode; Content = $text }
        } finally { $resp.Close() }
    }
}

function Invoke-VdJson {
    param([string]$Uri, [string]$Method = 'GET', [hashtable]$Headers = @{}, $Body, [int]$TimeoutSec = 300)
    $p = @{ Uri = $Uri; Method = $Method; Headers = $Headers; TimeoutSec = $TimeoutSec }
    if ($null -ne $Body) {
        $p.Body = if ($Body -is [string]) { $Body } else { ConvertTo-VdJson $Body }
        $p.ContentType = 'application/json'
    }
    if (-not $Headers.ContainsKey('Accept')) { $Headers['Accept'] = 'application/json' }
    $r = Invoke-VdRequest @p
    if (-not $r.Content) { return $null }
    return ConvertFrom-VdJson $r.Content
}

# ---------------------------------------------------------------- versions
# Splits "1.2.3-beta4" into runs of digits and letters: 1 2 3 beta 4.
$script:VdVerSplit = @{}
function Split-VdVersion([string]$V) {
    if (-not $V) { return ,@() }
    $hit = $script:VdVerSplit[$V]
    if ($null -ne $hit) { return ,$hit }
    $parts = @([regex]::Matches($V.ToLowerInvariant(), '\d+|[a-z]+') | ForEach-Object { $_.Value })
    $script:VdVerSplit[$V] = $parts
    return ,$parts
}

# Returns -1, 0 or 1. Missing parts count as 0. Letters sort below numbers (1.0beta < 1.0.1).
$script:VdVerCmp = @{}
function Compare-VdVersion([string]$A, [string]$B) {
    $key = "$A|$B"
    $hit = $script:VdVerCmp[$key]
    if ($null -ne $hit) { return $hit }
    $pa = Split-VdVersion $A; $pb = Split-VdVersion $B
    $n = [Math]::Max($pa.Count, $pb.Count)
    $res = 0
    for ($i = 0; $i -lt $n; $i++) {
        $x = if ($i -lt $pa.Count) { $pa[$i] } else { $null }
        $y = if ($i -lt $pb.Count) { $pb[$i] } else { $null }
        $xn = ($null -eq $x) -or ($x -match '^\d+$')
        $yn = ($null -eq $y) -or ($y -match '^\d+$')
        if ($xn -and $yn) {
            $xs = if ($null -eq $x) { '0' } else { $x.TrimStart('0') }
            $ys = if ($null -eq $y) { '0' } else { $y.TrimStart('0') }
            if ($xs -eq '') { $xs = '0' }; if ($ys -eq '') { $ys = '0' }
            if ($xs.Length -ne $ys.Length) { $res = if ($xs.Length -lt $ys.Length) { -1 } else { 1 }; break }
            $c = [string]::CompareOrdinal($xs, $ys)
            if ($c -ne 0) { $res = if ($c -lt 0) { -1 } else { 1 }; break }
        } elseif ($xn) {
            # number (or end) vs letters: a pre-release tag sorts lower
            $res = 1; break
        } elseif ($yn) {
            $res = -1; break
        } else {
            $c = [string]::CompareOrdinal($x, $y)
            if ($c -ne 0) { $res = if ($c -lt 0) { -1 } else { 1 }; break }
        }
    }
    $script:VdVerCmp[$key] = $res
    return $res
}

# ---------------------------------------------------------------- misc
function Get-VdIsoNow { return (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') }
function ConvertTo-VdIso($Value) {
    if ($null -eq $Value -or $Value -is [DBNull]) { return $null }
    try { return ([datetime]$Value).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } catch { return $null }
}
function Test-VdAdmin {
    $p = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}
