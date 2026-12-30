<#
.SYNOPSIS
  Unit checks for the Bworld Secure matching logic. No network, SCCM, Intune or Defender needed.
.EXAMPLE
  powershell -NoProfile -ExecutionPolicy Bypass -File tests\Run-Tests.ps1
#>
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
foreach ($f in 'Common', 'Feeds', 'Sccm', 'Intune', 'Defender', 'Correlate') { . (Join-Path $root "lib\$f.ps1") }

$script:pass = 0; $script:fail = 0
function Assert-Equal($Name, $Expected, $Actual) {
    if ("$Expected" -ceq "$Actual") { $script:pass++; Write-Host "  ok    $Name" }
    else { $script:fail++; Write-Host "  FAIL  $Name  (expected '$Expected', got '$Actual')" -ForegroundColor Red }
}
function Assert-True($Name, [bool]$Value) { Assert-Equal $Name 'True' "$Value" }

# ---------------------------------------------------------------- versions
Write-Host 'Version compare'
Assert-Equal 'build UBR 10 > 9'           1  (Compare-VdVersion '10.0.19045.10' '10.0.19045.9')
Assert-Equal 'missing parts are zero'     0  (Compare-VdVersion '1.2' '1.2.0')
Assert-Equal '7-Zip 24.09 > 23.01'        1  (Compare-VdVersion '24.09' '23.01')
Assert-Equal 'Chrome 116 < 159'          -1  (Compare-VdVersion '116.0.5845.110' '159.0.8154.58')
Assert-Equal 'letters sort below numbers' -1 (Compare-VdVersion '1.0a' '1.0.1')
Assert-Equal 'equal versions'             0  (Compare-VdVersion '8.0.4111' '8.0.4111')

# ---------------------------------------------------------------- CPE parsing and labels
Write-Host 'Feed parsing'
$cpe = ConvertFrom-VdCpe 'cpe:2.3:a:notepad-plus-plus:notepad\+\+:*:*:*:*:*:*:*:*'
Assert-Equal 'CPE escaped product'  'notepad++' $cpe.product
Assert-Equal 'CPE vendor'           'notepad-plus-plus' $cpe.vendor
Assert-Equal 'MSRC Important = High' 'High' (ConvertTo-VdSeverity 'Important' $null)
Assert-Equal 'MSRC Moderate = Medium' 'Medium' (ConvertTo-VdSeverity 'Moderate' $null)
Assert-Equal 'MSRC label drops Systems' 'Windows 11 Version 24H2' (Get-VdMsrcLabel 'Windows 11 Version 24H2 for x64-based Systems')
Assert-Equal 'MSRC label drops Server Core' 'Windows Server 2022' (Get-VdMsrcLabel 'Windows Server 2022 (Server Core installation)')

# ---------------------------------------------------------------- app name matching
Write-Host 'App name matching'
function New-TestEntry([string]$Vendor, [string]$Product, [hashtable]$Range) {
    $e = @{ part = 'a'; vendor = $Vendor; product = $Product; ver = '*'; upd = '*' }
    if ($Range) { foreach ($k in $Range.Keys) { $e[$k] = $Range[$k] } }
    return $e
}
$nvd = @{
    'CVE-TEST-0001' = @{ cpes = @((New-TestEntry 'rarlab' 'winrar' @{ vee = '7.00' })) }
    'CVE-TEST-0002' = @{ cpes = @((New-TestEntry '7-zip' '7-zip' @{ vee = '24.09' })) }
    'CVE-TEST-0003' = @{ cpes = @((New-TestEntry 'notepad-plus-plus' 'notepad++' @{ vee = '8.6.5' })) }
    'CVE-TEST-0004' = @{ cpes = @((New-TestEntry 'google' 'chrome' @{ vee = '120.0.6099.62' })) }
    'CVE-TEST-0005' = @{ cpes = @((New-TestEntry 'mozilla' 'firefox' @{ vee = '121.0' }), (New-TestEntry 'mozilla' 'firefox_esr' @{ vee = '115.6' })) }
    'CVE-TEST-0006' = @{ cpes = @((New-TestEntry 'adobe' 'acrobat_reader_dc' $null)) }
}
$idx = New-VdCpeIndex $nvd
function Get-Matches([string]$Name, [string]$Publisher) { ((Find-VdProducts $idx $Name $Publisher) | ForEach-Object { $_.key } | Sort-Object) -join ',' }

Assert-Equal 'WinRAR (64-bit)'          'rarlab:winrar'   (Get-Matches 'WinRAR 6.24 (64-bit)' 'win.rar GmbH')
Assert-Equal '7-Zip (x64)'              '7-zip:7-zip'     (Get-Matches '7-Zip 23.01 (x64)' 'Igor Pavlov')
Assert-Equal 'Notepad++ (64-bit x64)'   'notepad-plus-plus:notepad++' (Get-Matches 'Notepad++ (64-bit x64)' 'Notepad++ Team')
Assert-Equal 'Google Chrome'            'google:chrome'   (Get-Matches 'Google Chrome' 'Google LLC')
Assert-Equal 'Chrome Remote Desktop is not Chrome' '' (Get-Matches 'Chrome Remote Desktop Host' 'Google LLC')
Assert-Equal 'Firefox ESR is not Firefox' 'mozilla:firefox_esr' (Get-Matches 'Mozilla Firefox ESR (x64 en-US)' 'Mozilla')
Assert-Equal 'Firefox is not Firefox ESR' 'mozilla:firefox' (Get-Matches 'Mozilla Firefox (x64 en-US)' 'Mozilla')
Assert-Equal 'Unrelated app'            ''                (Get-Matches 'Contoso Payroll Client' 'Contoso')

Write-Host 'Version ranges'
$e7 = $nvd['CVE-TEST-0002'].cpes[0]
Assert-Equal '7-Zip 23.01 is vulnerable' 'c' (Test-VdCpeVersion $e7 '23.01')
Assert-Equal '7-Zip 24.09 is fixed'      ''  (Test-VdCpeVersion $e7 '24.09')
Assert-Equal 'no version from NVD = possible' 'p' (Test-VdCpeVersion $nvd['CVE-TEST-0006'].cpes[0] '24.1')
$rng = @{ vsi = '1.0'; vei = '2.0' }
Assert-Equal 'inclusive end matches'     'c' (Test-VdCpeVersion $rng '2.0')
$bareNv = @{ cpes = @(@{ part = 'a'; vendor = 'contoso'; product = 'helper'; ver = '-'; vsi = ''; vse = ''; vei = ''; vee = '' }) }
$verIt = @{ cpes = @(@{ part = 'a'; vendor = 'contoso'; product = 'contoso_helper'; ver = '*'; vsi = '1.0'; vse = ''; vei = ''; vee = '1.5' }, @{ vendor = 'contoso'; product = 'other'; ver = '*'; vsi = ''; vse = ''; vei = ''; vee = '' }) }
Assert-Equal 'cve.org versions are added when NVD gives none' 'True 2' "$(Add-VdCveOrgVersions $bareNv $verIt) $(@($bareNv.cpes).Count)"
Assert-Equal 'cve.org versions are not added twice' 'False 2' "$(Add-VdCveOrgVersions $bareNv $verIt) $(@($bareNv.cpes).Count)"
Assert-Equal 'an NVD entry with no product is left to the fill step' 'False' "$(Add-VdCveOrgVersions @{ cpes = @() } $verIt)"
$idxV = New-VdCpeIndex @{ 'CVE-2099-4000' = @{ id = 'CVE-2099-4000'; cpes = $bareNv.cpes } }
$hc = @{}; $hp = @{}; $hv = @{}; $hm = @{}
foreach ($pr in (Find-VdProducts $idxV 'Contoso Helper' 'Contoso')) { foreach ($en in $pr.entries) { $r = Test-VdCpeVersion $en.e '2.0'; if ($r -eq 'c') { $hc[$en.cve] = 1 } elseif ($r -eq 'p') { $hp[$en.cve] = 1; $hv[$en.cve] = @{ contoso = 1 } }; if ($r -ne 'p') { $hm["$($en.cve)|contoso"] = 1 } } }
Assert-Equal 'both the bare and the versioned product are found by name' '1 1' "$($hp.Count) $($hm.Count)"
Remove-VdDecidedPossible $hc $hp $hv $hm
Assert-Equal 'a compared version removes the possible match' '0 0' "$($hp.Count) $($hc.Count)"
$kp = @{ 'CVE-2099-4001' = 1 }
Remove-VdDecidedPossible @{} $kp @{ 'CVE-2099-4001' = @{ contoso = 1 } } @{ 'CVE-2099-4001|fabrikam' = 1 }
Assert-Equal 'a compared row of another vendor keeps the possible match' '1' "$($kp.Count)"
$oldEdge = @{ vendor = 'microsoft'; product = 'edge'; ver = '-'; vsi = ''; vse = ''; vei = ''; vee = '' }
Assert-Equal 'old Edge row with no version does not fit Chromium Edge' 'True' "$(Test-VdLegacyEdgeRow $oldEdge '131.0.2903.86')"
Assert-Equal 'old Edge row is kept for an old Edge version' 'False' "$(Test-VdLegacyEdgeRow $oldEdge '44.19041.1')"
Assert-Equal 'old Edge row is kept when the inventory has no version' 'False' "$(Test-VdLegacyEdgeRow $oldEdge '')"
Assert-Equal 'an Edge row with a range is compared as before' 'False' "$(Test-VdLegacyEdgeRow @{ vendor = 'microsoft'; product = 'edge'; ver = '*'; vsi = ''; vse = ''; vei = ''; vee = '120.0' } '119.0')"
Assert-Equal 'other products are not touched' 'False' "$(Test-VdLegacyEdgeRow @{ vendor = 'microsoft'; product = 'edge_chromium'; ver = '-'; vsi = ''; vse = ''; vei = ''; vee = '' } '131.0')"
Assert-Equal 'past inclusive end'        ''  (Test-VdCpeVersion $rng '2.0.1')
Assert-Equal 'before inclusive start'    ''  (Test-VdCpeVersion $rng '0.9')

# ---------------------------------------------------------------- product names
Write-Host 'Product names'
Assert-Equal 'OS family drops version'   'Windows 11'          (Get-VdOsFamily 'Windows 11 Version 24H2')
Assert-Equal 'OS family drops Microsoft' 'Windows Server 2022' (Get-VdOsFamily 'Microsoft Windows Server 2022')
Assert-Equal 'App name drops version'    '7-Zip'               (Get-VdAppProduct '7-Zip 23.01 (x64)')
Assert-Equal 'App name drops arch'       'Mozilla Firefox'     (Get-VdAppProduct 'Mozilla Firefox (x64 en-US)')
Assert-Equal 'Defender alias WinRAR'     'WinRAR'              (Get-VdDefenderProduct 'rarlab' 'winrar')
Assert-Equal 'Defender alias 7-Zip'      '7-Zip'               (Get-VdDefenderProduct '7-zip' '7-zip')

# ---------------------------------------------------------------- device merge
Write-Host 'Device merge'
function New-TestDevice($Id, $Name, $Platform, $Serial, $Aad) {
    return @{ id = $Id; name = $Name; platform = $Platform; serial = $Serial; aadId = $Aad; build = '10.0.22631.4890'; osName = 'Windows 11'; lastSeen = '2026-12-01T00:00:00Z' }
}
$sources = @(
    @{ kind = 'sccm'; devices = @(
        (New-TestDevice 's1' 'PC-001' 'Windows' 'SN12345' $null),
        (New-TestDevice 's2' 'PC-002' 'Windows' 'To be filled by O.E.M.' $null),
        (New-TestDevice 's3' 'PC-003' 'Windows' 'To be filled by O.E.M.' $null),
        (New-TestDevice 's4' 'LAB-01' 'Windows' 'SNLAB1' $null),
        (New-TestDevice 's5' 'LAB-01' 'Windows' 'SNLAB2' $null),
        (New-TestDevice 's6' 'OLD-NAME-9' 'Windows' $null '{BBBBBBBB-0000-0000-0000-000000000002}'),
        (New-TestDevice 's7' 'PC-BADID' 'Windows' $null 'not-an-id')) }
    @{ kind = 'intune'; devices = @(
        (New-TestDevice 'i1' 'LAPTOP-7' 'Windows' 'SN777' 'aaaaaaaa-0000-0000-0000-000000000001'),
        (New-TestDevice 'i2' 'MAC-01' 'macOS' 'C02XYZ' $null),
        (New-TestDevice 'i3' 'NEW-NAME-9' 'Windows' 'SN999' 'bbbbbbbb-0000-0000-0000-000000000002'),
        (New-TestDevice 'i4' 'PC-OTHER' 'Windows' $null 'not-an-id')) }
    @{ kind = 'defender'; devices = @(
        (New-TestDevice 'd1' 'pc-001.corp.example' 'Windows' $null $null),
        (New-TestDevice 'd2' 'LAPTOP-7-RENAMED' 'Windows' $null 'AAAAAAAA-0000-0000-0000-000000000001'),
        (New-TestDevice 'd3' 'MAC-01' 'Windows' $null $null)) }
)
$m = Merge-VdDevices $sources
$srcOf = { param($id) (($m.idMap[$id].src.Keys | Sort-Object) -join '+') }
Assert-Equal 'name match joins SCCM and Defender'  'defender+sccm'   (& $srcOf 'd1')
Assert-Equal 'Entra ID match joins across names'   'defender+intune' (& $srcOf 'd2')
Assert-True  'junk serial does not join devices'   ($m.idMap['s2'].idx -ne $m.idMap['s3'].idx)
Assert-True  'same source never joins twice'       ($m.idMap['s4'].idx -ne $m.idMap['s5'].idx)
Assert-True  'different platform does not join'    ($m.idMap['i2'].idx -ne $m.idMap['d3'].idx)
Assert-Equal 'SCCM Entra ID joins the Intune record' 'intune+sccm'    (& $srcOf 'i3')
Assert-True  'an Entra ID in braces is the same ID' ($m.idMap['s6'].idx -eq $m.idMap['i3'].idx)
Assert-True  'a wrong Entra ID joins nothing'       ($m.idMap['s7'].idx -ne $m.idMap['i4'].idx)
Assert-Equal 'joins by Entra ID are counted'        2 $m.why.aad
Assert-Equal 'unique device count'                  11 $m.list.Count

# ---- download and zip size limits
$lim = Join-Path $env:TEMP ('vd-limit-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $lim | Out-Null
try {
    $src = New-Object IO.MemoryStream (, (New-Object byte[] 300000))
    $dst = New-Object IO.MemoryStream
    Copy-VdLimitedStream $src $dst 400000 'example.test'
    Assert-Equal 'a download under the limit is copied whole' 300000 ([int]$dst.Length)
    $src.Position = 0; $dst = New-Object IO.MemoryStream; $msg = ''
    try { Copy-VdLimitedStream $src $dst 100000 'example.test' } catch { $msg = $_.Exception.Message }
    Assert-True 'a download over the limit is stopped' ($msg -match 'larger than' -and $dst.Length -le 100000)

    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zipOk = Join-Path $lim 'ok.zip'
    $za = [IO.Compression.ZipFile]::Open($zipOk, 'Create')
    foreach ($n in 'app/a.txt', 'app/b.txt') { $en = $za.CreateEntry($n); $w = New-Object IO.StreamWriter($en.Open()); $w.Write('x' * 5000); $w.Close() }
    $za.Dispose()
    $msg = ''; try { Assert-VdZipSize $zipOk 1MB 10 } catch { $msg = $_.Exception.Message }
    Assert-Equal 'a normal zip passes the check' '' $msg
    $msg = ''; try { Assert-VdZipSize $zipOk 6000 10 } catch { $msg = $_.Exception.Message }
    Assert-True 'a zip that unpacks too large is refused' ($msg -match 'unpacks to more')
    $msg = ''; try { Assert-VdZipSize $zipOk 1MB 1 } catch { $msg = $_.Exception.Message }
    Assert-True 'a zip with too many files is refused' ($msg -match 'more than the 1 allowed')
    $zipBad = Join-Path $lim 'bad.zip'
    $za = [IO.Compression.ZipFile]::Open($zipBad, 'Create')
    $en = $za.CreateEntry('../outside.txt'); $w = New-Object IO.StreamWriter($en.Open()); $w.Write('x'); $w.Close()
    $za.Dispose()
    $msg = ''; try { Assert-VdZipSize $zipBad 1MB 10 } catch { $msg = $_.Exception.Message }
    Assert-True 'a zip with a path outside its folder is refused' ($msg -match 'outside its folder')

    # CVE.org reader: a record over the size limit is skipped, the others are still read.
    $zipBig = Join-Path $lim 'big.zip'
    $za = [IO.Compression.ZipFile]::Open($zipBig, 'Create')
    $small = '{"cveMetadata":{"cveId":"CVE-2099-0001","state":"PUBLISHED","datePublished":"2099-01-01T00:00:00Z"},"containers":{"cna":{"descriptions":[{"lang":"en","value":"Test"}],"metrics":[{"cvssV3_1":{"baseScore":9.8,"baseSeverity":"CRITICAL"}}],"affected":[{"vendor":"Contoso","product":"Widget","versions":[{"version":"0","status":"affected","lessThan":"2.0","versionType":"semver"}]}]}}}'
    $en = $za.CreateEntry('deltaCves/CVE-2099-0001.json'); $w = New-Object IO.StreamWriter($en.Open()); $w.Write($small); $w.Close()
    $en = $za.CreateEntry('deltaCves/CVE-2099-0002.json'); $w = New-Object IO.StreamWriter($en.Open()); $w.Write('{"pad":"' + ('x' * (9MB)) + '"}'); $w.Close()
    $za.Dispose()
    $got = Read-VdCveOrgZip $zipBig ([datetime]'2000-01-01')
    Assert-Equal 'CVE.org: an oversized record is skipped, the rest is read' 'CVE-2099-0001' ((@($got) | ForEach-Object { [string]$_['id'] }) -join ',')
} finally { Remove-Item $lim -Recurse -Force -ErrorAction SilentlyContinue }

# ---------------------------------------------------------------- CM_SysSupport views
Write-Host 'CM_SysSupport views'
Assert-Equal 'pipe becomes a comma'      'Smith, John' (ConvertFrom-VdToolsText 'Smith| John')
Assert-Equal 'Unknown becomes blank'     ''            (ConvertFrom-VdToolsText 'Unknown')
Assert-Equal 'N/A becomes blank'         ''            (ConvertFrom-VdToolsText 'N/A')
Assert-Equal 'manager name from DN'      'Chen, David' (ConvertFrom-VdManagerDn 'CN=Chen\, David,OU=Users,DC=contoso,DC=com')
Assert-Equal 'manager DN without OU'     'Svc Owner'   (ConvertFrom-VdManagerDn 'CN=Svc Owner,CN=Users,DC=contoso,DC=com')
Assert-Equal 'database name is bracketed' '[TOOLS]'    (Get-VdToolsDb @{ Sccm = @{ ToolsDatabase = ' TOOLS ' } })
Assert-Equal 'blank database name is off' ''           "$(Get-VdToolsDb @{ Sccm = @{ ToolsDatabase = '' } })"
$bad = try { Get-VdToolsDb @{ Sccm = @{ ToolsDatabase = 'x];DROP' } }; 'accepted' } catch { 'refused' }
Assert-Equal 'unsafe database name is refused' 'refused' $bad

# ---------------------------------------------------------------- JSON and secrets
Write-Host 'JSON and secrets'
$json = ConvertTo-VdJson @{ a = 1; b = @('x', 'y "quoted"'); c = $null; d = @{ e = $true } }
$back = ConvertFrom-VdJson $json
Assert-Equal 'JSON number'       1 $back['a']
Assert-Equal 'JSON quoted text'  'y "quoted"' $back['b'][1]
Assert-Equal 'JSON nested bool'  'True' $back['d']['e']
$enc = Protect-VdSecret 'fake-test-value'
Assert-True  'secret is stored encrypted' ($enc.StartsWith('dpapi:') -and -not $enc.Contains('fake-test-value'))
Assert-Equal 'secret round trip' 'fake-test-value' (Unprotect-VdSecret $enc)

# ---- cleaned run log (all values below are made up)
. (Join-Path $PSScriptRoot '..\lib\Support.ps1')
$lc = Get-VdDefaultConfig
$lc.Sccm.SqlServer = 'sqlbox07.fabrikam.example\INST1'
$lc.Sccm.Database = 'CM_ZZ9'
$lc.Sccm.ToolsDatabase = 'TOOLS'
$lc.Azure.TenantId = '11111111-2222-3333-4444-555555555555'
$lc.General.ProxyUrl = 'http://webproxy.fabrikam.example:8080'
$lc.Report.OrgName = 'Fabrikam Widgets'
$sec = Get-VdLogSecrets $lc @{ COMPUTERNAME = 'APPBOX01'; USERDOMAIN = 'FABRIKAM'; USERNAME = 'svc-reader'; USERDNSDOMAIN = 'fabrikam.example' }
$dirty = @(
    '2026-01-05 05:30:00 [INFO] Reading SCCM devices from sqlbox07.fabrikam.example\INST1 database CM_ZZ9'
    '2026-01-05 05:30:09 [ERROR] SCCM failed: Login failed for user ''FABRIKAM\svc-reader''. Server SQLBOX07 at 10.20.30.40'
    '2026-01-05 05:30:09 [WARN] CM_SysSupport views in [TOOLS] not read on APPBOX01; mail to it.help@fabrikam.example'
    '2026-01-05 05:30:10 [INFO] Export from https://store77.blob.core.windows.net/exports/apps.zip?sv=2024&sig=FAKEFAKEFAKE'
    '2026-01-05 05:30:10 [INFO] KEV from https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'
    '2026-01-05 05:30:11 [INFO] Tenant 11111111-2222-3333-4444-555555555555 app 99999999-8888-7777-6666-555555555555 for Fabrikam Widgets'
    '2026-01-05 05:30:11 [INFO] Update from \\filer02\tools\BworldSecure, log in D:\Tools\BworldSecure\data\logs, cache in data\cache'
    '2026-01-05 05:30:52 [INFO] Windows 10.0.19045.6456 devices: 1234. Host dc03.corp answered.'
) -join "`r`n"
$cl = ConvertTo-VdCleanText $dirty $sec
foreach ($leak in 'sqlbox07', 'fabrikam', 'CM_ZZ9', 'svc-reader', '10.20.30.40', 'APPBOX01', 'store77', 'FAKEFAKEFAKE', '11111111-2222', '99999999-8888', 'filer02', 'D:\Tools', 'dc03') {
    Assert-True "cleaned log hides $leak" (-not ($cl -match [regex]::Escape($leak)))
}
Assert-True 'cleaned log hides the tools database name' (-not ($cl -cmatch '\[TOOLS\]'))
Assert-True 'cleaned log keeps public feed hosts' ($cl.Contains('https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'))
Assert-True 'cleaned log keeps Windows builds'    ($cl.Contains('10.0.19045.6456 devices: 1234'))
Assert-True 'cleaned log keeps its own folders'   ($cl.Contains('cache in data\cache'))
Assert-True 'cleaned log keeps the error text'    ($cl.Contains('Login failed for user') -and $cl.Contains('<sql-server>') -and $cl.Contains('<site-database>'))
$tm = Get-VdLogTimings $dirty
Assert-Equal 'log timing total' 52 $tm.total
Assert-Equal 'log timing steps of 2 s or more' 2 $tm.rows.Count
Assert-Equal 'log timing slowest step' 41 $tm.rows[1].seconds

# ---- fast JSON writer and the saved Microsoft result
$odd = @{ text = ('q<b>&''"\' + [char]0x2028 + [char]9 + 'end'); num = 1.5; big = [long]5000000000; no = $null; yes = $true; list = @(1, 'two', @{ k = 'v' }); empty = @(); obj = [pscustomobject]@{ x = 1; y = 'z' }; when = [datetime]'2026-01-02T03:04:05Z'; dec = [decimal]9.0 }
$slowJson = ConvertTo-VdJson $odd
if (Initialize-VdFastJson) {
    Assert-Equal 'fast JSON writer gives the same text' $slowJson (ConvertTo-VdJson $odd)
    $script:VdFastJson = $false
} else { Write-Host '  skipped: this computer does not allow the fast JSON writer' }
$plain = ConvertTo-VdPlain (ConvertFrom-VdJson '{"a":{"cvss":9.0,"n":3,"kbs":{"5001":1},"t":"x"},"l":[{"id":"d1"}]}')
Assert-Equal 'saved result: hashtable'      'Hashtable' $plain.GetType().Name
Assert-Equal 'saved result: nested table'   'Hashtable' $plain['a']['kbs'].GetType().Name
Assert-Equal 'saved result: number type'    'Double' $plain['a']['cvss'].GetType().Name
Assert-Equal 'saved result: list item'      'd1' $plain['l'][0]['id']
Assert-True  'saved result: keys ignore case' ($plain.ContainsKey('A'))

# ---- apps with no match
$un = @{
    'a' = @{ n = 'Acme PDF Studio'; p = 'Acme'; c = 40; v = 2 }
    'b' = @{ n = 'Security Update for Microsoft Office (KB5002222)'; p = 'Microsoft'; c = 900; v = 1 }
    'c' = @{ n = 'Contoso Notes'; p = 'Contoso'; c = 75; v = 1 }
    'd' = @{ n = 'Fabrikam Language Pack - de'; p = 'Fabrikam'; c = 500; v = 1 }
}
$top = @(Select-VdUnmatchedApps $un 10)
Assert-Equal 'apps with no match: updates and language packs left out' 2 $top.Count
Assert-Equal 'apps with no match: most installed first' 'Contoso Notes' $top[0].n

# ---- problem email and update rings
. (Join-Path $PSScriptRoot '..\lib\Tracking.ps1')
$pm = New-VdProblemMail 'the run failed' @('SQL <timeout> & more') @('line one', 'line <two>') $false
Assert-Equal 'problem mail subject' 'Bworld Secure: the run failed' $pm.subject
Assert-True  'problem mail escapes HTML' ($pm.html.Contains('SQL &lt;timeout&gt; &amp; more') -and $pm.html.Contains('line &lt;two&gt;') -and -not $pm.html.Contains('<timeout>'))
. (Join-Path $PSScriptRoot '..\lib\Intune.ps1')
$ri = New-VdRingInfo 'Broad ring' 7 $null $true 12
Assert-Equal 'ring info deferral' 7 $ri.defer
Assert-True  'ring info: no deadline stays empty' ($null -eq $ri.deadline)
Assert-True  'ring info paused' $ri.paused

# ---------------------------------------------------------------- Intune app inventory reader
Write-Host 'Intune app inventory reader'
$appCsv = Join-Path ([IO.Path]::GetTempPath()) ('bws-apps-' + [Guid]::NewGuid().ToString('N') + '.csv')
try {
    $lines = @(
        'DeviceId,ApplicationName,ApplicationPublisher,ApplicationShortVersion,ApplicationVersion',
        'dev-a,"Acme Tool, Pro","Acme, Inc.",1.0,1.0.5',
        'dev-a,"Say ""Hi"" App",Pub,2,2.0',
        "dev-a,`"Two`nLines`",Pub,3,3.0",
        'dev-b,  Padded App  ,  Pub Co  , 4 , 4.0 ',
        'dev-b,"  Quoted Pad  ",Pub,5,5.0',
        'dev-b,ACME TOOL,Pub,6,6.0',
        'dev-c,acme tool,Other,6,6.0',
        'dev-c,,Pub,7,7.0',
        '',
        'dev-c,No Version',
        'dev-a,No Version'
    )
    [IO.File]::WriteAllText($appCsv, ($lines -join "`r`n") + "`r`n", (New-Object Text.UTF8Encoding($true)))
    $seen = @{}; $slow = New-Object System.Collections.ArrayList
    Read-VdAppCsv $appCsv { param($dev, $n, $v, $p) $k = "$n|$v"; $e = $seen[$k]; if ($null -eq $e) { $e = @{ n = $n; v = $v; p = $p; c = 0 }; $seen[$k] = $e; [void]$slow.Add($e) }; $e.c++ }
    Assert-Equal 'slow reader: pairs' 7 $slow.Count
    $want = @{ 'acme tool' = 1; 'No Version' = 1; "Two`nLines" = 1; 'Quoted Pad' = 1 }
    $slowInst = @(Get-VdIntuneInstalls @{ csv = $appCsv } $want | ForEach-Object { "$($_[0])|$($_[1])|$($_[2])" } | Sort-Object)
    Assert-Equal 'slow reader: install records' 6 $slowInst.Count
    if (Initialize-VdAppCsv) {
        $ix = New-Object BworldSecure.AppCsv($appCsv)
        $sig = { param($l) (@($l | ForEach-Object { "$($_.n)|$($_.v)|$($_.p)|$($_.c)" }) -join ';') }
        Assert-Equal 'fast reader: same pairs, publishers and counts' (& $sig $slow) (& $sig $ix.Distinct)
        Assert-Equal 'fast reader: record count' 9 $ix.Rows
        $fastRows = Get-VdIntuneInstalls @{ csv = $appCsv; appIndex = $ix } $want
        $fastInst = @($(foreach ($r in $fastRows) { "$($r[0])|$($r[1])|$($r[2])" }) | Sort-Object)
        # The fast reader gives the name as first seen. Matching ignores letter case, so compare that way.
        Assert-Equal 'fast reader: same install records' ($slowInst -join ';').ToLowerInvariant() ($fastInst -join ';').ToLowerInvariant()
        Assert-True  'fast reader: a name in another letter case joins the same pair' (@($ix.Distinct | Where-Object { $_.n -eq 'ACME TOOL' })[0].c -eq 2)
    } else { Write-Host '  skip  the fast reader is not allowed on this computer' }
} finally { Remove-Item -LiteralPath $appCsv -Force -ErrorAction SilentlyContinue }

# ---------------------------------------------------------------- SCCM helpers
Write-Host 'SCCM helpers'
$parts = Split-VdIdList ([string[]]@('12', '7', '12', 'abc', '5; DROP TABLE x', '900'))
Assert-Equal 'ID list keeps digits only, once each' '12,7,900' $parts[0]
Assert-Equal 'ID list splits into parts of 800' 3 (Split-VdIdList ([string[]]@(1..2000 | ForEach-Object { "$_" }))).Count
Assert-Equal 'deploy bucket: failed'  'failed'   (Get-VdDeployBucket 'Failed to install update(s)')
Assert-Equal 'deploy bucket: restart' 'restart'  (Get-VdDeployBucket 'Pending system restart')
Assert-Equal 'deploy bucket: done'    'none'     (Get-VdDeployBucket 'Successfully installed update(s)')
Assert-Equal 'deploy bucket: no state' 'none'    (Get-VdDeployBucket '')
Assert-Equal 'deploy bucket: other'   'progress' (Get-VdDeployBucket 'Downloading update(s)')

# ---------------------------------------------------------------- read-only copy
Write-Host 'Read-only copy'
. (Join-Path $PSScriptRoot '..\lib\Snapshot.ps1')
Assert-Equal 'share path is fine'            '' (Test-VdSnapshotPath '\\filer01\reports\BworldSecure')
Assert-Equal 'drive path is fine'            '' (Test-VdSnapshotPath 'Q:\Reports\Bworld Secure')
Assert-True  'empty path is refused'         ([bool](Test-VdSnapshotPath ''))
Assert-True  'relative path is refused'      ([bool](Test-VdSnapshotPath 'reports\copy'))
Assert-True  'path with .. is refused'       ([bool](Test-VdSnapshotPath 'Q:\Reports\..\Windows'))
Assert-True  'web address is refused'        ([bool](Test-VdSnapshotPath 'https://example.com/share'))
Assert-True  'server with no share is refused' ([bool](Test-VdSnapshotPath '\\filer01'))
Assert-True  'wildcard is refused'           ([bool](Test-VdSnapshotPath 'Q:\Reports\*'))
Assert-True  'program folder is refused'     ([bool](Test-VdSnapshotPath $script:VdRoot))
Assert-True  'folder inside the program folder is refused' ([bool](Test-VdSnapshotPath (Join-Path $script:VdRoot 'web')))
Assert-True  'folder above the program folder is refused'  ([bool](Test-VdSnapshotPath (Split-Path -Parent $script:VdRoot)))

$snapWork = Join-Path ([IO.Path]::GetTempPath()) ('bws-test-' + [Guid]::NewGuid().ToString('N'))
$snapData = Join-Path $snapWork 'data'; $snapOut = Join-Path $snapWork 'out'; $snapBusy = Join-Path $snapWork 'busy'
New-Item -ItemType Directory -Force $snapData, $snapBusy | Out-Null
$stateFile = Join-Path $script:VdData 'snapshot-state.json'
$stateBefore = if (Test-Path -LiteralPath $stateFile) { [IO.File]::ReadAllText($stateFile) } else { $null }
$logBefore = $script:VdLogFile
try {
    [IO.File]::WriteAllText((Join-Path $snapData 'latest.js'), 'window.VULNDASH = {"meta":{},"vulns":[],"groups":[],"devices":[]};')
    [IO.File]::WriteAllText((Join-Path $snapBusy 'my-report.docx'), 'x')
    $snapCfg = Get-VdDefaultConfig
    $snapCfg.Snapshot.Path = $snapOut
    $msg = Publish-VdSnapshot -Cfg $snapCfg -DataDir $snapData
    Assert-True  'copy: start file written'   (Test-Path -LiteralPath (Join-Path $snapOut 'Bworld Secure.html'))
    Assert-True  'copy: results written'      (Test-Path -LiteralPath (Join-Path $snapOut 'data\latest.js'))
    Assert-True  'copy: empty history written' ([IO.File]::ReadAllText((Join-Path $snapOut 'data\history.js')) -eq 'window.VULNDASH_HISTORY = [];')
    Assert-True  'copy: page loads the read-only marker' ([IO.File]::ReadAllText((Join-Path $snapOut 'web\index.html')).Contains('../data/snapshot.js'))
    Assert-True  'copy: this install keeps its own page' (-not [IO.File]::ReadAllText((Join-Path $script:VdRoot 'web\index.html')).Contains('snapshot.js'))
    $snapFiles = @(Get-ChildItem -LiteralPath $snapOut -Recurse -File | ForEach-Object { $_.Name })
    Assert-True  'copy: no settings, logs or cache' (-not ($snapFiles | Where-Object { $_ -match 'config|\.log$|status|accepted|\.ps1$|\.cmd$' }))
    Assert-Equal 'copy: file count' 11 $snapFiles.Count
    $msg2 = Publish-VdSnapshot -Cfg $snapCfg -DataDir $snapData
    Assert-True  'copy: a second write to its own folder works' ($msg2 -eq $msg)
    $snapCfg.Snapshot.Path = $snapBusy
    $err = ''; try { [void](Publish-VdSnapshot -Cfg $snapCfg -DataDir $snapData) } catch { $err = "$_" }
    Assert-True  'copy: a folder with other files is refused' ($err -match 'already has other files')
    Assert-Equal 'copy: nothing added to that folder' 1 @(Get-ChildItem -LiteralPath $snapBusy -Force).Count
    [IO.File]::WriteAllText((Join-Path $snapData 'status.json'), '{"demo":true}')
    $snapCfg.Snapshot.Path = (Join-Path $snapWork 'demo')
    $err = ''; try { [void](Publish-VdSnapshot -Cfg $snapCfg -DataDir $snapData) } catch { $err = "$_" }
    Assert-True  'copy: demo results are refused' ($err -match 'demo data')
    Assert-True  'copy: no folder made for demo results' (-not (Test-Path -LiteralPath $snapCfg.Snapshot.Path))
} finally {
    Remove-Item -LiteralPath $snapWork -Recurse -Force -ErrorAction SilentlyContinue
    if ($null -ne $stateBefore) { [IO.File]::WriteAllText($stateFile, $stateBefore, (New-Object Text.UTF8Encoding($false))) }
    elseif (Test-Path -LiteralPath $stateFile) { Remove-Item -LiteralPath $stateFile -Force }
}

# ---------------------------------------------------------------- updates
Write-Host 'Updates'
. (Join-Path $PSScriptRoot '..\lib\Update.ps1')
$uc = Get-VdDefaultConfig
Assert-Equal 'default update channel' 'Release' $uc.Update.Channel
$us = Get-VdUpdateSource $uc
Assert-Equal 'GitHub source kind' 'github' $us.kind
Assert-Equal 'GitHub source channel' 'Release' $us.channel
$uc.Update.Channel = 'Branch'; $uc.Update.Source = 'https://github.com/example-org/example-repo.git'
$us = Get-VdUpdateSource $uc
Assert-Equal 'branch channel' 'Branch' $us.channel
Assert-Equal 'owner from a full address' 'example-org' $us.owner
Assert-Equal 'repository from a full address' 'example-repo' $us.repo
$uc.Update.Channel = 'Something else'
Assert-Equal 'unknown channel falls back to releases' 'Release' (Get-VdUpdateSource $uc).channel
$script:VdUpdPinned = @{ key = 'example-org/example-repo|Release|main'; use = 'abc'; at = [DateTime]::UtcNow.AddMinutes(-5) }
Assert-Equal 'a fresh check is reused for the install' 'abc' (Get-VdPinnedRef $uc (Get-VdUpdateSource $uc)).use
$script:VdUpdPinned = $null
$notes = Get-VdReleaseNotes "## 99.0.0`n- A new thing`n- Another`n## 0.1.0`n- Old"
Assert-Equal 'release notes: only newer versions' 1 $notes.Count
Assert-Equal 'release notes: items' 2 $notes[0].items.Count

# ---------------------------------------------------------------- alerts
Write-Host 'Alerts'
. (Join-Path $PSScriptRoot '..\lib\Events.ps1')
Assert-Equal 'watch patterns split on commas and lines' 3 @(ConvertTo-VdWatchPatterns "DC*, *SQL*`r`nSRV-0001").Count
Assert-True  'watch pattern matches without case' (Test-VdWatched 'dc01' @('DC*'))
Assert-True  'watch pattern does not match other names' (-not (Test-VdWatched 'WS-1' @('DC*', '*SQL*')))
Assert-True  'a bad watch pattern is refused' ([bool](Test-VdWatchText 'DC*; rm -rf /'))
Assert-True  'a good watch list passes' ($null -eq (Test-VdWatchText "DC*`nSQL-??"))
$ev = @{ id = 'abcdef012345'; at = '2026-01-02T03:04:05Z'; kind = 'kev-new'; sev = 'Critical'; title = 'New a|b = c'; cve = 'CVE-2026-0001'; dev = 'SRV-1'; n = 7 }
$cef = ConvertTo-VdSyslogLine $ev 'CEF'
Assert-True  'CEF line has the priority and the header' ($cef -match '^<130>[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d \S+ CEF:0\|Bworld\|Bworld Secure\|')
Assert-True  'CEF header escapes the bar' ($cef.Contains('|kev-new|New a\|b = c|10|'))
Assert-True  'CEF extension escapes the equals sign' ($cef.Contains('msg=New a|b \= c') -and $cef.Contains('cs1=CVE-2026-0001') -and $cef.Contains('dhost=SRV-1') -and $cef.Contains('cnt=7'))
$jl = ConvertTo-VdSyslogLine $ev 'JSON'
Assert-True  'JSON line carries the alert' ($jl -match ' BworldSecure: \{' -and $jl.Contains('"cve":"CVE-2026-0001"') -and $jl.Contains('"severity":"Critical"'))
$savedData = $script:VdData
$script:VdData = Join-Path ([IO.Path]::GetTempPath()) ('bws-ev-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $script:VdData | Out-Null
try {
    $acfg = Get-VdDefaultConfig
    $vo = @{ 'CVE-1' = @{ t = 'One'; sev = 'High' }; 'CVE-2' = @{ t = 'Two'; sev = 'Critical' }; 'CVE-3' = @{ t = 'Three'; sev = 'Medium'; epss = 0.9 }; 'CVE-4' = @{ t = 'Four'; sev = 'Low' }; 'CVE-5' = @{ t = 'Five'; sev = 'High' } }
    $cnt = { param($c) 3 }
    $e1 = Update-VdEvents $vo @{ kevDevices = 10 } @{ 'CVE-1' = 1; 'CVE-5' = 1 } @{} $cnt @{ 'DC1' = @() } @{} @() $acfg $false
    Assert-Equal 'first run gives one start alert' 'start' ([string]$e1[0].kind)
    $e2 = Update-VdEvents $vo @{ kevDevices = 40 } @{ 'CVE-1' = 1; 'CVE-2' = 1; 'CVE-3' = 1; 'CVE-4' = 1 } @{ 'CVE-1' = 1 } $cnt @{ 'DC1' = @('CVE-1') } @{ 'CVE-4' = 1 } @('SCCM was not read: timeout') $acfg $false
    $kinds = @($e2 | ForEach-Object { "$($_.kind):$($_.sev)" })
    Assert-True  'a CVE that became known exploited is critical' ($kinds -contains 'kev-added:Critical')
    Assert-Equal 'new critical and new likely exploited are high' 2 @($e2 | Where-Object { $_.kind -eq 'cve-new' -and $_.sev -eq 'High' }).Count
    Assert-Equal 'other new CVEs are one low alert' 1 @($e2 | Where-Object { $_.kind -eq 'cve-new' -and $_.sev -eq 'Low' }).Count
    Assert-True  'a fixed CVE is reported' (@($e2 | Where-Object { $_.kind -eq 'cve-fixed' }).Count -eq 1)
    Assert-True  'a rise in devices is reported' ($kinds -contains 'spike:High')
    Assert-True  'a watched device with a new known exploited CVE is critical' (@($e2 | Where-Object { $_.kind -eq 'watch' -and $_.sev -eq 'Critical' -and $_.dev -eq 'DC1' }).Count -eq 1)
    Assert-True  'a newly past due CVE is reported' ($kinds -contains 'past-due:Medium')
    Assert-True  'a source that was not read is reported' ($kinds -contains 'source:High')
    $e3 = Update-VdEvents $vo @{ kevDevices = 40 } @{ 'CVE-1' = 1; 'CVE-2' = 1; 'CVE-3' = 1; 'CVE-4' = 1 } @{ 'CVE-1' = 1 } $cnt @{ 'DC1' = @('CVE-1') } @{ 'CVE-4' = 1 } @() $acfg $false
    Assert-Equal 'a run with no change gives no alert' 0 @($e3).Count
    $allEv = @(Get-VdEvents $false)
    Assert-Equal 'alerts are kept between runs' (1 + @($e2).Count) $allEv.Count
    Assert-Equal 'marking as handled changes one alert' 1 (Set-VdEventAck @([string]$allEv[0].id) $true $false 90)
    Assert-True  'the handled alert is saved' ([bool](@(Get-VdEvents $false | Where-Object { $_['id'] -eq $allEv[0].id })[0]['ack']))
    Assert-Equal 'an unknown id changes nothing' 0 (Set-VdEventAck @('zzzzzzzzzzzz', '../x') $true $false 90)
    $acfg.Siem.WriteFile = $true
    [void](Send-VdSiemEvents $acfg $e2)
    $jf = Join-Path $script:VdData 'alerts.jsonl'
    Assert-True  'alerts are written as JSON lines' ((Test-Path $jf) -and @(Get-Content $jf).Count -eq @($e2 | Where-Object { $_.sev -ne 'Info' }).Count)
} finally {
    Remove-Item $script:VdData -Recurse -Force -ErrorAction SilentlyContinue
    $script:VdData = $savedData
}

# ---------------------------------------------------------------- code scan
Write-Host 'Code scan'
. (Join-Path $PSScriptRoot '..\lib\CodePack.ps1')
Assert-Equal 'package key: PyPI names are normalized' 'my-pkg-name' (ConvertTo-VdPackageKey 'PyPI' 'My_Pkg.Name')
Assert-Equal 'package key: other names are lower case' 'newtonsoft.json' (ConvertTo-VdPackageKey 'NuGet' 'Newtonsoft.Json')
$osv = ConvertFrom-VdJson '{"id":"GHSA-aaaa-bbbb-cccc","aliases":["CVE-2099-0001"],"summary":"Bad\tthing","database_specific":{"severity":"MODERATE"},"affected":[{"package":{"name":"Left_Pad","ecosystem":"PyPI"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.2.0"},{"introduced":"2.0.0"},{"last_affected":"2.1.0"}]},{"type":"GIT","events":[{"introduced":"abc"}]}]},{"package":{"name":"other","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}]}]}'
$orows = ConvertTo-VdOsvRows $osv 'PyPI' @{ 'CVE-2099-0001' = 1 }
Assert-Equal 'advisory rows: only the asked ecosystem' 1 $orows.Count
$orow = $orows['left-pad|CVE-2099-0001']
Assert-Equal 'advisory rows: ranges' '0~1.2.0~;2.0.0~~2.1.0' (@($orow.ranges) -join ';')
Assert-True  'advisory rows: severity, known exploited and a clean summary' ($orow.sev -eq 'Medium' -and $orow.kev -eq 1 -and $orow.sum -eq 'Bad thing')
Assert-Equal 'a withdrawn advisory gives no rows' 0 (ConvertTo-VdOsvRows (ConvertFrom-VdJson '{"id":"GHSA-x","withdrawn":"2024-01-01T00:00:00Z","affected":[{"package":{"name":"a","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}]}]}') 'npm' @{}).Count
Assert-True  'kit folder inside the tool folder is refused' ([bool](Test-VdKitPath (Join-Path $script:VdRoot 'kit')))
Assert-True  'kit folder: a relative path is refused' ([bool](Test-VdKitPath 'kit'))
Assert-True  'kit folder: a share passes' ($null -eq (Test-VdKitPath '\\server\share\CodeScan'))
Assert-True  'company code folders: a relative path is refused' ([bool](Test-VdCodeFoldersText "D:\Repos`nrepos"))
$cs = Join-Path ([IO.Path]::GetTempPath()) ('bws-code-' + [Guid]::NewGuid().ToString('N'))
try {
    foreach ($d in 'pack', 'work\js\.git', 'work\py', 'work\net\src', 'work\java', 'results') { New-Item -ItemType Directory -Path (Join-Path $cs $d) -Force | Out-Null }
    $nl = "`n"; $tb = "`t"
    [IO.File]::WriteAllText("$cs\pack\index.json", '{"made":"2026-01-01T00:00:00Z"}')
    [IO.File]::WriteAllText("$cs\pack\npm.tsv", ("lodash${tb}GHSA-1${tb}CVE-2099-0002${tb}High${tb}1${tb}0~4.17.21~${tb}Bad lodash$nl" + "evil-pkg${tb}MAL-1${tb}${tb}Malware${tb}0${tb}0~~${tb}Malicious package$nl" + "pre${tb}GHSA-2${tb}${tb}Low${tb}0${tb}0~1.0.0~${tb}Pre$nl" + "newer${tb}GHSA-3${tb}${tb}Low${tb}0${tb}0~1.9.0~${tb}Newer$nl" + "exact${tb}MAL-2${tb}${tb}Malware${tb}0${tb}=3.3.6${tb}Malicious package$nl"))
    [IO.File]::WriteAllText("$cs\pack\pypi.tsv", ("my-lib${tb}GHSA-4${tb}CVE-2099-0003${tb}Critical${tb}0${tb}0~2.0~${tb}Bad lib$nl" + "post${tb}GHSA-5${tb}${tb}Low${tb}0${tb}0~2.0.0~${tb}Post$nl"))
    [IO.File]::WriteAllText("$cs\pack\nuget.tsv", "some.package${tb}GHSA-6${tb}CVE-2099-0004${tb}High${tb}0${tb}3.0.0~3.1.1~${tb}Bad package$nl")
    [IO.File]::WriteAllText("$cs\pack\maven.tsv", "com.example:lib${tb}GHSA-7${tb}CVE-2099-0005${tb}High${tb}0${tb}0~32.0.0-android~${tb}Bad jar$nl")
    [IO.File]::WriteAllText("$cs\work\js\package-lock.json", '{"lockfileVersion":3,"packages":{"":{"name":"x"},"node_modules/lodash":{"version":"4.17.15"},"node_modules/a/node_modules/evil-pkg":{"version":"1.0.0"},"node_modules/pre":{"version":"1.0.0-rc.1"},"node_modules/newer":{"version":"1.10.0"},"node_modules/exact":{"version":"3.3.7"},"node_modules/fine":{"version":"1.0.0"}}}')
    [IO.File]::WriteAllText("$cs\work\js\.git\config", "[remote ""origin""]`n`turl = https://someone:" + 'tok' + "123@git.example.com/team/js.git`n[remote ""mine""]`n`turl = git@github.com:someone/js.git`n")
    $fakeKey = 'AKIA' + 'ABCDEFGHIJKLMNOP'
    [IO.File]::WriteAllText("$cs\work\js\config.js", "const a = 1;`nconst key = ""$fakeKey"";`nconst password = ""your-password-here-example"";`n")
    [IO.File]::WriteAllText("$cs\work\py\requirements.txt", "My_Lib==1.9.9`npost==2.0.0.post1`nunpinned`n")
    [IO.File]::WriteAllText("$cs\work\net\src\Api.csproj", '<Project><ItemGroup><PackageReference Include="Some.Package" Version="3.1.0" /><PackageReference Include="Fine.Package" Version="1.0.0" /></ItemGroup></Project>')
    [IO.File]::WriteAllText("$cs\work\java\pom.xml", '<project><properties><lib.version>31.1-jre</lib.version></properties><dependencies><dependency><groupId>com.example</groupId><artifactId>lib</artifactId><version>${lib.version}</version></dependency></dependencies></project>')
    $scan = & (Join-Path $PSScriptRoot '..\codescan\Scan-Code.ps1') -Path "$cs\work" -Pack "$cs\pack" -Out "$cs\results" -Sbom "$cs\sbom" -Quiet -PassThru
    $byName = @{}; foreach ($p in $scan.projects) { $byName[$p.name] = $p }
    Assert-Equal 'scan: four projects found under one folder' 4 @($scan.projects).Count
    $js = $byName['js']; $jsf = @{}; foreach ($f in $js.findings) { $jsf[$f.pkg] = $f }
    Assert-True  'scan: a vulnerable npm library is found with its fix' ($jsf['lodash'].fix -eq '4.17.21' -and $jsf['lodash'].kev -eq 1 -and $jsf['lodash'].cve -eq 'CVE-2099-0002')
    Assert-True  'scan: a malicious package inside another package is found' ($jsf['evil-pkg'].t -eq 'malware')
    Assert-True  'scan: a pre-release is older than its release' ($null -ne $jsf['pre'])
    Assert-True  'scan: 1.10.0 is newer than 1.9.0' ($null -eq $jsf['newer'])
    Assert-True  'scan: a malicious version is matched exactly' ($null -eq $jsf['exact'])
    Assert-True  'scan: a key in the code is found without its value' ($jsf['AWS access key'].line -eq 2 -and -not ((ConvertTo-VdJson $scan).Contains($fakeKey)))
    Assert-Equal 'scan: a placeholder password is not reported' 1 @($js.findings | Where-Object { $_.t -eq 'secret' }).Count
    Assert-Equal 'scan: the git address loses its sign-in' 'git.example.com/team/js' $js.remote
    Assert-Equal 'scan: every place the project is pushed to is listed' 'git.example.com/team/js,github.com/someone/js' (@($js.remotes) -join ',')
    Assert-True  'scan: the library list has every library and version' (@($js.libs).Count -eq 6 -and @($js.libs) -contains 'npm|lodash|4.17.15' -and @($js.libs) -contains 'npm|fine|1.0.0')
    $cdx = if (Test-Path "$cs\sbom\js.cdx.json") { ConvertFrom-VdJson ([IO.File]::ReadAllText("$cs\sbom\js.cdx.json")) } else { $null }
    Assert-True  'scan: -Sbom saves a CycloneDX file for each project' ($cdx -and $cdx['bomFormat'] -eq 'CycloneDX' -and @($cdx['components']).Count -eq 6 -and @(Get-ChildItem "$cs\sbom" -Filter '*.cdx.json').Count -eq 4)
    Assert-True  'scan: the CycloneDX file has package addresses' (@($cdx['components'] | Where-Object { $_['purl'] -eq 'pkg:npm/lodash@4.17.15' }).Count -eq 1)
    $py = $byName['py']
    Assert-True  'scan: a Python name is matched in any spelling' (@($py.findings | Where-Object { $_.pkg -eq 'My_Lib' -and $_.sev -eq 'Critical' }).Count -eq 1)
    Assert-True  'scan: a post release is not older than its release' (@($py.findings | Where-Object { $_.pkg -eq 'post' }).Count -eq 0)
    Assert-True  'scan: a NuGet library inside its range is found' (@($byName['net\src'].findings | Where-Object { $_.pkg -eq 'Some.Package' -and $_.fix -eq '3.1.1' }).Count -eq 1)
    Assert-True  'scan: a Maven version from a property is found' (@($byName['java'].findings | Where-Object { $_.pkg -eq 'com.example:lib' }).Count -eq 1)
    $rf = @(Get-ChildItem "$cs\results" -Filter '*.json')
    Assert-Equal 'scan: one result file is saved' 1 $rf.Count
    $agg = New-VdCodeLibAgg
    $back = @(Get-VdCodeResults "$cs\results" 90 $agg)
    Assert-True  'results: the saved file is read back' ($back.Count -eq 1 -and @($back[0].projects).Count -eq 4)
    [IO.File]::WriteAllText("$cs\results\bad.json", '{"computer":"<script>x</script>","at":"2026-12-01T00:00:00Z","projects":[{"name":"p","path":"c:\\p","findings":[{"t":"hack","sev":"x"},{"t":"vuln","sev":"<b>","pkg":"a","cve":"not-a-cve","line":"abc"}]}]}')
    [IO.File]::WriteAllText("$cs\results\junk.json", 'not json')
    $bad = @(Get-VdCodeResults "$cs\results" 3650 | Where-Object { $_.computer -like '*script*' })
    Assert-True  'results: unknown finding kinds are dropped and values are cleaned' ($bad.Count -eq 1 -and @($bad[0].projects[0].findings).Count -eq 1 -and $bad[0].projects[0].findings[0].sev -eq 'Unknown' -and $bad[0].projects[0].findings[0].cve -eq '')
    $savedData2 = $script:VdData; $script:VdData = $cs
    try {
        . (Join-Path $PSScriptRoot '..\lib\Events.ps1')
        $ca = Get-VdCodeAlerts $back $false
        Assert-Equal 'code alerts: one for the known exploited library, one for the malicious package' 2 @($ca).Count
        Assert-Equal 'code alerts: nothing new on the next run' 0 @(Get-VdCodeAlerts $back $false).Count
        # Approved places for code.
        Assert-Equal 'approved places: an address is cleaned' 'github.com/contoso' (@(ConvertTo-VdCodeHosts "https://GitHub.com/Contoso/`n") -join ',')
        Assert-True  'approved places: a project of the organisation passes' (Test-VdCodeApproved 'github.com/contoso/app' @('github.com/contoso'))
        Assert-True  'approved places: a name that only starts the same does not pass' (-not (Test-VdCodeApproved 'github.com/contoso-evil/app' @('github.com/contoso')))
        Assert-True  'approved places: * stands for any text' ((Test-VdCodeApproved 'git.contoso.com/team/app' @('*.contoso.com')) -and -not (Test-VdCodeApproved 'git.example.com/team/app' @('*.contoso.com')))
        Assert-True  'approved places: text that is not a host is refused' ([bool](Test-VdCodeHostsText 'not a host!') -and $null -eq (Test-VdCodeHostsText "github.com/contoso`ndev.azure.com/contoso"))
        $bjs = @($back[0].projects | Where-Object { $_.name -eq 'js' })[0]
        Assert-Equal 'approved places: nothing is marked with an empty list' 0 (Set-VdCodeWhere $back @())
        Assert-Equal 'approved places: one project has a second place that is not approved' 1 (Set-VdCodeWhere $back @('git.example.com/team'))
        Assert-True  'approved places: the project is marked with that place' ($bjs.out -eq 1 -and $bjs.outAt -eq 'github.com/someone/js')
        $oa = @(Get-VdCodeAlerts $back $false)
        Assert-True  'code alerts: a project outside the approved places gives one high alert' ($oa.Count -eq 1 -and $oa[0].sev -eq 'High' -and $oa[0].title -like '*github.com/someone/js*')
        # The library list: who uses a library.
        Write-VdCodeData $back $null $false @() @('git.example.com/team') $agg
        $saved = ConvertFrom-VdJson ([IO.File]::ReadAllText("$cs\code.json"))
        Assert-True  'library list: the page data has no library lists, only their size' (-not ([IO.File]::ReadAllText("$cs\code.json")).Contains('npm|lodash') -and @($saved['sets'][0]['projects'] | Where-Object { $_['ln'] -eq 6 }).Count -eq 1)
        $hit = Find-VdCodeLibs 'LODASH'
        Assert-True  'library list: a library is found in any letter case, with its project' (@($hit.items).Count -eq 1 -and $hit.items[0].ver -eq '4.17.15' -and @($hit.items[0].p) -contains $bjs.i)
        Assert-Equal 'library list: a version narrows the search' 1 @((Find-VdCodeLibs 'lodash 4.17').items).Count
        Assert-Equal 'library list: another version gives nothing' 0 @((Find-VdCodeLibs 'lodash@5').items).Count
        Assert-Equal 'library list: every library of one project' 6 @((Find-VdCodeLibs '' $bjs.i 5000).items).Count
        [IO.File]::WriteAllText("$cs\results\libs.json", '{"computer":"PC9","at":"2026-12-01T00:00:00Z","projects":[{"name":"p","path":"c:\\p","libs":["npm|ok|1.0.0","<script>","x|y",12,"npm|bad\u0001name|1.0"]}]}')
        $agg2 = New-VdCodeLibAgg
        $l9 = @(Get-VdCodeResults "$cs\results" 3650 $agg2 | Where-Object { $_.computer -eq 'PC9' })
        Assert-True  'library list: entries that are not a library are dropped' ($l9.Count -eq 1 -and $l9[0].projects[0].ln -eq 2 -and $agg2.libs.ContainsKey('npm|ok|1.0.0'))
    } finally { $script:VdData = $savedData2 }
} finally { Remove-Item $cs -Recurse -Force -ErrorAction SilentlyContinue }

# ---------------------------------------------------------------- API and MCP
Write-Host 'API and MCP'
$as = Join-Path ([IO.Path]::GetTempPath()) ("bws-api-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $as -Force | Out-Null
$savedData3 = $script:VdData
try {
    $script:VdData = $as
    . (Join-Path $PSScriptRoot '..\lib\Query.ps1')
    . (Join-Path $PSScriptRoot '..\lib\ApiAccess.ps1')
    . (Join-Path $PSScriptRoot '..\lib\ApiTools.ps1')
    $now = (Get-Date).ToUniversalTime()
    $fx = @{
        devices = @(
            @{ n = 'SRV-APP-01'; g = @(0, 1, 2); ls = $now.ToString('o'); srv = $true; os = 'Windows Server 2022'; u = 'CONTOSO\admin1'; own = 'Dana Fox'; src = @('sccm') }
            @{ n = 'WS-0002'; g = @(0); ls = $now.ToString('o'); srv = $false; os = 'Windows 11'; u = 'CONTOSO\user2'; own = 'Sam Lee'; src = @('intune') }
            @{ n = 'WS-OLD'; g = @(0, 1, 2); ls = $now.AddDays(-90).ToString('o'); srv = $false; os = 'Windows 10'; u = ''; own = ''; src = @('sccm') }
        )
        groups = @(
            @{ k = 'app'; l = '7-Zip 23.01'; prod = '7-Zip'; v = '23.01'; fix = 'Update to 24.09 or later'; c = @('CVE-2099-1000'); p = @() }
            @{ k = 'os'; l = 'Windows Server 2022'; prod = 'Windows Server 2022'; v = '10.0.20348.1'; fix = ''; kb = '5009999'; st = 'behind'; c = @('CVE-2099-2000'); p = @() }
            @{ k = 'app'; l = 'Fabrikam Viewer 4.2'; prod = 'Fabrikam Viewer'; v = '4.2.0'; fix = 'Update to the latest vendor release'; c = @(); p = @('CVE-2099-3000', 'CVE-2099-1000') }
        )
        vulns = @{
            'CVE-2099-1000' = @{ t = '7-Zip flaw'; sev = 'High'; cvss = 7.8; epss = 0.1; pct = 0.9; kev = $null; x = $false; kb = @(); prod = '7-Zip'; pub = '2099-01-01T00:00:00'; desc = 'A test flaw.' }
            'CVE-2099-3000' = @{ t = 'Fabrikam Viewer flaw'; sev = 'Critical'; cvss = 9.0; epss = 0.2; pct = 0.9; kev = $null; x = $false; kb = @(); prod = ''; pub = '2099-01-20T00:00:00'; desc = 'A record with no version.' }
            'CVE-2099-2000' = @{ t = 'Windows flaw'; sev = 'Critical'; cvss = 9.8; epss = 0.5; pct = 0.99; kev = @{ d = '2099-02-01'; r = 'Known'; act = 'Apply updates' }; x = $true; kb = @('5009999'); prod = 'Windows Server 2022'; pub = '2099-01-15T00:00:00'; desc = '' }
        }
        meta = @{ generated = $now.ToString('yyyy-MM-ddTHH:mm:ssZ'); demo = $true; staleDays = 30; summary = @{ devices = 2; cves = 2 } }
    }
    [IO.File]::WriteAllText("$as\latest.js", 'window.VULNDASH = ' + (ConvertTo-VdJson $fx) + ';')

    # Keys: only a hash is saved, and a removed key stops working.
    $k1 = New-VdApiKey 'Unit test all' $false @('vuln', 'alerts', 'code')
    $k2 = New-VdApiKey 'Unit test masked' $true @('vuln')
    $raw = [IO.File]::ReadAllText("$as\api-keys.json")
    Assert-True  'keys: a key starts with bws_ and is long' ($k1.key -clike 'bws_*' -and $k1.key.Length -ge 40)
    Assert-True  'keys: the file holds the hash, never the key' ($raw.Contains((Get-VdApiKeyHash $k1.key)) -and -not $raw.Contains($k1.key))
    Assert-Equal 'keys: the file lists both keys' 2 @((ConvertFrom-VdJson $raw)['list']).Count
    Assert-Equal 'keys: a valid key is known by name' 'Unit test all' (Test-VdApiKey $k1.key).name
    Assert-True  'keys: a wrong key is refused' ($null -eq (Test-VdApiKey ($k1.key + 'x')))
    Assert-True  'keys: an empty key is refused' ($null -eq (Test-VdApiKey ''))
    $dup = ''; try { New-VdApiKey 'Unit test all' $false @('vuln') | Out-Null } catch { $dup = $_.Exception.Message }
    Assert-True  'keys: the same name twice is refused' ($dup -like '*exists already*')
    $bad = ''; try { New-VdApiKey '<script>' $false @('vuln') | Out-Null } catch { $bad = $_.Exception.Message }
    Assert-True  'keys: a name with markup is refused' ([bool]$bad)
    $none = ''; try { New-VdApiKey 'No areas' $false @('everything') | Out-Null } catch { $none = $_.Exception.Message }
    Assert-True  'keys: a key that may read nothing is refused' ([bool]$none)
    Assert-True  'keys: the list for the page has no hash' (-not (ConvertTo-VdJson @{ apiKeys = @(Get-VdApiKeyList) }).Contains((Get-VdApiKeyHash $k1.key)))
    $all = @{ name = 'key: all'; mask = $false; areas = @('vuln', 'alerts', 'code') }
    $msk = @{ name = 'key: masked'; mask = $true; areas = @('vuln') }

    # The data: stale devices are left out, counts agree.
    $sm = Invoke-VdApiTool 'summary' @{} $all
    Assert-Equal 'summary: answers' 200 $sm.status
    Assert-True  'summary: says the data is demo data, with the device count' ($sm.data.demoData -eq $true -and $sm.data.devices -eq 2)
    $dv = Invoke-VdApiTool 'search_devices' @{} $all
    Assert-Equal 'devices: the device not seen for 90 days is left out' 2 $dv.data.total
    $vl = Invoke-VdApiTool 'search_vulnerabilities' @{ known_exploited = 'true' } $all
    Assert-True  'vulnerabilities: the known exploited filter gives one CVE on one device' ($vl.data.total -eq 1 -and $vl.data.items[0].id -eq 'CVE-2099-2000' -and $vl.data.items[0].devices -eq 1)
    $one = Invoke-VdApiTool 'get_vulnerability' @{ id = 'cve-2099-1000' } $all
    Assert-True  'vulnerability: found in any letter case, with its two devices' ($one.status -eq 200 -and @($one.data.deviceNames).Count -eq 2 -and @($one.data.deviceNames) -contains 'WS-0002')
    Assert-Equal 'vulnerability: an unknown id gives 404' 404 (Invoke-VdApiTool 'get_vulnerability' @{ id = 'CVE-1999-0001' } $all).status
    Assert-Equal 'a missing needed value gives 400' 400 (Invoke-VdApiTool 'get_vulnerability' @{} $all).status
    Assert-Equal 'a limit that is not a number gives 400' 400 (Invoke-VdApiTool 'search_devices' @{ limit = 'many' } $all).status
    Assert-Equal 'an unknown tool gives 404' 404 (Invoke-VdApiTool 'delete_everything' @{} $all).status
    Assert-Equal 'a key without the code area gets 403 on a code tool' 403 (Invoke-VdApiTool 'find_library' @{ q = 'lodash' } $msk).status
    $ps = Invoke-VdApiTool 'possible_matches' @{ include_devices = 'true' } $all
    Assert-True  'possible: one CVE on one device, not confirmed' ($ps.status -eq 200 -and $ps.data.total -eq 1 -and $ps.data.items[0].id -eq 'CVE-2099-3000' -and $ps.data.items[0].devicesToCheck -eq 1 -and $ps.data.items[0].confirmed -eq $false)
    Assert-True  'possible: the software, its version and the device are named' ($ps.data.items[0].software[0].product -eq 'Fabrikam Viewer' -and $ps.data.items[0].software[0].version -eq '4.2.0' -and @($ps.data.items[0].deviceNames) -contains 'SRV-APP-01' -and @($ps.data.items[0].deviceNames).Count -eq 1)
    Assert-True  'possible: a device with a confirmed match for the CVE is not listed again' (@($ps.data.items | Where-Object { $_.id -eq 'CVE-2099-1000' }).Count -eq 0)
    Assert-Equal 'possible: a search that fits nothing gives nothing' 0 (Invoke-VdApiTool 'possible_matches' @{ q = 'no such software' } $all).data.total
    Assert-Equal 'possible: a search by software name finds it' 1 (Invoke-VdApiTool 'possible_matches' @{ q = 'fabrikam' } $all).data.total
    Assert-True  'possible: masked names for a masked key' (@((Invoke-VdApiTool 'possible_matches' @{ include_devices = 'true' } $msk).data.items[0].deviceNames)[0] -cmatch '^device-[0-9a-f]{10}$')
    Assert-True  'possible: never counted as a vulnerability' ((Invoke-VdApiTool 'search_vulnerabilities' @{ q = 'CVE-2099-3000' } $all).data.total -eq 0 -and (Invoke-VdApiTool 'search_devices' @{ q = 'SRV-APP-01' } $all).data.items[0].vulnerabilities -eq 2)
    $pv = Invoke-VdApiTool 'get_vulnerability' @{ id = 'CVE-2099-3000' } $all
    Assert-True  'possible: the CVE answer says 0 devices and 1 possible' ($pv.status -eq 200 -and $pv.data.devices -eq 0 -and $pv.data.possibleDevices -eq 1)
    $ff = Invoke-VdApiTool 'fix_first' @{} $all
    Assert-True  'fix first: the action with a known exploited CVE is first' ($ff.status -eq 200 -and @($ff.data.items).Count -ge 1 -and $ff.data.items[0].knownExploitedVulnerabilities -eq 1 -and $ff.data.items[0].devices -eq 1)

    # Masked names.
    $mdv = Invoke-VdApiTool 'search_devices' @{} $msk
    $mj = ConvertTo-VdJson $mdv.data
    Assert-True  'masked: names look like device- plus ten characters' (@($mdv.data.items | Where-Object { $_.name -cmatch '^device-[0-9a-f]{10}$' }).Count -eq 2 -and $mdv.data.namesMasked -eq $true)
    Assert-True  'masked: no real name, user or owner in the answer' (-not ($mj -match 'SRV-APP-01|WS-0002|CONTOSO|Dana Fox|Sam Lee'))
    $mn = Get-VdMaskName 'SRV-APP-01'
    Assert-Equal 'masked: the same device always gets the same name' $mn (Get-VdMaskName 'srv-app-01')
    Assert-Equal 'masked: the administrator can look up the real name' 'SRV-APP-01' (Find-VdMaskedName $mn)
    Assert-Equal 'masked: a masked name works to ask for the device' 200 (Invoke-VdApiTool 'get_device' @{ name = $mn } $msk).status
    Assert-Equal 'masked: a real name gives nothing to a masked key' 404 (Invoke-VdApiTool 'get_device' @{ name = 'SRV-APP-01' } $msk).status
    Assert-True  'masked: a masked vulnerability answer has no real name' (-not ((ConvertTo-VdJson (Invoke-VdApiTool 'get_vulnerability' @{ id = 'CVE-2099-1000' } $msk).data) -match 'SRV-APP-01|WS-0002|CONTOSO'))

    # Every tool only reads, and every tool has a path.
    Assert-Equal 'tools: ten tools' 10 @($script:VdApiTools).Count
    Assert-True  'tools: every tool has a name, an area, a path and a description' (@($script:VdApiTools | Where-Object { $_.name -cmatch '^[a-z_]+$' -and $script:VdApiAreas -contains $_.area -and $_.path -like '/v1/*' -and $_.desc }).Count -eq 10)
    Assert-True  'tools: no tool name sounds like a change' (@($script:VdApiTools | Where-Object { $_.name -match 'set|add|delete|remove|update|create|write|run' }).Count -eq 0)
    $hit = Resolve-VdApiPath '/v1/vulnerabilities/CVE-2099-1000' @{}
    Assert-True  'paths: an id in the path reaches the right tool' ($hit -and $hit.tool.name -eq 'get_vulnerability')
    Assert-True  'paths: an unknown path reaches nothing' ($null -eq (Resolve-VdApiPath '/v1/secrets' @{}))
    $oa = ConvertTo-VdJson (Get-VdOpenApi 'https://server.example:5529')
    Assert-True  'OpenAPI: lists the paths and the key' ($oa.Contains('/v1/vulnerabilities') -and $oa.Contains('/v1/fixfirst') -and $oa -match 'bearer')

    # MCP.
    $init = Invoke-VdMcp '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}' $all
    $ij = ConvertFrom-VdJson $init.body
    Assert-True  'MCP: initialize answers with the version asked for' ($init.status -eq 200 -and $ij['result']['protocolVersion'] -eq '2025-06-18' -and $ij['result']['serverInfo']['name'])
    $init2 = ConvertFrom-VdJson (Invoke-VdMcp '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"1999-01-01","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}' $all).body
    Assert-Equal 'MCP: an unknown version gets the newest one' $script:VdMcpVersions[0] $init2['result']['protocolVersion']
    Assert-Equal 'MCP: a notification gets 202' 202 (Invoke-VdMcp '{"jsonrpc":"2.0","method":"notifications/initialized"}' $all).status
    Assert-Equal 'MCP: the tool list has every tool for a full key' 10 @((ConvertFrom-VdJson (Invoke-VdMcp '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' $all).body)['result']['tools']).Count
    $tl = @((ConvertFrom-VdJson (Invoke-VdMcp '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' $msk).body)['result']['tools'])
    Assert-True  'MCP: a key sees only the tools of its areas' ($tl.Count -gt 0 -and $tl.Count -lt 10 -and @($tl | Where-Object { $_['name'] -eq 'find_library' }).Count -eq 0)
    Assert-True  'MCP: every tool says it only reads' (@($tl | Where-Object { $_['annotations'] -and $_['annotations']['readOnlyHint'] -eq $true -and $_['inputSchema']['type'] -eq 'object' }).Count -eq $tl.Count)
    $call = ConvertFrom-VdJson (Invoke-VdMcp '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"search_devices","arguments":{"limit":1}}}' $all).body
    Assert-True  'MCP: a tool call gives text and structured content' ($call['result']['content'][0]['type'] -eq 'text' -and $call['result']['structuredContent']['count'] -eq 1 -and -not $call['result']['isError'])
    $deny = ConvertFrom-VdJson (Invoke-VdMcp '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"find_library","arguments":{"q":"x"}}}' $msk).body
    Assert-True  'MCP: a tool outside the key areas gives an error result' ($deny['result']['isError'] -eq $true)
    Assert-Equal 'MCP: an unknown method gives -32601' -32601 (ConvertFrom-VdJson (Invoke-VdMcp '{"jsonrpc":"2.0","id":5,"method":"resources/write"}' $all).body)['error']['code']
    Assert-Equal 'MCP: text that is not JSON gives -32700' -32700 (ConvertFrom-VdJson (Invoke-VdMcp '{not json' $all).body)['error']['code']
    Assert-Equal 'MCP: ping answers' 5 (ConvertFrom-VdJson (Invoke-VdMcp '{"jsonrpc":"2.0","id":5,"method":"ping"}' $all).body)['id']

    # CSV.
    $csv = ConvertTo-VdApiCsv @(@{ name = '=cmd|x'; note = 'a "b", c'; n = 3; ok = $true })
    Assert-True  'CSV: a cell that starts like a formula gets a quote mark in front' ($csv.Contains("'=cmd|x"))
    Assert-True  'CSV: quotes and commas are wrapped' ($csv.Contains('"a ""b"", c"'))
    Assert-True  'CSV: true is Yes' ($csv.Contains("`nYes,") -or $csv.Contains(',Yes'))

    # Allowed addresses.
    $rules = @(ConvertTo-VdIpRules "10.20.0.0/16`n192.168.5.7")
    Assert-True  'addresses: inside a range passes' (Test-VdIpAllowed ([Net.IPAddress]::Parse('10.20.99.1')) $rules)
    Assert-True  'addresses: one address passes' (Test-VdIpAllowed ([Net.IPAddress]::Parse('192.168.5.7')) $rules)
    Assert-True  'addresses: outside every range is refused' (-not (Test-VdIpAllowed ([Net.IPAddress]::Parse('10.21.0.1')) $rules))
    Assert-True  'addresses: an IPv6 address is refused when a list is set' (-not (Test-VdIpAllowed ([Net.IPAddress]::Parse('fd00::1')) $rules))
    Assert-True  'addresses: this computer always passes' (Test-VdIpAllowed ([Net.IPAddress]::Parse('127.0.0.1')) $rules)
    Assert-True  'addresses: an empty list allows all' (Test-VdIpAllowed ([Net.IPAddress]::Parse('8.8.8.8')) @())
    Assert-True  'addresses: a wrong line is reported' ([bool](Test-VdIpRulesText "10.20.0.0/16`nnot-an-address"))
    Assert-True  'addresses: a good list passes the check' ($null -eq (Test-VdIpRulesText "10.20.0.0/16`n10.1.2.3"))

    # Real names or masked names can be switched for a key at any time.
    Set-VdApiKeyMask $k2.id $false
    $sw1 = Test-VdApiKey $k2.key
    Assert-True  'names: a key switched to real names gets real names' ($sw1.mask -eq $false -and (Invoke-VdApiTool 'search_devices' @{} @{ name = 'k'; mask = [bool]$sw1.mask; areas = @($sw1.areas) }).data.items[0].name -notlike 'device-*')
    Set-VdApiKeyMask $k2.id $true
    Assert-True  'names: and back to masked names' ((Test-VdApiKey $k2.key).mask -eq $true)
    Assert-True  'names: the switch keeps the key and its areas' ((Test-VdApiKey $k2.key).name -eq 'Unit test masked' -and @((Test-VdApiKey $k2.key).areas).Count -eq 1)
    $nokey = ''; try { Set-VdApiKeyMask 'nothere' $false } catch { $nokey = $_.Exception.Message }
    Assert-True  'names: an unknown key is refused' ([bool]$nokey)
    # The bridge for AI tools that start a program.
    $br = [IO.File]::ReadAllText((Join-Path $PSScriptRoot '..\web\mcp-bridge.ps1'))
    Assert-True  'bridge: refuses to send a key over plain HTTP to another computer' ($br.Contains("use an https:// address"))
    $bp = Start-Process -FilePath (Get-Process -Id $PID).Path -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ('"' + (Join-Path $root 'web\mcp-bridge.ps1') + '"'), '-Url', 'http://server.example:5529/mcp', '-Key', 'bws_x') -WindowStyle Hidden -Wait -PassThru
    Assert-Equal 'bridge: ends with code 2 for such an address' 2 $bp.ExitCode

    # ---- Live check: the comparison of a device answer with the inventory.
    . (Join-Path $PSScriptRoot '..\lib\LiveScan.ps1')
    $lm = Get-VdQueryModel
    $li = [int]$lm.nameIdx['SRV-APP-01']
    $ok = @{ n = 'SRV-APP-01'; status = 'ok'; why = ''; ip = '10.0.0.1'; ms = 100; os = 'Windows Server 2022'; boot = ''; kbs = @(); apps = @(@{ name = '7-Zip 23.01 (x64)'; ver = '23.01' }); build = '10.0.20348.1' }
    $c1 = Compare-VdLiveDevice $lm $li $ok
    Assert-Equal 'live: the same build and version agree with the inventory' 'same' $c1.res
    Assert-Equal 'live: the Windows build and the program are both compared, the possible match is not' 2 @($c1.items).Count
    $f2 = $ok.Clone(); $f2.build = '10.0.20348.9'
    $c2 = Compare-VdLiveDevice $lm $li $f2
    Assert-True  'live: a newer build than the inventory means the inventory is old' ($c2.res -eq 'old' -and @($c2.items | Where-Object { $_.k -eq 'os' })[0].res -eq 'newer')
    $f3 = $ok.Clone(); $f3.build = '10.0.20348.0'
    Assert-Equal 'live: an older build than the inventory is a miss' 'missed' (Compare-VdLiveDevice $lm $li $f3).res
    $f4 = $ok.Clone(); $f4.apps = @(@{ name = '7-Zip 24.09 (x64)'; ver = '24.09' })
    $i4 = @((Compare-VdLiveDevice $lm $li $f4).items | Where-Object { $_.k -eq 'app' })[0]
    Assert-True  'live: the fixed version on the device counts as fixed' ($i4.res -eq 'newer' -and $i4.done -eq $true -and $i4.fix -eq '24.09')
    $f5 = $ok.Clone(); $f5.apps = @(@{ name = '7-Zip 23.50'; ver = '23.50' })
    $i5 = @((Compare-VdLiveDevice $lm $li $f5).items | Where-Object { $_.k -eq 'app' })[0]
    Assert-True  'live: newer but below the fix is not fixed' ($i5.res -eq 'newer' -and $i5.done -eq $false)
    $f6 = $ok.Clone(); $f6.apps = @()
    Assert-Equal 'live: a program that is not found cannot be compared' 'na' @((Compare-VdLiveDevice $lm $li $f6).items | Where-Object { $_.k -eq 'app' })[0].res
    $f7 = $ok.Clone(); $f7.apps = @(@{ name = '7-Zip Extra Tools'; ver = '99.0' }, @{ name = '7-Zip'; ver = '23.01' })
    Assert-Equal 'live: the exact program name wins over a longer one' 'same' @((Compare-VdLiveDevice $lm $li $f7).items | Where-Object { $_.k -eq 'app' })[0].res
    $f8 = $ok.Clone(); $f8.build = '10.0.20348'
    Assert-Equal 'live: a build without its last part cannot be compared' 'na' @((Compare-VdLiveDevice $lm $li $f8).items | Where-Object { $_.k -eq 'os' })[0].res
    $c9 = Compare-VdLiveDevice $lm $li @{ n = 'SRV-APP-01'; status = 'offline'; why = 'No answer.'; ip = ''; ms = 2000; os = ''; boot = ''; kbs = @(); apps = @(); build = '' }
    Assert-True  'live: a device that is off gives no answer and no lines' ($c9.res -eq 'noanswer' -and @($c9.items).Count -eq 0)
    Assert-True  'live: the products to look for come from the device' (@(Get-VdLiveWanted $lm $li) -contains '7-Zip')
    Assert-Equal 'live: a device that still has the vulnerable version is still vulnerable' 'bad' $c1.state
    $fa = $ok.Clone(); $fa.reboot = @('Windows Update')
    $ca = Compare-VdLiveDevice $lm $li $fa
    Assert-True  'live: still vulnerable with a restart waiting means restart needed' ($ca.state -eq 'reboot' -and @($ca.reboot).Count -eq 1)
    $osFix = ''; foreach ($gi in $lm.devs[$li]['g']) { $g = $lm.grp[[int]$gi]; if ($g['k'] -eq 'os' -and [string]$g['fix'] -match 'build ([\d.]+) or later') { $osFix = $Matches[1] } }
    $fb = $ok.Clone(); $fb.apps = @(@{ name = '7-Zip 24.09 (x64)'; ver = '24.09' }); if ($osFix) { $fb.build = $osFix }
    $cb = Compare-VdLiveDevice $lm $li $fb
    $osDone = [bool]@($cb.items | Where-Object { $_.k -eq 'os' })[0].done
    Assert-Equal 'live: a device is fixed only when every line has its fix' $(if ($osDone) { 'fixed' } else { 'bad' }) $cb.state
    $fc = $fb.Clone(); $fc.reboot = @('SCCM client')
    Assert-True  'live: a fixed device stays fixed while a restart waits' ((Compare-VdLiveDevice $lm $li $fc).state -ne 'reboot' -or -not $osDone)
    Assert-Equal 'live: a device that gives no answer has no patch state' '' $c9.state
    $vbs = Get-Content -Raw (Join-Path $root 'web\detect.js')
    Assert-True  'live: the SCCM script asks for inventory and an update scan, and nothing else' ($vbs -match 'BWS_SCCM_VBS' -and $vbs -match 'TriggerSchedule' -and @([regex]::Matches($vbs.Substring($vbs.IndexOf('BWS_SCCM_VBS')), '\{00000000-0000-0000-0000-\d{12}\}')).Count -eq 4 -and $vbs.Substring($vbs.IndexOf('BWS_SCCM_VBS')) -notmatch 'Win32_Process|\.Run |\.Exec\(|InstallUpdates|Reboot|Shutdown')
    Assert-True  'live: plain computer names pass' ((Test-VdLiveName 'SRV-APP-01') -and (Test-VdLiveName 'pc1.corp.example'))
    Assert-True  'live: names with spaces, paths or commands are refused' (-not ((Test-VdLiveName 'a b') -or (Test-VdLiveName '..\share') -or (Test-VdLiveName 'pc;calc') -or (Test-VdLiveName '-pc') -or (Test-VdLiveName '') -or (Test-VdLiveName 'pc/x')))
    $dc2 = Get-VdDefaultConfig
    Assert-True  'live: off in a new install' ($dc2.Live.Enabled -eq $false -and $dc2.Live.MaxDevices -eq 500 -and $dc2.Live.Threads -eq 30)
    Assert-True  'live: a check does not start while it is switched off' ((Start-VdLiveScan $dc2 @('SRV-APP-01') 't').error -like '*switched off*')
    $on = Get-VdDefaultConfig; $on.Live.Enabled = $true; $on.Live.MaxDevices = 1
    Assert-True  'live: a list above the limit is refused' ((Start-VdLiveScan $on @('SRV-APP-01', 'WS-0002') 't').error -like '*at most*')
    Assert-True  'live: names that are not in the results are refused' ((Start-VdLiveScan $on @('evil.example', 'x y') 't').error -like '*None of these*')
    Assert-True  'live: nothing was started' (-not (Test-Path $script:VdLivePath))
    $df = New-VdLiveDemoFacts $lm $li
    Assert-True  'live: a demo answer has a status' ($df.status -in 'ok', 'offline', 'noaccess', 'notfound')
    $src = $script:VdLiveProbe.ToString()
    Assert-True  'live: the question to a device changes nothing' (-not ($src -match 'SetStringValue|SetDWORDValue|CreateKey|DeleteKey|DeleteValue|ChangeStartMode|StartService|Win32_Process.*Create|InvokeMethod\(''Create|TriggerSchedule|RestartComputer|InstallUpdates'))
    Assert-True  'live: the only methods it calls are reads' (@([regex]::Matches($src, "InvokeMethod\('(\w+)'") | ForEach-Object { $_.Groups[1].Value } | Where-Object { $_ -ne 'DetermineIfRebootPending' }).Count -eq 0)
    # The real question, to this computer.
    $me = & $script:VdLiveProbe $env:COMPUTERNAME @('Microsoft Edge') 30
    Assert-True  "live: this computer answers with its Windows build ($($me.status) $($me.why))" ($me.status -eq 'ok' -and $me.build.Split('.').Count -eq 4)
    Assert-True  'live: this computer answers whether a restart is waiting' ($me.ContainsKey('reboot') -and @($me.reboot | Where-Object { $_ -notin 'Windows servicing', 'Windows Update', 'SCCM client' }).Count -eq 0)
    $gone = & $script:VdLiveProbe 'no-such-host-bws-test.invalid' @() 10
    Assert-True  'live: a name that does not exist is reported, with no long wait' ($gone.status -in 'notfound', 'offline' -and $gone.ms -lt 15000)

    # ---- Custom checks: your own questions to a list of devices.
    . (Join-Path $PSScriptRoot '..\lib\LiveChecks.ps1')
    . (Join-Path $PSScriptRoot '..\lib\Access.ps1')
    $ck = ConvertTo-VdCheck @{ t = 'reg'; key = 'HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\'; name = 'UBR'; op = 'ge'; v = '1' }
    Assert-True  'checks: a registry key loses its hive name and its last backslash' ($ck.hive -eq 'HKLM' -and $ck.key -eq 'SOFTWARE\Microsoft\Windows NT\CurrentVersion' -and $ck.id -match '^[a-z0-9]{8}$')
    Assert-True  'checks: a check gets a column name' ($ck.label -like 'HKLM\SOFTWARE*UBR')
    Assert-Equal 'checks: HKU is kept' 'HKU' (ConvertTo-VdCheck @{ t = 'reg'; key = 'HKU\.DEFAULT\Software'; name = '' }).hive
    $refused = { param($c) try { [void](ConvertTo-VdCheck $c); $false } catch { $true } }
    Assert-True  'checks: an unknown type is refused' (& $refused @{ t = 'run'; path = 'C:\x.exe' })
    Assert-True  'checks: a path that is not a full path is refused' ((& $refused @{ t = 'file'; path = 'windows\x.dll' }) -and (& $refused @{ t = 'file'; path = '\\server\share\x' }) -and (& $refused @{ t = 'log'; path = '%windir%\x.log' }))
    Assert-True  'checks: a path with a wildcard or a way up is refused' ((& $refused @{ t = 'file'; path = 'C:\Windows\*.dll' }) -and (& $refused @{ t = 'log'; path = 'C:\Logs\..\..\x.log' }) -and (& $refused @{ t = 'file'; path = 'C:\a:b' }))
    Assert-True  'checks: a WMI class or property with other characters is refused' ((& $refused @{ t = 'wmi'; cls = 'Win32_BIOS; x'; props = 'Name' }) -and (& $refused @{ t = 'wmi'; cls = 'Win32_BIOS'; props = 'Name FROM x' + [char]39 }) -and (& $refused @{ t = 'wmi'; cls = 'Win32_BIOS'; props = '' }))
    Assert-True  'checks: a WMI namespace must start with root' (& $refused @{ t = 'wmi'; ns = '\\other\root'; cls = 'A'; props = 'B' })
    Assert-True  'checks: a service name with a quote is refused' (& $refused @{ t = 'svc'; name = "x' OR Name LIKE '%" })
    Assert-True  'checks: an event ID must be a number' (& $refused @{ t = 'evt'; log = 'System'; ids = '20, abc' })
    Assert-True  'checks: a comparison needs a value' (& $refused @{ t = 'svc'; name = 'wuauserv'; op = 'eq'; v = '' })
    $cw = ConvertTo-VdCheck @{ t = 'wmi'; cls = 'Win32_LogicalDisk'; props = 'DeviceID, FreeSpace'; where = "WHERE DeviceID='C:'"; rows = 9999 }
    Assert-True  'checks: WMI properties are split, the word WHERE is dropped, and the row limit holds' (@($cw.props).Count -eq 2 -and $cw.where -eq "DeviceID='C:'" -and $cw.rows -eq 50 -and $cw.ns -eq 'root\cimv2')
    $ce = ConvertTo-VdCheck @{ t = 'evt'; log = ''; ids = '20 41'; days = 0; max = 100000 }
    Assert-True  'checks: an event log check has limits' ($ce.log -eq 'System' -and @($ce.ids).Count -eq 2 -and $ce.days -eq 1 -and $ce.max -eq 200)
    Assert-Equal 'checks: text for a WMI query is marked' "C:\\a\\b\'c" (ConvertTo-VdWqlText "C:\a\b'c")
    Assert-Equal 'checks: a log file is read over the administrator share' '\\PC1\C$\Windows\CCM\Logs\x.log' (ConvertTo-VdCheckUnc 'PC1' 'C:\Windows\CCM\Logs\x.log')
    $ex = { param($op, $v, $cmp, $found, $t) Test-VdCheckExpect @{ op = $op; v = $v; t = $(if ($t) { $t } else { 'reg' }) } @{ ok = $true; found = $found; cmp = $cmp } }
    Assert-Equal 'checks: no rule gives no result' '' (& $ex '' '' 'x' $true)
    Assert-Equal 'checks: must exist' 'pass' (& $ex 'exists' '' '' $true)
    Assert-Equal 'checks: must not exist' 'fail' (& $ex 'missing' '' '' $true)
    Assert-Equal 'checks: equal ignores case' 'pass' (& $ex 'eq' 'running' 'Running' $true)
    Assert-Equal 'checks: versions compare as versions' 'pass' (& $ex 'ge' '10.0.19041.900' '10.0.19041.7940' $true)
    Assert-Equal 'checks: big numbers compare as numbers' 'fail' (& $ex 'ge' '10737418240' '9999999999' $true)
    Assert-Equal 'checks: contains' 'pass' (& $ex 'has' 'windows 1' 'Windows 10 Home' $true)
    Assert-Equal 'checks: a value that is not there fails a comparison' 'fail' (& $ex 'ne' '5' '' $false)
    Assert-Equal 'checks: no events can be what you want' 'pass' (& $ex 'eq' '0' '0' $false 'evt')
    Assert-Equal 'checks: a log file that is missing fails a count' 'fail' (& $ex 'eq' '0' '' $false 'log')
    Assert-Equal 'checks: a failed read is not a fail' 'na' (Test-VdCheckExpect @{ op = 'eq'; v = '1'; t = 'reg' } @{ ok = $false; found = $false; cmp = '' })
    $starter = @(Get-VdCheckStarterSets)
    Assert-True  'checks: Users\* is allowed in a file check, and nowhere else' ((Test-VdCheckPath 'C:\Users\*\AppData\x.exe' $true) -and -not (Test-VdCheckPath 'C:\Users\*\AppData\x.exe') -and -not (Test-VdCheckPath 'C:\Users\*\App*\x.exe' $true) -and -not (Test-VdCheckPath 'C:\Windows\*\x.exe' $true) -and -not (Test-VdCheckPath 'C:\Users\*' $true))
    $threwP = ''; try { [void](ConvertTo-VdCheck @{ t = 'log'; path = 'C:\Users\*\x.log' }) } catch { $threwP = $_.Exception.Message }
    Assert-True  'checks: a log check takes no Users\*' ($threwP -match 'full path')
    $tc = @($starter | Where-Object { $_.id -eq 'teamsclassic' })[0]
    Assert-True  'checks: the classic Teams set asks every profile and the installer folder' ($tc -and @($tc.checks).Count -eq 2 -and $tc.checks[0].path -eq 'C:\Users\*\AppData\Local\Microsoft\Teams\Update.exe' -and $tc.checks[0].op -eq 'missing' -and $tc.checks[1].op -eq 'missing')
    [IO.Directory]::CreateDirectory($script:VdCheckDir) | Out-Null
    [IO.File]::WriteAllText($script:VdCheckSetsPath, '{"sets":[{"id":"mine","name":"Mine","checks":[{"id":"a","t":"svc","name":"wuauserv"}]}]}')
    Assert-Equal 'checks: an install with its own sets gets the new starter set once' 'mine,teamsclassic' (@(Get-VdCheckSets | ForEach-Object { $_.id }) -join ',')
    Remove-VdCheckSet 'teamsclassic'
    Assert-Equal 'checks: a deleted starter set stays deleted' 'mine' (@(Get-VdCheckSets | ForEach-Object { $_.id }) -join ',')
    Remove-Item $script:VdCheckSetsPath -Force
    Assert-True  'checks: a new install starts with three example sets' ($starter.Count -eq 3 -and @($starter[0].checks).Count -ge 4 -and -not (Test-Path $script:VdCheckSetsPath))
    Assert-True  'checks: custom checks are for administrators only' (-not (Test-VdViewerRoute 'GET' '/api/livechecks'))
    Assert-True  'checks: any computer name is allowed in a new install, and there is a setting for it' ((Get-VdDefaultConfig).Live.AnyName -eq $true)
    Assert-True  'checks: a run does not start while the live check is switched off' ((Start-VdCheckRun $dc2 @('PC1') 'online' 't').error -like '*switched off*')
    $on2 = Get-VdDefaultConfig; $on2.Live.Enabled = $true; $on2.Live.MaxDevices = 1
    Assert-True  'checks: a list above the limit is refused' ((Start-VdCheckRun $on2 @('PC1', 'PC2') 'online' 't').error -like '*at most*')
    Assert-True  'checks: names that cannot be computer names are refused' ((Start-VdCheckRun $on2 @('a b', 'pc;calc', '..\x') 'online' 't').error -like '*no name*')
    $on2.Live.AnyName = $false
    Assert-True  'checks: with the setting off, a name outside the results is refused' ((Start-VdCheckRun $on2 @('not-in-results') 'online' 't').error -like '*None of these*')
    $on2.Live.AnyName = $true
    Assert-True  'checks: a set that does not exist is refused' ((Start-VdCheckRun $on2 @('PC1') 'nosuchset' 't').error -like '*does not exist*')
    Assert-True  'checks: nothing was started' (-not (Test-Path $script:VdCheckNowPath))
    $dchecks = @($starter[0].checks)
    $dfa = New-VdCheckDemoFacts 'WS-10001' $dchecks
    $drow = ConvertTo-VdCheckRow $dchecks $dfa
    Assert-True  'checks: a demo answer has one line for each check' ($dfa.status -ne 'ok' -or (@($drow.row.c).Count -eq $dchecks.Count -and @($drow.detail.checks).Count -eq $dchecks.Count))
    Assert-True  'checks: a device that is off has no answers' (@((ConvertTo-VdCheckRow $dchecks @{ n = 'X'; status = 'offline'; why = 'off'; ip = ''; ms = 1; os = ''; checks = @() }).row.c).Count -eq 0)
    $csrc = $script:VdCheckProbe.ToString()
    Assert-True  'checks: the questions change nothing on a device' (-not ($csrc -match 'SetStringValue|SetDWORDValue|SetBinaryValue|SetMultiStringValue|SetExpandedStringValue|SetQWORDValue|CreateKey|DeleteKey|DeleteValue|ChangeStartMode|StartService|StopService|Win32_Process|TriggerSchedule|ClearEventlog|\.Delete\(|\.Put\(|FileAccess\]::(Write|ReadWrite)|FileMode\]::(Create|Append|Truncate|OpenOrCreate)'))
    Assert-True  'checks: the only methods they call are registry reads' (@([regex]::Matches($csrc, "InvokeMethod\('(\w+)'") | ForEach-Object { $_.Groups[1].Value } | Where-Object { $_ -ne 'EnumValues' }).Count -eq 0 -and $csrc -match "1 = 'GetStringValue'; 2 = 'GetExpandedStringValue'; 3 = 'GetBinaryValue'; 4 = 'GetDWORDValue'; 7 = 'GetMultiStringValue'; 11 = 'GetQWORDValue'")
    # The real questions, to this computer.
    $tmpLog = Join-Path ([IO.Path]::GetTempPath()) "bws-check-$PID.log"
    [IO.File]::WriteAllLines($tmpLog, @('line one', 'an error here', 'line three', 'ERROR again', 'last'))
    $rc = @(
        (ConvertTo-VdCheck @{ id = 'a'; t = 'reg'; key = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion'; name = 'CurrentBuild'; op = 'ge'; v = '9000' }),
        (ConvertTo-VdCheck @{ id = 'b'; t = 'reg'; key = 'SOFTWARE\NoSuchKeyBwsTest'; name = ''; op = 'missing' }),
        (ConvertTo-VdCheck @{ id = 'c'; t = 'file'; path = (Join-Path $env:SystemRoot 'System32\kernel32.dll'); op = 'ge'; v = '6.0' }),
        (ConvertTo-VdCheck @{ id = 'd'; t = 'svc'; name = 'EventLog'; op = 'eq'; v = 'running' }),
        (ConvertTo-VdCheck @{ id = 'e'; t = 'wmi'; cls = 'Win32_OperatingSystem'; props = 'Version, LastBootUpTime' }),
        (ConvertTo-VdCheck @{ id = 'f'; t = 'wmi'; cls = 'No_Such_Class_Bws'; props = 'X' }),
        (ConvertTo-VdCheck @{ id = 'g'; t = 'evt'; log = 'System'; days = 30; max = 2 }),
        (ConvertTo-VdCheck @{ id = 'h'; t = 'log'; path = $tmpLog; lines = 1; has = 'error'; op = 'eq'; v = '2' }),
        (ConvertTo-VdCheck @{ id = 'i'; t = 'file'; path = "$($env:SystemDrive)\Users\*\AppData"; op = 'exists' }),
        (ConvertTo-VdCheck @{ id = 'j'; t = 'file'; path = "$($env:SystemDrive)\Users\*\No-Such-Folder-Bws\x.exe"; op = 'missing' })
    )
    $mine = & $script:VdCheckProbe $env:COMPUTERNAME ([object[]]$rc) 30
    try { Remove-Item $tmpLog -Force } catch { }
    Assert-True  "checks: this computer answers ($($mine.status) $($mine.why))" ($mine.status -eq 'ok' -and @($mine.checks).Count -eq 10)
    if ($mine.status -eq 'ok') {
        $mr = @{}; foreach ($x in (ConvertTo-VdCheckRow $rc $mine).detail.checks) { $mr[$x.id] = $x }
        Assert-True  "checks: a registry value is read and compared ($($mr.a.val))" ($mr.a.pass -eq 'pass' -and $mr.a.val -match '^\d+$')
        Assert-True  'checks: a key that is not there is reported' ($mr.b.pass -eq 'pass' -and $mr.b.val -eq 'Key not found')
        Assert-True  "checks: a file version is read ($($mr.c.val))" ($mr.c.pass -eq 'pass' -and $mr.c.val -match '^\d+\.\d+\.')
        Assert-True  'checks: a service state is read' ($mr.d.pass -eq 'pass' -and $mr.d.val -eq 'Running')
        Assert-True  "checks: a path with Users\* is asked in every user profile ($($mr.i.val))" ($mr.i.pass -eq 'pass' -and $mr.i.val -match '^In [1-9]\d* of \d+ profiles$' -and @($mr.i.rows).Count -ge 1 -and $mr.i.rows[0] -match '\\appdata \(folder\)$')
        Assert-True  "checks: a path that is in no profile passes a Missing rule ($($mr.j.val))" ($mr.j.pass -eq 'pass' -and $mr.j.val -match '^In none of \d+ profiles$')
        Assert-True  'checks: a WMI class is read, with dates made readable' (@($mr.e.rows).Count -eq 1 -and $mr.e.rows[0] -match '^Version=\d+\.\d+.*LastBootUpTime=\d{4}-\d\d-\d\d ')
        Assert-True  'checks: one check that fails does not stop the others' ($mr.f.err -ne '' -and $mr.g.err -eq '')
        Assert-True  "checks: the event log is read, up to the limit ($($mr.g.val))" (@($mr.g.rows).Count -le 2 -and $mr.g.val -match 'event')
        # The administrator share needs an elevated account. Where it is refused, the check says so.
        Assert-True  "checks: a log file gives its last lines with the text, or says why not ($($mr.h.val)$($mr.h.err))" (($mr.h.pass -eq 'pass' -and @($mr.h.rows).Count -eq 1 -and $mr.h.rows[0] -eq 'ERROR again') -or $mr.h.err -ne '')
    }

    # ---- WMI health test, the hard limit for each device, and the devices that hung.
    Assert-Equal 'health: access refused has a plain name' 'Access refused' (Get-VdWmiError (New-Object UnauthorizedAccessException 'x')).name
    $rpc = Get-VdWmiError (New-Object Runtime.InteropServices.COMException('The RPC server is unavailable.', -2147023174))
    Assert-True  'health: RPC unavailable has a name, a code and a thing to try' ($rpc.name -eq 'RPC unavailable' -and $rpc.code -eq '0x800706BA' -and $rpc.fix -like '*firewall*' -and $rpc.known)
    Assert-Equal 'health: a damaged repository points to winmgmt' $true ((Get-VdWmiError (New-Object Runtime.InteropServices.COMException('x', -2147217392))).fix -like '*winmgmt /verifyrepository*')
    $unk = Get-VdWmiError (New-Object Exception 'Something else')
    Assert-True  'health: an unknown error keeps what Windows says' ($unk.name -eq 'WMI error' -and $unk.text -eq 'Something else' -and -not $unk.known)
    Assert-Equal 'health: the test has four steps' 4 @(Get-VdHealthSteps).Count
    $st4 = @(@{ id = 'connect'; ok = $true; ms = 300; val = 'Connected' }, @{ id = 'os'; ok = $true; ms = 100; val = 'Windows 11' }, @{ id = 'reg'; ok = $true; ms = 100; val = 'Build 26100' }, @{ id = 'svc'; ok = $true; ms = 100; val = 'Running' })
    $h1 = ConvertTo-VdHealthRow @{ n = 'A'; status = 'ok'; ping = $true; rpc = $true; steps = $st4; ms = 600 } 30
    Assert-True  'health: four good steps are healthy' ($h1.row.health -eq 'Healthy' -and $h1.row.fail -eq 0 -and $h1.row.c[0].val -eq 'Connected, 0.3 s' -and $h1.row.prob -eq '')
    $h2 = ConvertTo-VdHealthRow @{ n = 'B'; status = 'ok'; ping = $true; rpc = $false; steps = @(@{ id = 'connect'; ok = $false; ms = 900; code = '0x800706BA'; name = 'RPC unavailable'; text = 'The RPC server is unavailable.'; fix = 'F' }); ms = 900 } 30
    Assert-True  'health: a failed connect names the problem, and the other steps are not asked' ($h2.row.health -eq 'WMI problem' -and $h2.row.prob -eq 'RPC unavailable' -and $h2.row.pstep -eq 'Connect to WMI' -and $h2.row.c[1].val -eq 'Not asked' -and $h2.row.fail -eq 1)
    Assert-True  'health: the full answer says whether ping and port 135 answered' ($h2.detail.checks[0].rows[0] -eq 'Ping: answered. Port 135: closed.' -and ($h2.detail.checks[0].rows -join ' ') -like '*0x800706BA*')
    $h3 = ConvertTo-VdHealthRow @{ n = 'C'; status = 'ok'; ping = $true; rpc = $true; steps = @($st4[0]); hang = $true; hangStep = 'os'; ms = 30000 } 30
    Assert-True  'health: a device that hangs is reported with the step it hung on' ($h3.row.health -eq 'WMI hangs' -and $h3.row.pstep -eq 'Read the Windows name' -and $h3.row.c[1].val -eq 'No answer in 30 s' -and $h3.row.c[1].pass -eq 'fail' -and $h3.row.c[0].pass -eq 'pass' -and $h3.row.fix -like '*winmgmt*')
    $h4 = ConvertTo-VdHealthRow @{ n = 'D'; status = 'ok'; ping = $true; rpc = $true; steps = @(); hang = $true; hangStep = ''; ms = 30000 } 30
    Assert-Equal 'health: a hang before the first answer counts as the connect step' 'Connect to WMI' $h4.row.pstep
    Assert-True  'health: a device that is off has no steps' (@((ConvertTo-VdHealthRow @{ n = 'E'; status = 'offline'; why = 'off'; steps = @() } 30).row.c).Count -eq 0)
    $dh = @(foreach ($i in 1..300) { (ConvertTo-VdHealthRow (New-VdHealthDemoFacts "WS-$i") 30).row })
    Assert-True  'health: demo data has healthy devices, problems and hangs' (@($dh | Where-Object { $_.health -eq 'Healthy' }).Count -gt 150 -and @($dh | Where-Object { $_.health -eq 'WMI hangs' }).Count -gt 0 -and @($dh | Where-Object { $_.health -eq 'WMI problem' }).Count -gt 0)
    Assert-True  'health: the limit for one device is 30 seconds in a new install' ((Get-VdDefaultConfig).Live.HealthSeconds -eq 30)
    Assert-True  'health: the test does not start while the live check is switched off' ((Start-VdCheckRun $dc2 @('PC1') 'wmihealth' 't').error -like '*switched off*')
    $hsrc = $script:VdHealthProbe.ToString()
    Assert-True  'health: the test changes nothing on a device' (-not ($hsrc -match 'Set\w+Value|CreateKey|DeleteKey|DeleteValue|ChangeStartMode|StartService|StopService|Win32_Process|\.Delete\(|\.Put\(') -and @([regex]::Matches($hsrc, "InvokeMethod\('(\w+)'") | ForEach-Object { $_.Groups[1].Value } | Where-Object { $_ -ne 'GetStringValue' }).Count -eq 0)
    $hme = & $script:VdHealthProbe $env:COMPUTERNAME 15
    $hrow = (ConvertTo-VdHealthRow $hme 30).row
    Assert-True  "health: WMI on this computer is healthy ($($hme.status) $($hrow.prob))" ($hme.status -eq 'ok' -and $hrow.health -eq 'Healthy' -and @($hme.steps).Count -eq 4)
    # The thread pool. A fake device blocks where a stop request cannot reach it, as a device with damaged WMI does.
    $fakeProbe = { param([string]$Name, [int]$Ms) if ($Sync) { $Sync["$Name|step"] = 'os' }; if ($Name -like 'hang*') { [Threading.Thread]::Sleep(25000) } else { [Threading.Thread]::Sleep($Ms) }; @{ n = $Name; fn = (Get-VdWmiError (New-Object UnauthorizedAccessException 'x')).name } }
    $pj = @(@{ n = 'hang1'; args = @('hang1', 0) }, @{ n = 'hang2'; args = @('hang2', 0) }) + @(foreach ($i in 1..12) { @{ n = "pc$i"; args = @("pc$i", 200) } })
    $pgot = New-Object System.Collections.ArrayList
    $psw = [Diagnostics.Stopwatch]::StartNew()
    $pres = Invoke-VdProbePool -Jobs $pj -Script $fakeProbe.ToString() -Threads 2 -LimitSec 2 -Functions @('Get-VdWmiError') -OnDone { param($j, $f, $h) [void]$pgot.Add(@{ n = $j.n; hang = [bool]$h; step = $(if ($h) { $h.step }); fn = $(if ($f) { $f.fn }) }) }
    Assert-True  "pool: two stuck devices on two threads do not hold up the other twelve ($([int]$psw.Elapsed.TotalSeconds) s)" ($pgot.Count -eq 14 -and $pres.given -eq 2 -and $psw.Elapsed.TotalSeconds -lt 15)
    Assert-True  'pool: a stuck device is reported with the step it was on' (@($pgot | Where-Object { $_.hang -and $_.step -eq 'os' }).Count -eq 2)
    Assert-True  'pool: the threads know the error names' (@($pgot | Where-Object { $_.fn -eq 'Access refused' }).Count -eq 12)
    # The devices that hung.
    Assert-Equal 'hung: the list starts empty' 0 (Get-VdCheckHung).Count
    Save-VdCheckHung @{ 'pc-a' = @{ n = 'PC-A'; at = '2026-12-20T10:00:00Z'; step = 'Read the Windows name' }; 'bad name' = @{ n = 'bad name'; at = ''; step = '' } }
    $hl = Get-VdCheckHung
    Assert-True  'hung: a saved device is read back, and a name that is no computer name is dropped' ($hl.Count -eq 1 -and $hl['pc-a'].step -eq 'Read the Windows name')
    Assert-Equal 'hung: the page gets the list' 1 @((Get-VdCheckStatus $on2 '').hung).Count
    Clear-VdCheckHung
    Assert-Equal 'hung: the list can be cleared' 0 (Get-VdCheckHung).Count
    Assert-True  'hung: the name of the health test cannot be taken by a check set' ((Save-VdCheckSet @{ id = 'wmihealth'; name = 'x'; checks = @(@{ t = 'svc'; name = 'a' }) }).id -ne 'wmihealth')
    Remove-Item $script:VdCheckDir -Recurse -Force -ErrorAction SilentlyContinue

    # Removing a key.
    Remove-VdApiKey $k1.id
    Assert-True  'keys: a removed key stops working' ($null -eq (Test-VdApiKey $k1.key))
    Assert-Equal 'keys: the other key still works' 'Unit test masked' (Test-VdApiKey $k2.key).name
    # The API is off until someone switches it on.
    $dc = Get-VdDefaultConfig
    Assert-True  'settings: the API is off and not on the network in a new install' ($dc.Api.Enabled -eq $false -and $dc.Api.Network -eq $false)
} finally { $script:VdData = $savedData3; $script:VdQModel = $null; $script:VdApiStore = $null; Remove-Item $as -Recurse -Force -ErrorAction SilentlyContinue }

# ---------------------------------------------------------------- Status lines for support
Write-Host 'Status lines: possible matches per product'
$fg = @(
    @{ id = 0; k = 'app'; prod = 'Fabrikam Viewer'; cpe = 'fabrikam:viewer'; v = '4.2.0'; c = @{}; p = @{ 'CVE-2099-3000' = 1; 'CVE-2099-3001' = 1 } }
    @{ id = 1; k = 'app'; prod = 'Fabrikam Viewer'; cpe = 'fabrikam:viewer'; v = ''; c = @{ 'CVE-2099-3001' = 1 }; p = @{ 'CVE-2099-3000' = 1 } }
    @{ id = 2; k = 'app'; prod = 'Contoso Tool'; cpe = 'contoso:tool'; v = '1.0'; c = @{ 'CVE-2099-3002' = 1 }; p = @{} }
    @{ id = 3; k = 'app'; prod = 'Acme Agent'; cpe = 'acme:agent'; v = '2.0'; c = @{}; p = @{ 'CVE-2099-3003' = 1 } }
)
$fd = @{ 0 = @(0, 1); 1 = @(1, 2); 2 = @(0) }   # the Acme Agent group has no device in view
$pf = Get-VdPossibleFacts $fg $fd @{ 'CVE-2099-3000' = @{ via = 'cveorg' }; 'CVE-2099-3001' = @{} } 15
Assert-Equal 'status: possible CVEs, devices and products' '2 3 1' "$($pf.cves) $($pf.devices) $($pf.products)"
Assert-Equal 'status: one row for each product, with its versions and where the CVE data came from' 'fabrikam:viewer 3 2 2 1 1 1' "$($pf.rows[0].product) $($pf.rows[0].devices) $($pf.rows[0].cves) $($pf.rows[0].versions) $($pf.rows[0].noVersion) $($pf.rows[0].cveorg) $($pf.rows[0].nvd)"
$pf2 = Get-VdPossibleFacts @($fg[1]) @{ 1 = @(1, 2) } @{} 15
Assert-Equal 'status: a device with a confirmed match for the same CVE still counts for the other CVE' '1 2' "$($pf2.cves) $($pf2.devices)"
Assert-Equal 'status: no possible matches gives zeros' '0 0 0' "$((Get-VdPossibleFacts @($fg[2]) $fd @{} 15).cves) $((Get-VdPossibleFacts @($fg[2]) $fd @{} 15).devices) $((Get-VdPossibleFacts @($fg[2]) $fd @{} 15).products)"

# ---------------------------------------------------------------- CVE.org product data
Write-Host 'CVE.org product data'
function New-TestAffected([string]$Vendor, [string]$Product, $Versions) { return @{ vendor = $Vendor; product = $Product; versions = @($Versions) } }
function Get-TestRows($Affected) { return ((ConvertTo-VdCveOrgRows @($Affected)) | ForEach-Object { "$($_.part) $($_.vendor):$($_.product) ver=$($_.ver) from=$($_.vsi) before=$($_.vee) upto=$($_.vei)" }) -join ' ; ' }

Assert-Equal 'cve.org: Chrome style, the version repeats the fixed version' 'a google:chrome ver=* from= before=159.0.8154.107 upto=' (Get-TestRows (New-TestAffected 'Google' 'Chrome' @{ version = '159.0.8154.107'; status = 'affected'; lessThan = '159.0.8154.107'; versionType = 'custom' }))
Assert-Equal 'cve.org: a start and an end make a range' 'a acme_inc:pdf_studio ver=* from=2.0 before=2.4.1 upto=' (Get-TestRows (New-TestAffected 'Acme, Inc.' 'PDF Studio' @{ version = '2.0'; status = 'affected'; lessThan = '2.4.1'; versionType = 'semver' }))
Assert-Equal 'cve.org: a start of 0 is no start' 'a acme:tool ver=* from= before= upto=3.1' (Get-TestRows (New-TestAffected 'Acme' 'Tool' @{ version = '0'; status = 'affected'; lessThanOrEqual = '3.1' }))
Assert-Equal 'cve.org: one exact version' 'a acme:tool ver=1.2.3 from= before= upto=' (Get-TestRows (New-TestAffected 'Acme' 'Tool' @{ version = 'v1.2.3'; status = 'affected' }))
Assert-Equal 'cve.org: a range written as text' 'a acme:tool ver=* from= before=4.0 upto=' (Get-TestRows (New-TestAffected 'Acme' 'Tool' @{ version = 'prior to 4.0'; status = 'affected' }))
Assert-Equal 'cve.org: every later version' 'a acme:tool ver=* from=5.0 before= upto=' (Get-TestRows (New-TestAffected 'Acme' 'Tool' @{ version = '5.0'; status = 'affected'; lessThan = '*' }))
Assert-Equal 'cve.org: a fixed version is not a vulnerable one' '' (Get-TestRows (New-TestAffected 'Acme' 'Tool' @{ version = '4.0'; status = 'unaffected' }))
Assert-Equal 'cve.org: no version to compare gives a row with no version' 'a acme:tool ver=* from= before= upto=' (Get-TestRows (New-TestAffected 'Acme' 'Tool' @{ version = 'unspecified'; status = 'affected' }))
Assert-Equal 'cve.org: source code commits give a row with no version' 'a linux:linux ver=* from= before= upto=' (Get-TestRows (New-TestAffected 'Linux' 'Linux' @{ version = '1da177e4c3f4'; status = 'affected'; lessThan = '9f2a1b3c4d5e'; versionType = 'git' }))
Assert-Equal 'cve.org: a product that is affected by default, with no versions, gives a row with no version' 'a acme:tool ver=* from= before= upto=' (Get-TestRows @{ vendor = 'Acme'; product = 'Tool'; defaultStatus = 'affected' })
Assert-Equal 'cve.org: a product with no versions and no default status gives no row' '' (Get-TestRows @{ vendor = 'Acme'; product = 'Tool' })
Assert-Equal 'cve.org: a row with no version is left out when the product has a version elsewhere' 'a acme:tool ver=* from= before=2.0 upto=' (Get-TestRows @((New-TestAffected 'Acme' 'Tool' @{ version = 'unspecified'; status = 'affected' }), (New-TestAffected 'Acme' 'Tool' @{ version = '0'; status = 'affected'; lessThan = '2.0' })))
Assert-Equal 'cve.org: one row with no version for each product' 'a acme:tool ver=* from= before= upto=' (Get-TestRows @((New-TestAffected 'Acme' 'Tool' @{ version = 'all'; status = 'affected' }), (New-TestAffected 'Acme' 'Tool' @{ version = 'unspecified'; status = 'affected' })))
Assert-Equal 'cve.org: a Microsoft product with no version gives no row' '' (Get-TestRows (New-TestAffected 'Microsoft' 'Microsoft 365 Apps for Enterprise' @{ version = 'N/A'; status = 'affected' }))
Assert-Equal 'cve.org: an Apple system with no version gives no row' '' (Get-TestRows (New-TestAffected 'Apple' 'macOS' @{ version = 'unspecified'; status = 'affected' }))
$bareRow = @(ConvertTo-VdCveOrgRows @((New-TestAffected 'Acme' 'Tool' @{ version = 'unspecified'; status = 'affected' })))[0]
Assert-Equal 'cve.org: a row with no version is a possible match, never a vulnerable one' 'p p' "$(Test-VdCpeVersion $bareRow '1.0') $(Test-VdCpeVersion $bareRow '')"
Assert-Equal 'cve.org: a product called n/a is skipped' '' (Get-TestRows (New-TestAffected 'Acme' 'n/a' @{ version = '1.0'; status = 'affected' }))
Assert-Equal 'cve.org: Apple systems become system rows' 'o apple:iphone_os ver=* from= before=26.2 upto= ; o apple:ipados ver=* from= before=26.2 upto=' (Get-TestRows (New-TestAffected 'Apple' 'iOS and iPadOS' @{ version = 'unspecified'; status = 'affected'; lessThan = '26.2' }))

$lineRows = @((ConvertTo-VdCveOrgRows @((New-TestAffected 'Apple' 'macOS' @(@{ version = 'unspecified'; status = 'affected'; lessThan = '26.2' }, @{ version = 'unspecified'; status = 'affected'; lessThan = '14.8.3' }, @{ version = 'unspecified'; status = 'affected'; lessThan = '15.7.3' })))) | ForEach-Object { "$($_.part) $($_.product) from=$($_.vsi) before=$($_.vee)" } | Sort-Object)
Assert-Equal 'cve.org: one end per release line, each line gets its own start' 'o macos from= before=14.8.3 ; o macos from=15 before=15.7.3 ; o macos from=26 before=26.2' ($lineRows -join ' ; ')
$br = ConvertTo-VdCveOrgRows @((New-TestAffected 'Apple' 'macOS' @(@{ version = 'unspecified'; status = 'affected'; lessThan = '26.2' }, @{ version = 'unspecified'; status = 'affected'; lessThan = '15.7.3' })))
$isVuln = { param($v) [bool](@($br | Where-Object { (Test-VdCpeVersion $_ $v) -eq 'c' }).Count) }
Assert-Equal 'cve.org: a patched older line is not vulnerable, an unpatched one is' 'False True True False True' "$(& $isVuln '15.7.3') $(& $isVuln '15.6') $(& $isVuln '26.1') $(& $isVuln '26.2') $(& $isVuln '13.5')"
Assert-Equal 'cve.org: two ends in the same minor line, the next line starts at its minor' 'from= before=2.4.10 ; from=2.5 before=2.5.3' (((ConvertTo-VdCveOrgRows @((New-TestAffected 'Acme' 'Tool' @(@{ version = '0'; status = 'affected'; lessThan = '2.5.3' }, @{ version = '0'; status = 'affected'; lessThan = '2.4.10' })))) | ForEach-Object { "from=$($_.vsi) before=$($_.vee)" } | Sort-Object) -join ' ; ')
function New-TestRecord([string]$Id, [string]$Published, $Affected, $CnaScore, $AdpScore) {
    $cna = @{ affected = @($Affected); descriptions = @(@{ lang = 'en'; value = "Test record $Id" }) }
    if ($null -ne $CnaScore) { $cna.metrics = @(@{ cvssV3_1 = @{ baseScore = $CnaScore; baseSeverity = '' } }) }
    $rec = @{ cveMetadata = @{ cveId = $Id; state = 'PUBLISHED'; datePublished = $Published }; containers = @{ cna = $cna } }
    if ($null -ne $AdpScore) { $rec.containers.adp = @(@{ title = 'CISA ADP Vulnrichment'; metrics = @(@{ cvssV3_1 = @{ baseScore = $AdpScore; baseSeverity = 'CRITICAL' } }) }) }
    return $rec
}
$recent = (Get-Date).ToUniversalTime().AddDays(-3).ToString('yyyy-MM-ddTHH:mm:ss.000Z')
$chrome = New-TestAffected 'Google' 'Chrome' @{ version = '159.0.8154.107'; status = 'affected'; lessThan = '159.0.8154.107' }
$recs = @(
    (New-TestRecord 'CVE-2099-0001' $recent $chrome $null 9.6),                                   # scored by CISA only, like a new Chrome CVE
    (New-TestRecord 'CVE-2099-0002' $recent (New-TestAffected 'Acme' 'Tool' @{ version = '1.0'; status = 'affected'; lessThan = '2.0' }) 5.0 $null),   # medium
    (New-TestRecord 'CVE-2099-0003' $recent (New-TestAffected 'Acme' 'Tool' @{ version = '1.0'; status = 'affected'; lessThan = '2.0' }) $null $null),  # no score
    (New-TestRecord 'CVE-2099-0004' '2020-01-01T00:00:00.000Z' $chrome 9.8 $null),              # old record that was edited
    (New-TestRecord 'CVE-2099-0005' $recent (New-TestAffected '7-Zip' '7-Zip' @{ version = '0'; status = 'affected'; lessThan = '26.00' }) 8.1 $null),
    (New-TestRecord 'CVE-2099-0006' $recent (New-TestAffected 'Contoso' 'Widget' @{ version = '0'; status = 'affected'; lessThan = '3.0' }) 9.1 $null),
    (New-TestRecord 'CVE-2099-0008' $recent (New-TestAffected 'Apple' 'macOS' @(@{ version = 'unspecified'; status = 'affected'; lessThan = '26.2' }, @{ version = 'unspecified'; status = 'affected'; lessThan = '15.7.3' })) 7.8 $null),
    (New-TestRecord 'CVE-2099-0007' $recent (New-TestAffected 'Microsoft' 'Office' @{ version = '16.0.0'; status = 'affected'; lessThan = '16.0.5000' }) 8.8 $null),
    (New-TestRecord 'CVE-2099-0009' $recent (New-TestAffected 'Fabrikam' 'Viewer' @{ version = 'all versions'; status = 'affected' }) 9.0 $null)   # no version to compare
)
$one = ConvertTo-VdCveOrgCompact (ConvertFrom-VdJson (ConvertTo-VdJson $recs[0])) ((Get-Date).AddDays(-125))
Assert-Equal 'cve.org: the CISA score is used when the publisher gives none' 'Critical 9.6' "$($one.sev) $($one.cvss)"

$savedCache = $script:VdCache; $savedPrefer = $script:VdPreferCache
$cz = Join-Path ([IO.Path]::GetTempPath()) ("bws-cveorg-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force $cz | Out-Null
try {
    # A daily file like the one CVE.org publishes, read by the compiled reader and by the PowerShell reader.
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $src = Join-Path $cz 'src\deltaCves'; New-Item -ItemType Directory -Force $src | Out-Null
    foreach ($r in $recs) { [IO.File]::WriteAllText((Join-Path $src "$($r.cveMetadata.cveId).json"), (ConvertTo-VdJson $r)) }
    [IO.File]::WriteAllText((Join-Path $src 'CVE-2099-9999.json'), '{ this is not JSON')
    $zipFile = Join-Path $cz 'day.zip'
    [IO.Compression.ZipFile]::CreateFromDirectory((Join-Path $cz 'src'), $zipFile)
    $oldest = (Get-Date).AddDays(-125)
    $flat = { param($list) (@($list | ForEach-Object { "$($_['id'])=$($_['sev'])/$($_['cvss'])/" + (@($_['cpes'] | ForEach-Object { "$($_['vendor']):$($_['product']):$($_['ver']):$($_['vsi']):$($_['vee'])" }) -join ',') }) | Sort-Object) -join ' ' }
    $script:VdCveOrgFast = $null
    $fast = Read-VdCveOrgZip $zipFile $oldest
    $fastOn = [bool]$script:VdCveOrgFast
    $script:VdCveOrgFast = $false
    $slow = Read-VdCveOrgZip $zipFile $oldest
    $script:VdCveOrgFast = $null
    Assert-True  'cve.org: the compiled reader starts on this computer' $fastOn
    Assert-Equal 'cve.org: a daily file keeps recent records that have a score and a product' 7 $slow.Count
    Assert-Equal 'cve.org: the compiled reader and the PowerShell reader agree' (& $flat $slow) (& $flat $fast)

    # The saved daily files are merged into the NVD data without any download.
    $script:VdCache = $cz; $script:VdPreferCache = $true
    $day = (Get-Date).ToUniversalTime().AddDays(-2).ToString('yyyy-MM-dd')
    [IO.File]::WriteAllText((Join-Path $cz "cveorg-$day.json"), ('{"p":4,"items":' + (ConvertTo-VdJson $slow) + '}'))
    $cfgC = Get-VdDefaultConfig
    Assert-True 'settings: CVE.org product data is on in a new install' ($cfgC.General.CveOrgEnabled -eq $true)
    $nvdC = @{
        'CVE-2099-0005' = @{ id = 'CVE-2099-0005'; sev = 'High'; cvss = 8.1; published = $recent; desc = 'NVD has this one'; cpes = @((New-TestEntry '7-zip' '7-zip' @{ vee = '25.00' })) }
        'CVE-2099-0006' = @{ id = 'CVE-2099-0006'; sev = 'Critical'; cvss = 9.1; published = $recent; desc = 'NVD lists this one with no product'; cpes = @() }
    }
    $rC = Get-VdCveOrg -Cfg $cfgC -NvdMap $nvdC -MsrcVulns @{ 'CVE-2099-0007' = @{} }
    Assert-Equal 'cve.org: three new CVEs added, one filled in, one with no version' '3 1 1' "$($rC.Added) $($rC.Filled) $($rC.NoVersion)"
    $idxB = New-VdCpeIndex $nvdC
    $bp = @{}; $bc = @{}
    foreach ($p in (Find-VdProducts $idxB 'Fabrikam Viewer 4.2' 'Fabrikam Ltd')) { foreach ($en in $p.entries) { $r = Test-VdCpeVersion $en.e '4.2.0'; if ($r -eq 'p') { $bp[$en.cve] = 1 } elseif ($r -eq 'c') { $bc[$en.cve] = 1 } } }
    Assert-True  'cve.org: software named in a record with no version is a possible match' ($bp.ContainsKey('CVE-2099-0009') -and -not $bc.Count)
    Assert-Equal 'cve.org: no errors when it works from saved files' 0 $rC.Errors.Count
    Assert-True  'cve.org: a CVE that NVD never returned is added' ($nvdC.ContainsKey('CVE-2099-0001') -and $nvdC['CVE-2099-0001']['via'] -eq 'cveorg')
    Assert-True  'cve.org: a medium CVE is left out when only critical and high are wanted' (-not $nvdC.ContainsKey('CVE-2099-0002'))
    Assert-Equal 'cve.org: product data from NVD is never replaced' '25.00' $nvdC['CVE-2099-0005'].cpes[0].vee
    Assert-Equal 'cve.org: a CVE that NVD lists without a product gets one' 'contoso:widget cveorg' "$($nvdC['CVE-2099-0006']['cpes'][0]['vendor']):$($nvdC['CVE-2099-0006']['cpes'][0]['product']) $($nvdC['CVE-2099-0006']['via'])"
    Assert-True  'cve.org: Microsoft CVEs are left to the Microsoft feed' (-not $nvdC.ContainsKey('CVE-2099-0007'))
    $idxC = New-VdCpeIndex $nvdC
    $hit = @{}
    foreach ($p in (Find-VdProducts $idxC 'Google Chrome' 'Google LLC')) { foreach ($en in $p.entries) { if ((Test-VdCpeVersion $en.e '158.0.8100.50') -eq 'c') { $hit[$en.cve] = 1 } } }
    Assert-True  'cve.org: an old Chrome matches the new CVE' $hit.ContainsKey('CVE-2099-0001')
    $hit = @{}
    foreach ($p in (Find-VdProducts $idxC 'Google Chrome' 'Google LLC')) { foreach ($en in $p.entries) { if ((Test-VdCpeVersion $en.e '159.0.8154.107') -eq 'c') { $hit[$en.cve] = 1 } } }
    Assert-True  'cve.org: the fixed Chrome does not match' (-not $hit.ContainsKey('CVE-2099-0001'))

    $cfgC.General.CveOrgEnabled = $false
    $nvdOff = @{}
    $rOff = Get-VdCveOrg -Cfg $cfgC -NvdMap $nvdOff -MsrcVulns @{}
    Assert-Equal 'cve.org: switched off, nothing is added' '0 False' "$($nvdOff.Count) $($rOff.Enabled)"
} finally { $script:VdCache = $savedCache; $script:VdPreferCache = $savedPrefer; Remove-Item $cz -Recurse -Force -ErrorAction SilentlyContinue }

# ---- Azure app: sign-in hints and the certificate list
Assert-True 'a wrong client ID gets a hint about the IDs' ((Get-VdSignInHint 'HTTP 400 from login.example: AADSTS700016: Application was not found') -match 'Application \(client\) ID')
Assert-True 'a certificate that is not uploaded gets a hint' ((Get-VdSignInHint 'HTTP 401 from login.example: AADSTS700027: The certificate was not found') -match 'upload the \.cer file')
Assert-True 'a Secret ID in place of the secret gets a hint' ((Get-VdSignInHint 'AADSTS7000215: Invalid client secret provided') -match 'not the Secret ID')
Assert-True 'a missing permission gets a hint about admin consent' ((Get-VdSignInHint 'HTTP 403 from graph.example: Forbidden') -match 'Grant admin consent')
Assert-True 'a sign-in error is not read as a missing permission' ((Get-VdSignInHint 'HTTP 401 from login.example: AADSTS7000222: expired') -match 'expired')
Assert-True 'a certificate that is not on the server gets a hint' ((Get-VdSignInHint 'Certificate ABC was not found in the LocalMachine or CurrentUser personal store.') -match 'Find certificates on this server')
Assert-True 'a private key that cannot be read gets a hint' ((Get-VdSignInHint 'The certificate has no usable private key for this account.') -match 'Manage Private Keys')
Assert-Equal 'an unknown message gets no hint' '' (Get-VdSignInHint 'Something else went wrong')
Assert-True 'the hint is added under the message' ((Add-VdSignInHint 'AADSTS90002: Tenant not found') -match "^AADSTS90002: Tenant not found\n\nWhat to do: ")
Assert-Equal 'a message with no hint is left as it is' 'Plain message' (Add-VdSignInHint 'Plain message')
$certs = @(Get-VdCertList)
$badCert = @($certs | Where-Object { -not $_.thumbprint -or $_.thumbprint -notmatch '^[0-9A-F]{40}$' -or -not $_.store -or $_.expires -notmatch '^\d{4}-\d\d-\d\d$' })
Assert-Equal "the certificate list is well formed ($($certs.Count) with a private key)" 0 $badCert.Count

# ---------------------------------------------------------------- AI help: plan and runbook
Write-Host 'AI help'
. (Join-Path $PSScriptRoot '..\lib\Query.ps1')
. (Join-Path $PSScriptRoot '..\lib\Ai.ps1')
Assert-Equal 'a local address passes' '' (Test-VdAiAddress 'http://localhost:11434/v1' $false)
Assert-Equal 'an https address with a key passes' '' (Test-VdAiAddress 'https://ai.example.com/v1' $true)
Assert-True  'an address that is no web address is refused' ([bool](Test-VdAiAddress 'ftp://ai.example.com' $false))
Assert-True  'an empty address is refused' ([bool](Test-VdAiAddress ' ' $false))
Assert-True  'a key over plain http to another computer is refused' ([bool](Test-VdAiAddress 'http://10.1.2.3:8000/v1' $true))
Assert-Equal 'plain http to another computer with no key passes' '' (Test-VdAiAddress 'http://10.1.2.3:8000/v1' $false)
Assert-Equal 'a key over plain http on this computer passes' '' (Test-VdAiAddress 'http://127.0.0.1:1234/v1' $true)
Assert-True  'a password in the address is refused' ([bool](Test-VdAiAddress 'https://me:pw@ai.example.com/v1' $false))
$ac = Get-VdDefaultConfig
Assert-True  'AI help is off in a new install' (-not $ac.Ai.Enabled)
Assert-True  'a local model needs a model name' ((Test-VdAiConfig $ac) -match 'model name')
$ac.Ai.Model = 'llama3.1'
Assert-Equal 'a local model with a name passes' '' (Test-VdAiConfig $ac)
$ac.Ai.Model = 'bad name;calc'
Assert-True  'a model name with odd characters is refused' ([bool](Test-VdAiConfig $ac))
$ac.Ai.Model = ''; $ac.Ai.Provider = 'Anthropic'
Assert-True  'Claude needs a key' ((Test-VdAiConfig $ac) -match 'key')
$ac.Ai.ApiKey = Protect-VdSecret 'test-key-123'
Assert-Equal 'Claude with a key passes' '' (Test-VdAiConfig $ac)
$rq = New-VdAiRequest $ac 'sys' 'user text' 16000
Assert-Equal 'Claude: the address' 'https://api.anthropic.com/v1/messages' $rq.uri
Assert-Equal 'Claude: the default model' 'claude-opus-5-5' $rq.model
Assert-Equal 'Claude: the key goes in its header' 'test-key-123' $rq.headers['x-api-key']
Assert-True  'Claude: the key is not in the body' ($rq.body -notmatch 'test-key-123')
Assert-True  'Claude: the body has the system text and one user message' ($rq.body -match '"system":"sys"' -and $rq.body -match '"role":"user"' -and $rq.body -match '"max_tokens":16000')
$ac.Ai.Provider = 'Compatible'; $ac.Ai.ApiKey = ''; $ac.Ai.Model = 'llama3.1'; $ac.Ai.Address = 'http://localhost:11434/v1/'
$rq = New-VdAiRequest $ac 'sys' 'user text' 16000
Assert-Equal 'local model: the address' 'http://localhost:11434/v1/chat/completions' $rq.uri
Assert-Equal 'local model: no key header when there is no key' 0 $rq.headers.Count
Assert-True  'local model: the answer is asked for in one piece' ($rq.body -match '"stream":false')

Assert-Equal 'the text of a Claude answer' 'ab' (Get-VdAiReplyText 'Anthropic' '{"stop_reason":"end_turn","content":[{"type":"thinking","thinking":""},{"type":"text","text":"a"},{"type":"text","text":"b"}]}')
Assert-Equal 'the text of a local answer, without its reasoning' '{"x":1}' (Get-VdAiReplyText 'Compatible' '{"choices":[{"finish_reason":"stop","message":{"content":"<think>hm</think>{\"x\":1}"}}]}').Trim()
$threw = ''; try { [void](Get-VdAiReplyText 'Anthropic' '{"stop_reason":"refusal","content":[]}') } catch { $threw = $_.Exception.Message }
Assert-True  'a declined answer is reported' ($threw -match 'declined')
$threw = ''; try { [void](Get-VdAiReplyText 'Compatible' '{"choices":[{"finish_reason":"length","message":{"content":"{"}}]}') } catch { $threw = $_.Exception.Message }
Assert-True  'a cut-off answer is reported' ($threw -match 'cut off')
$threw = ''; try { [void](Get-VdAiReplyText 'Compatible' '<html>login</html>') } catch { $threw = $_.Exception.Message }
Assert-True  'an answer that is not JSON is reported' ($threw -match 'JSON')
$am = ConvertFrom-VdAiModels '{"object":"list","data":[{"id":"old-model","created":100},{"id":"new-model","created":300},{"id":"bad name!","created":400},{"id":"mid-model","created":200},{"id":"new-model","created":300}]}'
Assert-Equal 'the model list is the newest first, without bad names and doubles' 'new-model,mid-model,old-model' ($am -join ',')
$am = ConvertFrom-VdAiModels '{"data":[{"id":"models/b-model"},{"id":"models/a-model"}]}'
Assert-Equal 'a model list with no dates keeps its order, and loses the models/ prefix' 'b-model,a-model' ($am -join ',')
$am = ConvertFrom-VdAiModels '[{"id":"x-1","created":5},{"id":"x-2","created":9}]'
Assert-Equal 'a model list that is a plain array is read' 'x-2,x-1' ($am -join ',')
$am = ConvertFrom-VdAiModels '{"data":[{"id":"c-old","created_at":"2025-02-01T00:00:00Z"},{"id":"c-new","created_at":"2026-02-01T00:00:00Z"}]}'
Assert-Equal 'a model list with dates as text is the newest first' 'c-new,c-old' ($am -join ',')
$threw = ''; try { [void](ConvertFrom-VdAiModels '{"data":[]}') } catch { $threw = $_.Exception.Message }
Assert-True  'an empty model list is reported' ($threw -match 'no model names')
$ac.Ai.Provider = 'Compatible'; $ac.Ai.ApiKey = ''; $ac.Ai.Model = ''; $ac.Ai.Address = 'http://localhost:11434/v1/'
$mq = New-VdAiModelsRequest $ac
Assert-Equal 'the model list of a local address, with no model name set' 'http://localhost:11434/v1/models' $mq.uri
$ac.Ai.Provider = 'Anthropic'
$threw = ''; try { [void](New-VdAiModelsRequest $ac) } catch { $threw = $_.Exception.Message }
Assert-True  'the model list of Claude needs a key' ($threw -match 'key')
$ac.Ai.Provider = 'Compatible'; $ac.Ai.Model = 'llama3.1'

$pj = ConvertFrom-VdAiJson ('Here you go:' + "`n" + '```json' + "`n" + '{"summary":"S","steps":["one","two"],"restart":"Yes, after install","workaround":"","watch":"W","extra":"dropped"}' + "`n" + '```')
$pl = ConvertTo-VdAiPlan $pj
Assert-Equal 'plan: the summary' 'S' $pl.summary
Assert-Equal 'plan: the steps' 2 @($pl.steps).Count
Assert-Equal 'plan: restart is yes, no or unknown' 'yes' $pl.restart
Assert-True  'plan: a part that was not asked for is dropped' (-not $pl.ContainsKey('extra'))
Assert-Equal 'plan: an odd restart value becomes unknown' 'unknown' (ConvertTo-VdAiPlan (ConvertFrom-VdAiJson '{"summary":"S","steps":["one"],"restart":"maybe"}')).restart
$threw = ''; try { [void](ConvertTo-VdAiPlan (ConvertFrom-VdAiJson '{"summary":"S","steps":[]}')) } catch { $threw = $_.Exception.Message }
Assert-True  'plan: no steps is refused' ($threw -match 'no steps')
$threw = ''; try { [void](ConvertFrom-VdAiJson 'Sure, here is some advice.') } catch { $threw = $_.Exception.Message }
Assert-True  'an answer with no JSON is refused' ($threw -match 'form that was asked')
Assert-Equal 'text loses control characters and is cut to size' 'ab' (ConvertTo-VdAiText ("a" + [char]7 + "bcdef") 2)
Assert-Equal 'a list where text was asked for gives no text' '' (ConvertTo-VdAiText @('x', 'y') 50)

$rbJson = '{"goal":"G","phases":[{"name":"Check","steps":[{"do":"c","result":"rc"}]},{"name":"Roll out","steps":[{"do":"r","cmd":"x.exe /S","result":"rr"}]},{"name":"Test on one device","steps":[{"do":"t","result":"rt"}]},{"name":"Party","steps":[{"do":"p","result":"rp"}]}],"done":["D1"]}'
$rb = ConvertTo-VdAiRunbook (ConvertFrom-VdAiJson $rbJson)
Assert-Equal 'runbook: the parts come in the fixed order, and an unknown part is dropped' 'Test on one device|Roll out|Check' (@($rb.phases | ForEach-Object { $_.name }) -join '|')
Assert-Equal 'runbook: a command is kept with its step' 'x.exe /S' $rb.phases[1].steps[0].cmd
Assert-Equal 'runbook: every step keeps its result' 'rt' $rb.phases[0].steps[0].result
$threw = ''; try { [void](ConvertTo-VdAiRunbook (ConvertFrom-VdAiJson $rbJson.Replace('"result":"rr"', '"result":""'))) } catch { $threw = $_.Exception.Message }
Assert-True  'runbook: a step with no result is refused' ($threw -match 'no result')
$threw = ''; try { [void](ConvertTo-VdAiRunbook (ConvertFrom-VdAiJson $rbJson.Replace('"name":"Check"', '"name":"Other"'))) } catch { $threw = $_.Exception.Message }
Assert-True  'runbook: a missing Check part is refused' ($threw -match "no 'Check' part")
$threw = ''; try { [void](ConvertTo-VdAiRunbook (ConvertFrom-VdAiJson $rbJson.Replace('"done":["D1"]', '"done":[]'))) } catch { $threw = $_.Exception.Message }
Assert-True  'runbook: no finish line is refused' ($threw -match 'finished')

# What is sent holds what the run found, as counts, and no name of a device or a person.
$fvIdx = New-Object 'System.Collections.Generic.Dictionary[string,int]' ([StringComparer]::OrdinalIgnoreCase); $fvIdx['CVE-2099-0001'] = 0
$fg0 = New-Object 'System.Collections.Generic.List[int]'; $fg0.Add(0); $fg0.Add(1)
$fcg = New-Object 'System.Collections.Generic.List[int]'; $fcg.Add(0)
$fm = @{ vIdx = $fvIdx; ids = @('CVE-2099-0001'); cnt = @(2); possGroups = @($null); cveGroups = @(, $fcg); gDevs = @(, $fg0); generated = '2099-02-03T04:05:06Z'
    gC = @(, [int[]]@(0)); isKev = @($true); w = @(5)
    vul = @(@{ t = 'Acme App flaw'; sev = 'High'; cvss = 8.1; epss = 0.1; kev = $null; prod = 'Acme App'; desc = 'A flaw.'; pub = '2099-01-01'; kb = @('5012345') })
    grp = @(@{ k = 'app'; prod = 'Acme App'; v = '1.0'; fix = 'Update to 2.0 or later' })
    devs = @(@{ n = 'SECRET-PC-01'; u = 'jane.doe'; srv = $true; src = @('sccm'); os = 'Windows Server 2099' }, @{ n = 'SECRET-PC-02'; u = 'john.roe'; src = @('sccm', 'intune'); os = 'Windows 99' }) }
$facts = ConvertTo-VdJson (Get-VdAiFacts $fm 'cve-2099-0001' (Get-VdDefaultConfig))
Assert-True  'the facts hold the fix and the update' ($facts -match 'Update to 2.0 or later' -and $facts -match 'KB5012345' -and $facts -match '"installedVersion":"1.0"')
Assert-True  'the facts hold no device name and no user name' ($facts -notmatch 'SECRET-PC' -and $facts -notmatch 'jane' -and $facts -notmatch 'john')
$ff = Get-VdAiFacts $fm 'CVE-2099-0001' (Get-VdDefaultConfig)
Assert-True  'the facts hold what the run found: devices, servers and workstations' ($ff.found.devices -eq 2 -and $ff.found.servers -eq 1 -and $ff.found.workstations -eq 1 -and $ff.found.runOn -eq '2099-02-03T04:05:06Z')
Assert-Equal 'the facts say which source lists the devices' 'SCCM 2|Intune 1' (@($ff.found.listedBy | ForEach-Object { "$($_.source) $($_.devices)" }) -join '|')
Assert-Equal 'each fix row has its number of devices' 2 $ff.fixes[0].devices
$prompt = New-VdAiPrompt $ff 'runbook' $pl
Assert-True  'the runbook request names the five parts and carries the plan' ($prompt -match 'Prepare, Test on one device, Roll out, Check, Undo' -and $prompt -match '"summary":"S"')
Assert-True  'the runbook is asked for the technicians, and the plan for the managers' ($prompt -match 'IT technicians' -and (New-VdAiPrompt $ff 'plan' $null) -match 'managers who approve')
# A Fix first action is planned as one piece of work.
$fa = Get-VdAiFacts $fm 'fix:p|acme app' (Get-VdDefaultConfig)
Assert-True  'an action has its label, its devices and its vulnerabilities' ($fa.action -eq 'Update Acme App' -and $fa.found.devices -eq 2 -and $fa.vulnerabilities.count -eq 1 -and $fa.vulnerabilities.knownExploited -eq 1 -and $fa.vulnerabilities.worst[0].id -eq 'CVE-2099-0001')
# A retired product has no newer version. The action is Remove, and the facts say so.
Assert-True  'classic Teams is a retired product' ($null -ne (Get-VdRetired 'Microsoft Teams Classic') -and $null -ne (Get-VdRetired 'Teams Machine-Wide Installer'))
Assert-True  'the new Teams is not a retired product' ($null -eq (Get-VdRetired 'Microsoft Teams') -and $null -eq (Get-VdRetired 'Microsoft Teams Meeting Add-in for Microsoft Office'))
Assert-True  'Skype is retired, Skype for Business is not' ($null -ne (Get-VdRetired 'Microsoft Skype') -and $null -eq (Get-VdRetired 'Skype for Business Basic 2016'))
Assert-Equal 'a retired product gets Remove' 'Remove Adobe Flash Player' (Get-VdProductAction 'Adobe Flash Player')
Assert-Equal 'another product gets Update' 'Update Google Chrome' (Get-VdProductAction 'Google Chrome')
Assert-True  'what to do for a retired product is to remove it' ((Get-VdFixText @{ k = 'dfd'; prod = 'Microsoft Teams Classic'; fix = 'Update Teams' }) -match '^Remove it\. Microsoft retired classic Teams')
Assert-True  'a Microsoft update for a retired product also says remove it' ((Get-VdFixText @{ k = 'kb'; prod = 'Microsoft Silverlight'; fix = 'Deploy KB1' }) -match '^Remove it\. Microsoft ended Silverlight')
Assert-Equal 'a Microsoft update for another product keeps its own text' 'Deploy KB1' (Get-VdFixText @{ k = 'kb'; prod = 'Microsoft Office'; fix = 'Deploy KB1' })
Assert-Equal 'a product that is not retired keeps its own text' 'Update to 2.0 or later' (Get-VdFixText @{ k = 'app'; prod = 'Acme App'; fix = 'Update to 2.0 or later' })
$fmR = $fm.Clone(); $fmR.grp = @(@{ k = 'dfd'; prod = 'Microsoft Teams Classic'; v = '1.6'; fix = 'Update Teams' })
$faR = Get-VdAiFacts $fmR 'fix:p|microsoft teams classic' (Get-VdDefaultConfig)
Assert-True  'the AI facts of a retired product say Remove' ($faR.action -eq 'Remove Microsoft Teams Classic' -and $faR.fixes[0].whatToDo -match '^Remove it\.')
$appJs = [IO.File]::ReadAllText((Join-Path $root 'web\app.js'))
$jsRet = @([regex]::Matches($appJs, "\{ id: '([a-z-]+)', re: /(.+?)/i, why: '([^']+)'") | ForEach-Object { "$($_.Groups[1].Value)|$($_.Groups[2].Value)|$($_.Groups[3].Value)" })
$psRet = @($script:VdRetired | ForEach-Object { "$($_.id)|$($_.re)|$($_.why)" })
Assert-Equal 'the page and the server hold the same list of retired products' ($psRet -join ' ## ') ($jsRet -join ' ## ')
$threw = ''; try { [void](Get-VdAiFacts $fm 'fix:p|no such app' (Get-VdDefaultConfig)) } catch { $threw = $_.Exception.Message }
Assert-True  'an action that the run does not list is refused' ($threw -match 'nothing to plan')
Assert-True  'an action is saved under a short name, the same each time' ((Get-VdAiNoteKey 'fix:p|acme app') -match '^FIX-[0-9A-F]{16}$' -and (Get-VdAiNoteKey 'fix:p|acme app') -eq (Get-VdAiNoteKey 'fix:p|acme app') -and (Get-VdAiNoteKey 'fix:p|other') -ne (Get-VdAiNoteKey 'fix:p|acme app'))
Assert-Equal 'an odd target has no name to save under' '' (Get-VdAiNoteKey '..\..\config')
# The plan belongs to what was found.
$bk = (Get-VdAiBasis $ff).key
$fm.grp[0]['v'] = '1.1'
Assert-True  'another installed version makes the plan out of date' ((Get-VdAiBasis (Get-VdAiFacts $fm 'CVE-2099-0001' (Get-VdDefaultConfig))).key -ne $bk)
$fm.grp[0]['v'] = '1.0'
Assert-Equal 'the same findings keep the plan' $bk (Get-VdAiBasis (Get-VdAiFacts $fm 'CVE-2099-0001' (Get-VdDefaultConfig))).key
$fg1 = New-Object 'System.Collections.Generic.List[int]'; $fg1.Add(1)
$fm1 = $fm.Clone(); $fm1.gDevs = @(, $fg1)
$f1 = Get-VdAiFacts $fm1 'CVE-2099-0001' (Get-VdDefaultConfig)
Assert-True  'one device: the runbook has no test on a first device' ((New-VdAiPrompt $f1 'runbook' $pl) -match 'in this order: Prepare, Roll out, Check, Undo\.' -and (New-VdAiPrompt $f1 'runbook' $pl) -match 'one device')
$rb1 = ConvertTo-VdAiRunbook (ConvertFrom-VdAiJson $rbJson.Replace('"name":"Test on one device"', '"name":"Prepare"')) $true
Assert-Equal 'one device: a runbook with no test part is taken' 'Prepare|Roll out|Check' (@($rb1.phases | ForEach-Object { $_.name }) -join '|')
$fm0 = $fm.Clone(); $fm0.gDevs = @(, (New-Object 'System.Collections.Generic.List[int]'))
$threw = ''; try { [void](Get-VdAiFacts $fm0 'CVE-2099-0001' (Get-VdDefaultConfig)) } catch { $threw = $_.Exception.Message }
Assert-True  'no plan for a CVE that the run found on no device' ($threw -match 'nothing to plan')
$pm = ConvertTo-VdAiPlan (ConvertFrom-VdAiJson '{"summary":"S","steps":["one"],"why":"W","impact":"I","rollback":"R","success":"OK"}')
Assert-True  'plan: the parts for the managers are kept' ($pm.why -eq 'W' -and $pm.impact -eq 'I' -and $pm.rollback -eq 'R' -and $pm.success -eq 'OK')
$stt = Get-VdAiState (Get-VdDefaultConfig) 'CVE-2099-0001' $fm
Assert-True  'the state says what the run found now' ($stt.found.devices -eq 2 -and $stt.stale -eq '')
$threw = ''; try { Start-VdAiJob (Get-VdDefaultConfig) $fm 'CVE-2099-0001' 'plan' } catch { $threw = $_.Exception.Message }
Assert-True  'nothing is asked while AI help is off' ($threw -match 'AI help is off')
Assert-True  'the state of an odd ID reads no file' ($null -eq (Get-VdAiState (Get-VdDefaultConfig) '..\..\config').plan)

# ---------------------------------------------------------------- this computer as a source
Write-Host 'This computer'
. (Join-Path $PSScriptRoot '..\lib\Local.ps1')
Assert-True  'this computer is off in a new install' (-not (Get-VdDefaultConfig).Local.Enabled)
Assert-Equal 'the build gets its four parts' '10.0.19045.5011' (Get-VdLocalBuild @{ CurrentMajorVersionNumber = 10; CurrentMinorVersionNumber = 0; CurrentBuildNumber = '19045'; UBR = 5011 })
Assert-Equal 'an old Windows reads its version text' '6.3.9600.20000' (Get-VdLocalBuild @{ CurrentVersion = '6.3'; CurrentBuild = '9600'; UBR = 20000 })
Assert-Equal 'no build number gives no build' '' (Get-VdLocalBuild @{ ProductName = 'Windows' })
Assert-Equal 'Windows 11 is named by its build' 'Microsoft Windows 11 Pro' (Get-VdLocalOsName @{ ProductName = 'Windows 10 Pro'; CurrentBuildNumber = '26100' })
Assert-Equal 'Windows 10 keeps its name' 'Microsoft Windows 10 Home' (Get-VdLocalOsName @{ ProductName = 'Windows 10 Home'; CurrentBuildNumber = '19045' })
Assert-Equal 'a server keeps its name' 'Microsoft Windows Server 2016 Standard' (Get-VdLocalOsName @{ ProductName = 'Windows Server 2016 Standard'; CurrentBuildNumber = '14393' })
$la = ConvertTo-VdLocalApp @{ DisplayName = ' Acme Reader '; DisplayVersion = '1.2.3'; Publisher = 'Acme' }
Assert-True  'a program becomes an app row' ($la.n -eq 'Acme Reader' -and $la.v -eq '1.2.3' -and $la.p -eq 'Acme')
Assert-True  'an entry with no name is left out' ($null -eq (ConvertTo-VdLocalApp @{ DisplayVersion = '1.0' }))
Assert-True  'a system component is left out' ($null -eq (ConvertTo-VdLocalApp @{ DisplayName = 'Part'; SystemComponent = 1 }))
Assert-True  'an update entry is left out' ($null -eq (ConvertTo-VdLocalApp @{ DisplayName = 'Fix'; ReleaseType = 'Security Update' }) -and $null -eq (ConvertTo-VdLocalApp @{ DisplayName = 'Fix'; ParentKeyName = 'Acme' }))
$ls = @{ apps = @(@{ n = 'Acme Reader'; v = '1.2.3' }, @{ n = 'Other'; v = '2' }); missing = @(@{ kb = '5001111'; title = 'A' }, @{ kb = '5001111'; title = 'A again' }, @{ kb = ''; title = 'No number' }, @{ kb = '5002222'; title = 'B' }) }
$li = @(Get-VdLocalInstalls $ls @{ 'Acme Reader' = 1 })
Assert-True  'only the matched app names are placed on this computer' ($li.Count -eq 1 -and $li[0][0] -eq 'local:1' -and $li[0][1] -eq 'Acme Reader' -and $li[0][2] -eq '1.2.3')
$lk = @(Get-VdLocalRequiredKbs $ls ([string[]]@('5001111', '5009999')))
Assert-True  'a missing update is reported once, and only when asked for' ($lk.Count -eq 1 -and $lk[0][1] -eq '5001111')
$lc = Get-VdDefaultConfig; $lc.Local.CheckUpdates = $false
$lsrc = Get-VdLocalInventory $lc
Assert-True  'this computer is one Windows device with a build' ($lsrc.kind -eq 'local' -and @($lsrc.devices).Count -eq 1 -and $lsrc.devices[0].platform -eq 'Windows' -and $lsrc.devices[0].build -match '^\d+\.\d+\.\d+')
Assert-True  'Windows Update is not asked when the setting is off' (@($lsrc.missing).Count -eq 0 -and $lsrc.warnings.Count -eq 0)
Assert-True  'the test names the Windows build' ((Test-VdLocal $lc) -match 'build \d+\.\d+\.\d+')
$lf = Get-VdAiFacts $fm 'CVE-2099-0001' $lc
Assert-True  'with no source, the AI is told SCCM and Intune' (($lf.rollOutTools -join ',') -eq 'SCCM,Intune,Any other tool')
$lc.Local.Enabled = $true
Assert-True  'with this computer only, the AI is told a manual install' (((Get-VdAiFacts $fm 'CVE-2099-0001' $lc).rollOutTools -join ',') -eq 'Manual install on this computer,Any other tool')

# ---------------------------------------------------------------- branding
Write-Host 'Branding'
. (Join-Path $PSScriptRoot '..\lib\Brand.ps1')
$bd = (Get-VdDefaultConfig).Report
Assert-True  'a new install has no logo, color, font or voice' (-not $bd.Logo -and -not $bd.Color -and -not $bd.Accent -and -not $bd.Font -and -not $bd.Voice)
Assert-Equal 'a short color gets its long form' '#aabbcc' (ConvertTo-VdBrandColor '#ABC')
Assert-Equal 'text that is no color gives no color' '' (ConvertTo-VdBrandColor 'navy blue')
$pick = Select-VdBrandColors @{ '#ffffff' = 900; '#222222' = 500; '#0b3d6b' = 120; '#123f70' = 40; '#f58220' = 60; '#fafafa' = 300 }
Assert-Equal 'the main color is the dark, strong color used most' '#0b3d6b' $pick.primary
Assert-Equal 'the second color is a brighter color with another hue' '#f58220' $pick.accent
Assert-Equal 'greys alone give no brand color' '' (Select-VdBrandColors @{ '#ffffff' = 9; '#333333' = 5; '#cccccc' = 2 }).primary
$hc = @{}; Get-VdBrandHexCounts 'a{color:#0B3D6B} b{background:#0b3d6b;border:1px solid #F58220} c{color:#abc}' $hc
Assert-True  'colors are counted from style text, in any letter case' ($hc['#0b3d6b'] -eq 2 -and $hc['#f58220'] -eq 1 -and $hc.Count -eq 2)
Assert-Equal 'a website with no scheme is read over https' 'https://www.contoso.com/' (Get-VdBrandUrl 'www.contoso.com')
foreach ($bad in 'http://www.contoso.com', 'https://localhost/', 'https://10.0.0.5/', 'https://intranet/', 'https://user:pw@www.contoso.com/', 'file:///c:/x') {
    $threw = ''; try { [void](Get-VdBrandUrl $bad) } catch { $threw = $_.Exception.Message }
    Assert-True "the website $bad is refused" ([bool]$threw)
}
Assert-Equal 'a PNG logo is accepted' '' (Test-VdBrandSetting 'Report.Logo' 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==')
Assert-True  'a logo that is page code is refused' ((Test-VdBrandSetting 'Report.Logo' 'data:image/svg+xml;base64,PHN2Zz4=') -match 'PNG or JPEG')
Assert-True  'a logo address on the web is refused' ((Test-VdBrandSetting 'Report.Logo' 'https://www.contoso.com/logo.png') -match 'PNG or JPEG')
Assert-True  'a color that could carry style code is refused' ((Test-VdBrandSetting 'Report.Color' '#fff;}body{display:none') -match '#1757ac' -and (Test-VdBrandSetting 'Report.Accent' 'red') -match '#1757ac')
Assert-Equal 'a color is accepted' '' (Test-VdBrandSetting 'Report.Color' '#0B3D6B')
Assert-Equal 'empty branding is accepted' '' (Test-VdBrandSetting 'Report.Color' '')
Assert-True  'a voice that is too long is refused' ((Test-VdBrandSetting 'Report.Voice' ('x' * 301)) -match '300')
Assert-True  'a website on this computer is refused in the settings' ([bool](Test-VdBrandSetting 'Report.Website' 'https://localhost/'))
Assert-Equal 'other report settings are not checked here' '' (Test-VdBrandSetting 'Report.OrgName' 'Contoso <b>')
$guide = 'Contoso brand guide. Primary: #0B3D6B (Contoso Navy). Accent: #F58220. Font: Gill Sans. We write plain and direct.'
$bg = ConvertTo-VdBrand (ConvertFrom-VdAiJson '{"name":"Contoso","primary":"#0B3D6B","accent":"#f58220","font":"calibri","voice":"plain and direct","extra":"x"}') $guide
Assert-True  'the brand guide answer is cut to the parts that were asked for' ($bg.primary -eq '#0b3d6b' -and $bg.accent -eq '#f58220' -and $bg.font -eq 'Calibri' -and $bg.voice -eq 'plain and direct' -and -not $bg.ContainsKey('extra'))
Assert-True  'colors that the text gives are not marked' ($bg.note -notmatch '^Check #')
$bg = ConvertTo-VdBrand (ConvertFrom-VdAiJson '{"primary":"#123456","font":"Papyrus"}') $guide
Assert-True  'a color that the text does not give is marked, and an unknown font is dropped' ($bg.note -match '^Check #123456' -and $bg.font -eq '')
$threw = ''; try { [void](ConvertTo-VdBrand (ConvertFrom-VdAiJson '{"primary":"dark blue"}') $guide) } catch { $threw = $_.Exception.Message }
Assert-True  'an answer with no usable main color is refused' ($threw -match 'no main color')
$threw = ''; try { [void](Read-VdBrandGuide (Get-VdDefaultConfig) $guide) } catch { $threw = $_.Exception.Message }
Assert-True  'the brand guide is not sent while AI help is off' ($threw -match 'AI help is off')
$vc = Get-VdDefaultConfig; $vc.Report.Voice = 'plain, direct, no hype'
Assert-Equal 'the voice goes to the AI model with the findings' 'plain, direct, no hype' (Get-VdAiFacts $fm 'CVE-2099-0001' $vc).writeInThisVoice
Assert-True  'no voice, no voice line' (-not (Get-VdAiFacts $fm 'fix:p|acme app' (Get-VdDefaultConfig)).Contains('writeInThisVoice'))

Write-Host 'Sign-in and roles'
. (Join-Path $PSScriptRoot '..\lib\Access.ps1')
$wd = (Get-VdDefaultConfig).Web
Assert-True  'a new install asks Windows who opens the page, with no group set' ($wd.SignIn -eq $true -and -not $wd.AdminGroup -and -not $wd.ViewerGroup)
$none = { param($g) $false }
$inAdmins = { param($g) $g -eq 'CONTOSO\Vuln Admins' }
$inViewers = { param($g) $g -eq 'CONTOSO\Vuln Readers' }
$inBoth = { param($g) $true }
Assert-Equal 'the account that runs Bworld Secure is an administrator' 'admin' (Get-VdRole 'S-1-5-21-1-1001' 'S-1-5-21-1-1001' $none '' '')
Assert-Equal 'another account gets nothing when no group is set' 'none' (Get-VdRole 'S-1-5-21-1-1002' 'S-1-5-21-1-1001' $inBoth '' '')
Assert-Equal 'a member of the administrators group is an administrator' 'admin' (Get-VdRole 'S-1-5-21-1-1002' 'S-1-5-21-1-1001' $inAdmins 'CONTOSO\Vuln Admins' 'CONTOSO\Vuln Readers')
Assert-Equal 'a member of the viewers group is a viewer' 'viewer' (Get-VdRole 'S-1-5-21-1-1002' 'S-1-5-21-1-1001' $inViewers 'CONTOSO\Vuln Admins' 'CONTOSO\Vuln Readers')
Assert-Equal 'a member of both groups is an administrator' 'admin' (Get-VdRole 'S-1-5-21-1-1002' 'S-1-5-21-1-1001' $inBoth 'CONTOSO\Vuln Admins' 'CONTOSO\Vuln Readers')
Assert-Equal 'a member of neither group gets nothing' 'none' (Get-VdRole 'S-1-5-21-1-1002' 'S-1-5-21-1-1001' $none 'CONTOSO\Vuln Admins' 'CONTOSO\Vuln Readers')
Assert-Equal 'a caller Windows did not name gets nothing' 'none' (Get-VdRole '' 'S-1-5-21-1-1001' $inBoth 'CONTOSO\Vuln Admins' 'CONTOSO\Vuln Readers')
Assert-Equal 'a group name of only spaces counts as not set' 'none' (Get-VdRole 'S-1-5-21-1-1002' 'S-1-5-21-1-1001' $inBoth '  ' ' ')
foreach ($p in '/', '/app.js', '/app.css', '/data/latest.js', '/data/history.js', '/api/whoami', '/api/status', '/api/settings', '/api/accepted', '/api/events', '/api/code', '/api/code/libs', '/api/livescan') {
    Assert-True "a viewer may read $p" (Test-VdViewerRoute 'GET' $p)
}
foreach ($p in '/api/ai', '/api/log', '/api/certs', '/api/apistatus', '/api/apikeys', '/api/apimask', '/api/apibridge', '/api/apicert', '/api/aimodels', '/api/test', '/api/run', '/api/update/check', '/config.json') {
    Assert-True "a viewer may not read $p" (-not (Test-VdViewerRoute 'GET' $p))
}
foreach ($p in '/api/settings', '/api/accepted', '/api/events', '/api/livescan', '/api/run', '/api/ai', '/api/schedule', '/api/update/install') {
    Assert-True "a viewer may not change $p" (-not (Test-VdViewerRoute 'POST' $p))
}
$vcfg = Get-VdDefaultConfig; $vcfg.Sccm.SqlServer = 'sql01.example.com'; $vcfg.Azure.TenantId = 'tenant-1'; $vcfg.Report.OrgName = 'Example Org'; $vcfg.Ai.Address = 'http://localhost:11434/v1'
$vv = Get-VdViewerConfig $vcfg
Assert-Equal 'a viewer gets the report settings' 'Example Org' $vv.config.Report.OrgName
Assert-True  'a viewer gets no server, tenant or AI settings' ($vv.config.Sccm.Count -eq 0 -and $vv.config.Azure.Count -eq 0 -and $vv.config.Ai.Count -eq 0 -and $vv.config.Web.Count -eq 0 -and $vv.config.Update.Count -eq 0)
Assert-True  'a viewer does not get the program folder' (-not $vv.ContainsKey('path') -and -not $vv.ContainsKey('update'))
Assert-Equal 'a normal group name is accepted' '' (Test-VdGroupName 'viewers group' 'CONTOSO\Security Team')
Assert-True  'a group name with odd characters is refused' ((Test-VdGroupName 'viewers group' 'CONTOSO\Team"|calc') -match 'Windows group name')
$threw = ''; $gc = Get-VdDefaultConfig; $gc.Web.ViewerGroup = 'NoSuchDomain-zz9\No such group zz9'
try { [void](Test-VdAccessGroups $gc) } catch { $threw = $_.Exception.Message }
Assert-True  'a group Windows does not know is reported' ($threw -match 'does not know the viewers group')
Assert-True  'with no group, the check says who can open the page' ((Test-VdAccessGroups (Get-VdDefaultConfig)) -match '^No group is set\.')
Assert-True  'the no-access page escapes the account name' ((Get-VdNoAccessHtml 'A<b>&') -match 'A&lt;b&gt;&amp;' )

# ---------------------------------------------------------------- accepted risks: who, the end date and the log; evidence for a month
Write-Host 'Accepted risks and evidence'
$savedData4 = $script:VdData; $savedAcc = $script:VdAcceptedPath; $savedAccLog = $script:VdAcceptedLogPath
$script:VdData = Join-Path ([IO.Path]::GetTempPath()) ('bws-acc-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $script:VdData | Out-Null
$script:VdAcceptedPath = Join-Path $script:VdData 'accepted.json'
$script:VdAcceptedLogPath = Join-Path $script:VdData 'accepted-log.json'
try {
    $d30 = (Get-Date).AddDays(30).ToString('yyyy-MM-dd'); $d90 = (Get-Date).AddDays(90).ToString('yyyy-MM-dd'); $todayT = (Get-Date).ToString('yyyy-MM-dd')
    $ar = Add-VdAccepted 'cve' 'cve-2099-0001' 'Vendor fix is due' $d30 'CONTOSO\alex'
    Assert-Equal 'an accepted risk records the person who asked' 'CONTOSO\alex' $ar.by
    $ar2 = Add-VdAccepted 'device' 'SRV-TEST-01' 'Server is retired next month' $d30 ''
    Assert-True  'with no person given, the account that runs Bworld Secure is recorded' ($ar2.by -eq [Security.Principal.WindowsIdentity]::GetCurrent().Name)
    $ch = Set-VdAcceptedUntil $ar.id $d90 'CONTOSO\sam'
    Assert-True  'a new end date keeps the same accepted risk' ($ch['id'] -eq $ar.id -and $ch['until'] -eq $d90 -and $ch['reason'] -eq 'Vendor fix is due' -and $ch['by'] -eq 'CONTOSO\alex')
    Assert-True  'a new end date records the day and the person' ($ch['changed'] -eq $todayT -and $ch['changedBy'] -eq 'CONTOSO\sam')
    Assert-Equal 'the new end date is saved' $d90 ([string](@(Get-VdAccepted | Where-Object { $_['id'] -eq $ar.id })[0]['until']))
    foreach ($bad in @(@('the same end date', $d90, 'end date it has now'), @('an end date that is not a date', 'soon', 'Pick an end date'), @('an end date in the past', '2020-01-01', 'between tomorrow'), @('an end date over a year ahead', (Get-Date).AddDays(400).ToString('yyyy-MM-dd'), 'between tomorrow'))) {
        $threw = ''; try { [void](Set-VdAcceptedUntil $ar.id $bad[1] 'CONTOSO\sam') } catch { $threw = $_.Exception.Message }
        Assert-True "$($bad[0]) is refused" ($threw -match $bad[2])
    }
    $threw = ''; try { [void](Set-VdAcceptedUntil 'nosuchid' $d30 'CONTOSO\sam') } catch { $threw = $_.Exception.Message }
    Assert-True  'an unknown accepted risk is refused' ($threw -match 'not found')
    Remove-VdAccepted $ar2.id 'CONTOSO\sam'
    $lg = @(Get-VdAcceptedLog)
    Assert-Equal 'every change is in the log' 'add,add,date,remove' (($lg | ForEach-Object { $_['action'] }) -join ',')
    Assert-True  'the log keeps the old end date and the person' ($lg[2]['from'] -eq $d30 -and $lg[2]['until'] -eq $d90 -and $lg[2]['by'] -eq 'CONTOSO\sam')
    Assert-True  'the log names what was removed and who removed it' ($lg[3]['key'] -eq 'SRV-TEST-01' -and $lg[3]['by'] -eq 'CONTOSO\sam')
    Assert-Equal 'the changes of one CVE are found in any letter case' 2 (@((Get-VdEvidenceFor 'cve' 'CVE-2099-0001').log).Count)

    # Two runs: the second one no longer finds CVE-2099-0002, so it counts as fixed.
    $info = @{ 'CVE-2099-0001' = @('Critical', '2099-02-01', 'First test CVE'); 'CVE-2099-0002' = @('High', '', 'Second test CVE'); 'CVE-2099-0003' = @('Low', '', 'Not on a device') }
    [void](Update-VdAge @{ 'CVE-2099-0001' = 1; 'CVE-2099-0002' = 1 } @{} $true $info)
    [void](Update-VdAge @{ 'CVE-2099-0001' = 1 } @{} $true $info)
    $ageSt = Read-VdJsonFile (Join-Path $script:VdData 'age-demo.json')
    Assert-True  'the severity and title of a fixed CVE are kept' ($ageSt['info']['CVE-2099-0002'][0] -eq 'High' -and $ageSt['info']['CVE-2099-0002'][2] -eq 'Second test CVE')
    Assert-True  'nothing is kept for a CVE that was never on a device' (-not $ageSt['info'].ContainsKey('CVE-2099-0003'))
    $ev = Get-VdEvidence ((Get-Date).ToString('yyyy-MM')) $true
    $fx = @($ev.fixed)
    Assert-True  'evidence lists the CVE fixed this month, with its dates' ($fx.Count -eq 1 -and $fx[0].id -eq 'CVE-2099-0002' -and $fx[0].first -eq $todayT -and $fx[0].fixed -eq $todayT -and $fx[0].sev -eq 'High' -and $fx[0].t -eq 'Second test CVE')
    Assert-Equal 'evidence lists what was first found this month' 'CVE-2099-0001,CVE-2099-0002' ((@($ev.found) | ForEach-Object { $_.id } | Sort-Object) -join ',')
    Assert-True  'evidence carries the CISA due date of a known exploited CVE' ((@($ev.found) | Where-Object { $_.id -eq 'CVE-2099-0001' }).kevDue -eq '2099-02-01')
    Assert-Equal 'evidence counts what is open at the end of the month' 1 $ev.openAtEnd
    Assert-True  'evidence lists the changes to accepted risks and the list in force' (@($ev.log).Count -eq 4 -and @($ev.accepted).Count -eq 1)
    Assert-Equal 'a month with nothing in it is empty, not an error' 0 (@((Get-VdEvidence '2001-01' $true).fixed).Count)
    Assert-Equal 'real runs and demo runs are kept apart' 0 (@((Get-VdEvidence ((Get-Date).ToString('yyyy-MM')) $false).fixed).Count)
    $threw = ''; try { [void](Get-VdEvidence '2026-13' $true) } catch { $threw = $_.Exception.Message }
    Assert-True  'a month that is not a month is refused' ($threw -match 'Pick a month')
    Assert-True  'a viewer may read the evidence, and may not change an accepted risk' ((Test-VdViewerRoute 'GET' '/api/evidence') -and -not (Test-VdViewerRoute 'POST' '/api/accepted'))
} finally {
    Remove-Item $script:VdData -Recurse -Force -ErrorAction SilentlyContinue
    $script:VdData = $savedData4; $script:VdAcceptedPath = $savedAcc; $script:VdAcceptedLogPath = $savedAccLog
}

Write-Host 'Fixes you follow, due soon and replaced updates'
$savedData5 = $script:VdData; $savedFixes = $script:VdFixesPath
$script:VdData = Join-Path ([IO.Path]::GetTempPath()) ('bws-fix-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $script:VdData | Out-Null
$script:VdFixesPath = Join-Path $script:VdData 'fixes.json'
try {
    Assert-Equal 'fix key: a Windows version'              'os|Windows 11'   (Get-VdFixKey @{ k = 'os'; prod = 'Windows 11'; l = 'Windows 11 Version 23H2'; st = 'behind1' })
    Assert-Equal 'fix key: a Windows version out of support' 'osu|Windows 10' (Get-VdFixKey @{ k = 'os'; prod = 'Windows 10'; l = 'Windows 10 Version 1909'; st = 'unsupported' })
    Assert-Equal 'fix key: an app, in lower case'          'p|google chrome' (Get-VdFixKey @{ k = 'app'; prod = 'Google Chrome'; l = 'Google Chrome' })
    Assert-Equal 'fix key: a Defender finding on Windows joins the Windows fix' 'os|Windows 11' (Get-VdFixKey @{ k = 'dfd'; prod = 'Windows 11'; l = 'Windows 11' })
    $fg = @(
        @{ id = 0; k = 'app'; prod = 'Google Chrome'; l = 'Google Chrome'; c = @{ 'CVE-2099-1' = 1; 'CVE-2099-2' = 1 } },
        @{ id = 1; k = 'app'; prod = 'Google Chrome'; l = 'Chrome'; c = @{ 'CVE-2099-3' = 1 } },
        @{ id = 2; k = 'app'; prod = '7-Zip'; l = '7-Zip'; c = @{ 'CVE-2099-9' = 1 } },
        @{ id = 3; k = 'app'; prod = 'Notepad++'; l = 'Notepad++'; c = @{} }
    )
    $fd = @{ 0 = @(0, 1, 2); 1 = @(2, 3); 2 = @(4); 3 = @(0) }
    $fn = @('PC-A', 'PC-B', 'PC-C', 'PC-D', 'PC-E')
    $fc = Get-VdFixCounts $fg $fd $fn @{ 'CVE-2099-3' = 1 } @{} @{}
    Assert-Equal 'fix counts: a device in two groups of one product counts once' 4 $fc['p|google chrome'][0]
    Assert-Equal 'fix counts: devices with a known exploited CVE' 2 $fc['p|google chrome'][1]
    Assert-True  'fix counts: a group with no CVE is no fix' (-not $fc.ContainsKey('p|notepad++'))
    $fc2 = Get-VdFixCounts $fg $fd $fn @{} @{ 'CVE-2099-9' = 1 } @{ 'pc-a' = 1 }
    Assert-True  'fix counts: a fix with only accepted CVEs is left out' (-not $fc2.ContainsKey('p|7-zip'))
    Assert-Equal 'fix counts: an accepted device is left out' 3 $fc2['p|google chrome'][0]

    $threw = ''; try { [void](Add-VdFollowed 'p|google chrome' 'Update Google Chrome' 'CONTOSO\alex' $false) } catch { $threw = $_.Exception.Message }
    Assert-True  'a fix cannot be followed before the first run' ($threw -match 'Run a collection first')
    $fl = @(Update-VdFixCounts $fc $false)
    Assert-Equal 'the first run with counts follows nothing' 0 $fl.Count
    $it = Add-VdFollowed 'p|google chrome' 'Update Google Chrome' 'CONTOSO\alex' $false
    Assert-Equal 'a followed fix starts at the count of the last run' 4 $it.start
    Assert-Equal 'a followed fix records the person' 'CONTOSO\alex' $it.by
    $threw = ''; try { [void](Add-VdFollowed 'p|google chrome' 'Update Google Chrome' 'CONTOSO\alex' $false) } catch { $threw = $_.Exception.Message }
    Assert-True  'a fix is followed once' ($threw -match 'already')
    $threw = ''; try { [void](Add-VdFollowed 'p|no such app' 'Update it' 'CONTOSO\alex' $false) } catch { $threw = $_.Exception.Message }
    Assert-True  'a fix that is not in the results is refused' ($threw -match 'not in the results')
    $threw = ''; try { [void](Add-VdFollowed '..\x' 'Update it' 'CONTOSO\alex' $false) } catch { $threw = $_.Exception.Message }
    Assert-True  'a key that is not a fix is refused' ($threw -match 'Pick a fix')
    Assert-Equal 'demo data has its own list' 0 @(Get-VdFollowed $true).Count
    $fl = @(Update-VdFixCounts @{ 'p|google chrome' = @(1, 0) } $false)
    $pts = @($fl[0]['pts'])
    Assert-Equal 'a run on the same day replaces the point of that day' 1 $pts.Count
    Assert-Equal 'the point holds the new count' 1 ([int]$pts[0]['n'])
    $fl = @(Update-VdFixCounts @{ 'p|7-zip' = @(1, 0) } $false)
    Assert-True  'a fix that is on no device is marked done' ([string]$fl[0]['done'] -eq (Get-Date).ToString('yyyy-MM-dd'))
    $fl = @(Update-VdFixCounts @{ 'p|google chrome' = @(2, 0) } $false)
    Assert-True  'a fix that comes back is open again' (-not $fl[0]['done'])
    Remove-VdFollowed 'p|google chrome' $false 'CONTOSO\alex'
    Assert-Equal 'a fix you stop following is gone' 0 @(Get-VdFollowed $false).Count
    $threw = ''; try { Remove-VdFollowed 'p|google chrome' $false 'CONTOSO\alex' } catch { $threw = $_.Exception.Message }
    Assert-True  'stopping twice says so' ($threw -match 'not found')
    Assert-True  'a viewer may read the followed fixes, and may not follow one' ((Test-VdViewerRoute 'GET' '/api/follow') -and -not (Test-VdViewerRoute 'POST' '/api/follow'))

    $dgT = @{ prevSum = $null; newKev = @(); newCve = @(); fixed = 0 }
    $sumT = @{ kevDevices = 3; exposed = 9; current = 5; windows = 10 }
    $cfgT = Get-VdDefaultConfig
    $mailT = New-VdDigestMail $dgT $sumT @{ mttr = $null } 2 $cfgT $true 12
    Assert-True  'the email has the count that is due in the next 7 days' ($mailT.html -match 'due in the next 7 days</td><td[^>]*>12<')
    $mailT2 = New-VdDigestMail $dgT $sumT @{ mttr = $null } 2 $cfgT $true
    Assert-True  'without that count the email leaves the line out' ($mailT2.html -notmatch 'due in the next 7 days')
    $mailT3 = New-VdDigestMail $dgT $sumT @{ mttr = $null } 2 $cfgT $true 12 3
    Assert-True  'the email has the count that loses support in the next 90 days' ($mailT3.html -match 'lose support in the next 90 days</td><td[^>]*>3<' -and $mailT.html -notmatch 'lose support')

    . (Join-Path $PSScriptRoot '..\lib\Demo.ps1')
    $dd = New-VdDemoDeployStatus @{ groups = @(@{ id = 0; kb = '5001001' }, @{ id = 1; kb = '5001002' }, @{ id = 2; kb = '5001003' }); devices = @(1..40 | ForEach-Object { @{ name = "PC-$_"; groups = @{ 0 = 1; 1 = 1; 2 = 1 } } }) } @('5001001', '5001002', '5001003')
    $withSup = @($dd.Values | Where-Object { @($_.sup).Count })
    Assert-True  'demo data has an update that a newer one replaces' ($withSup.Count -ge 1)
    Assert-True  'the devices with the newer update are named' (@($withSup[0].supd).Count -eq [int]$withSup[0].sn)

    Assert-Equal 'an install error is written as Windows shows it' '0x80070070' (ConvertTo-VdHex -2147024784)
    Assert-Equal 'a small error code keeps eight digits' '0x00000005' (ConvertTo-VdHex 5)
    $mh = Merge-VdDevices @(
        @{ kind = 'intune'; devices = @(@{ id = 'intune:1'; name = 'PC-H1'; serial = 'SNHEALTH01'; platform = 'Windows'; ub = @{ fd = 50.0; sz = 237 } }) },
        @{ kind = 'sccm'; devices = @(@{ id = 'sccm:1'; name = 'PC-H1'; serial = 'SNHEALTH01'; platform = 'Windows'; ub = @{ fd = 20.5; rb = 4; sc = '2026-01-02' } }) })
    $mu = $mh.list[0].ub
    Assert-Equal 'update health: one device from two inventories' 1 $mh.list.Count
    Assert-True  'update health: what SCCM reports wins, and the rest is kept' ($mu.fd -eq 20.5 -and $mu.rb -eq 4 -and $mu.sc -eq '2026-01-02' -and $mu.sz -eq 237)
    $withErr = @($dd.Values | Where-Object { $_.ec.Count })
    Assert-True  'demo data has install errors, one per failed device' ($withErr.Count -ge 1 -and @($withErr[0].fe).Count -eq @($withErr[0].fail).Count)
} finally {
    Remove-Item $script:VdData -Recurse -Force -ErrorAction SilentlyContinue
    $script:VdData = $savedData5; $script:VdFixesPath = $savedFixes
}

# ---------------------------------------------------------------- end of support and months behind
Write-Host 'End of support and months behind'
. (Join-Path $PSScriptRoot '..\lib\Eol.ps1')
Assert-Equal 'edition: Enterprise'                 'e'   (Get-VdWinEdition 'Microsoft Windows 11 Enterprise')
Assert-Equal 'edition: Pro'                        'w'   (Get-VdWinEdition 'Microsoft Windows 10 Pro')
Assert-Equal 'edition: Pro Education follows Pro'  'w'   (Get-VdWinEdition 'Microsoft Windows 11 Pro Education')
Assert-Equal 'edition: LTSC'                       'lts' (Get-VdWinEdition 'Microsoft Windows 10 Enterprise LTSC')
Assert-Equal 'edition: IoT'                        'iot' (Get-VdWinEdition 'Microsoft Windows 10 IoT Enterprise LTSC')
Assert-Equal 'edition: not in the name'            ''    (Get-VdWinEdition 'Windows')
Assert-Equal 'edition: a server has none'          ''    (Get-VdWinEdition 'Microsoft Windows Server 2019 Standard')
$te = @{ Enabled = $true; Products = @{
        'windows' = (ConvertTo-VdEolCycles @(
                @{ cycle = '11-24H2-E'; eol = '2027-10-12'; latest = '10.0.26100'; link = 'https://learn.microsoft.com/windows/release-health' },
                @{ cycle = '11-24h2-w'; eol = '2026-10-13'; latest = '10.0.26100' },
                @{ cycle = '11-24h2-e-lts'; eol = '2029-10-09'; latest = '10.0.26100' },
                @{ cycle = '10-22h2'; eol = '2025-10-14'; extendedSupport = '2028-10-10'; latest = '10.0.19045'; link = 'javascript:alert(1)' }))
        'windows-server' = (ConvertTo-VdEolCycles @(
                @{ cycle = '1809-sac'; eol = '2020-11-10'; latest = '10.0.17763' }, @{ cycle = '2019'; eol = '2029-01-09'; latest = '10.0.17763' },
                @{ cycle = '2016'; eol = '2027-01-12'; extendedSupport = '2030-01-08'; latest = '10.0.14393' }))
        'mssqlserver' = (ConvertTo-VdEolCycles @(@{ cycle = '13.0-sp2'; eol = '2022-10-11' }, @{ cycle = '13.0-sp3'; eol = '2026-07-14'; extendedSupport = '2029-07-17' }, @{ cycle = '15.0'; eol = '2030-01-08' }))
        'office' = (ConvertTo-VdEolCycles @(@{ cycle = '2016'; eol = '2025-10-14' }, @{ cycle = '2024-ltsc'; eol = '2029-10-09' }))
        'dotnet' = (ConvertTo-VdEolCycles @(@{ cycle = '8'; eol = '2026-11-10' }, @{ cycle = '6'; eol = '2024-11-12' }, @{ cycle = '3.1'; eol = '2022-12-13' }))
        'dotnetfx' = (ConvertTo-VdEolCycles @(@{ cycle = '4.8'; eol = $false }))
        'oracle-jdk' = (ConvertTo-VdEolCycles @(@{ cycle = '8'; eol = '2022-03-31'; extendedSupport = '2030-12-31' }))
        'python' = (ConvertTo-VdEolCycles @(@{ cycle = '3.8'; eol = '2024-10-07' }))
        'nodejs' = (ConvertTo-VdEolCycles @(@{ cycle = '3'; eol = $true }))
        'tomcat' = (ConvertTo-VdEolCycles @(@{ cycle = '9.0'; eol = '2027-03-31' }, @{ cycle = '7'; eol = '2021-03-31' }))
    } }
Assert-Equal 'feed rows: the version name is in lower case' '11-24h2-e' $te.Products['windows'][0].cycle
Assert-Equal 'feed rows: a link that is not https is dropped' '' $te.Products['windows'][3].link
$w = Find-VdEolWindows $te $false '10.0.26100' 'e'
Assert-Equal 'Windows 11 Enterprise gets the Enterprise date' '2027-10-12' $w.eol
Assert-Equal 'Windows 11 Pro gets the Home and Pro date' '2026-10-13' (Find-VdEolWindows $te $false '10.0.26100' 'w').eol
Assert-Equal 'Windows 11 LTSC gets the LTSC date' '2029-10-09' (Find-VdEolWindows $te $false '10.0.26100' 'lts').eol
$w = Find-VdEolWindows $te $false '10.0.26100' ''
Assert-True  'no edition: the Home and Pro date, with the Enterprise date beside it' ($w.eol -eq '2026-10-13' -and $w.alt -eq '2027-10-12' -and $w.note -eq 'ed')
$w = Find-VdEolWindows $te $false '10.0.19045' 'e'
Assert-True  'Windows 10 22H2 has one date for every edition, and paid updates after it' ($w.eol -eq '2025-10-14' -and $w.ext -eq '2028-10-10' -and $w.kind -eq 'all')
Assert-Equal 'Windows Server 2019 is not mixed up with the 1809 channel' '2029-01-09' (Find-VdEolWindows $te $true '10.0.17763' '').eol
Assert-Equal 'Windows Server 2016' '2027-01-12' (Find-VdEolWindows $te $true '10.0.14393' '').eol
Assert-True  'a build the feed does not know gives nothing' ($null -eq (Find-VdEolWindows $te $false '10.0.99999' 'e'))
$a = Find-VdEolApp $te 'Microsoft SQL Server 2016 (64-bit)' '13.0.6300.2'
Assert-True  'SQL Server 2016: the date of the latest service pack' ($a.eol -eq '2026-07-14' -and $a.note -eq 'sp' -and $a.label -eq 'Microsoft SQL Server 2016' -and $a.ext -eq '2029-07-17')
Assert-True  'SQL Server setup files are not the product' ($null -eq (Find-VdEolApp $te 'Microsoft SQL Server 2016 Setup (English)' '13.0.1601.5'))
$a = Find-VdEolApp $te 'Microsoft Office Professional Plus 2016' '16.0.4266.1001'
Assert-True  'Office 2016' ($a.eol -eq '2025-10-14' -and $a.label -eq 'Microsoft Office 2016')
Assert-True  'an Office language pack is not the product' ($null -eq (Find-VdEolApp $te 'Microsoft Office Proofing Tools 2016 - English' '16.0.4266.1001'))
Assert-True  'Microsoft 365 Apps has no end date' ($null -eq (Find-VdEolApp $te 'Microsoft 365 Apps for enterprise - en-us' '16.0.18227.20162'))
Assert-Equal '.NET 6 runtime' 'Microsoft .NET 6|2024-11-12' $($x = Find-VdEolApp $te 'Microsoft .NET Runtime - 6.0.36 (x64)' '6.0.36.34217'; "$($x.label)|$($x.eol)")
Assert-Equal '.NET 8 desktop runtime' 'Microsoft .NET 8' (Find-VdEolApp $te 'Microsoft Windows Desktop Runtime - 8.0.11 (x64)' '8.0.11.34221').label
Assert-Equal 'ASP.NET Core 3.1' 'Microsoft .NET Core 3.1' (Find-VdEolApp $te 'Microsoft ASP.NET Core 3.1.32 - Shared Framework (x64)' '3.1.32.0').label
Assert-True  '.NET Framework 4.8 is still supported, so it is not listed' ($null -eq (Find-VdEolApp $te 'Microsoft .NET Framework 4.8' '4.8.03761'))
$a = Find-VdEolApp $te 'Java 8 Update 401 (64-bit)' '8.0.4010.10'
Assert-True  'Java 8, with the paid updates' ($a.label -eq 'Oracle Java 8' -and $a.eol -eq '2022-03-31' -and $a.ext -eq '2030-12-31')
Assert-Equal 'Java development kit' 'Oracle Java 8' (Find-VdEolApp $te 'Java(TM) SE Development Kit 8 Update 202 (64-bit)' '8.0.2020.8').label
Assert-Equal 'Python 3.8' 'Python 3.8' (Find-VdEolApp $te 'Python 3.8.10 (64-bit)' '3.8.10150.0').label
Assert-True  'the Python launcher is not Python' ($null -eq (Find-VdEolApp $te 'Python Launcher' '3.8.7072.0'))
Assert-Equal 'a version that ended with no date in the feed' 'ended' (Find-VdEolApp $te 'Node.js' '3.1.0').eol
Assert-Equal 'Tomcat 9.0' '2027-03-31' (Find-VdEolApp $te 'Apache Tomcat 9.0 Tomcat9 (remove only)' '9.0.85').eol
Assert-Equal 'Tomcat 7.0 falls back to the row for 7' '2021-03-31' (Find-VdEolApp $te 'Apache Tomcat 7.0' '7.0.109').eol
Assert-True  'a browser has no end date' ($null -eq (Find-VdEolApp $te 'Google Chrome' '131.0.6778.205'))
$seedJ = Read-VdJsonFile (Join-Path $PSScriptRoot '..\lib\eol-seed.json')
$seedOk = $true; foreach ($sl in $script:VdEolSlugs) { $sc = ConvertTo-VdEolCycles $seedJ['products'][$sl]; if ($sc.Count -lt 3) { $seedOk = $false } }
Assert-True  'the built-in list has every product' $seedOk
Assert-True  'endoflife.date stays in a cleaned log' ($script:VdPublicHosts -contains 'endoflife.date')
Assert-True  'end of support dates are on in a new install' ((Get-VdDefaultConfig).General.EolEnabled -eq $true)

# Matching: the items, the devices that have them, and months behind.
$mo1 = (Get-Date).AddMonths(-1).ToString('yyyy-MM'); $mo0 = (Get-Date).ToString('yyyy-MM')
$cm = @{ OsFix = @{ 'client|10.0.26100' = @{ 'CVE-2099-10' = 300; 'CVE-2099-11' = 200 } }; OsMonthMax = @{ 'client|10.0.26100' = @{ $mo1 = 200; $mo0 = 300 } }
    OsLabel = @{ 'client|10.0.26100' = 'Windows 11 Version 24H2' }; OsKb = @{}; OsCpe = @{ 'client|10.0.26100' = @{} }; KbIndex = @{}; OsCves = @{}; Vulns = @{} }
$cs = @{ kind = 'demo'; demoOf = 'sccm'; name = 'Test'; warnings = (New-Object System.Collections.ArrayList); kbs = @()
    devices = @(
        @{ id = 'sccm:1'; name = 'PC-E1'; osName = 'Microsoft Windows 11 Enterprise'; build = '10.0.26100.100'; platform = 'Windows'; isServer = $false },
        @{ id = 'sccm:2'; name = 'PC-E2'; osName = 'Microsoft Windows 11 Pro'; build = '10.0.26100.250'; platform = 'Windows'; isServer = $false },
        @{ id = 'sccm:3'; name = 'SRV-E3'; osName = 'Microsoft Windows Server 2016 Standard'; build = '10.0.14393.1'; platform = 'Windows'; isServer = $true })
    distinctApps = @(@{ n = 'Microsoft SQL Server 2016 (64-bit)'; v = '13.0.6300.2'; p = 'Microsoft Corporation'; c = 1 }, @{ n = 'Python 3.8.10 (64-bit)'; v = '3.8.10150.0'; p = 'Python Software Foundation'; c = 2 })
    installs = @(@('sccm:3', 'Microsoft SQL Server 2016 (64-bit)', '13.0.6300.2', ''), @('sccm:1', 'Python 3.8.10 (64-bit)', '3.8.10150.0', ''), @('sccm:2', 'Python 3.8.10 (64-bit)', '3.8.10150.0', '')) }
$cr = Invoke-VdCorrelate -Sources @($cs) -Msrc $cm -Nvd @{} -Cfg (Get-VdDefaultConfig) -Eol $te
$byName = @{}; foreach ($d in $cr.devices) { $byName[$d.name] = $d }
$labels = { param($d) (@($d.eol.Keys | ForEach-Object { $cr.eol[$_].l } | Sort-Object) -join ' ; ') }
Assert-Equal 'end of support on an Enterprise PC' 'Python 3.8 ; Windows 11 Version 24H2, Enterprise and Education' (& $labels $byName['PC-E1'])
Assert-Equal 'end of support on a Pro PC' 'Python 3.8 ; Windows 11 Version 24H2, Home and Pro' (& $labels $byName['PC-E2'])
Assert-Equal 'end of support on a server' 'Microsoft SQL Server 2016 ; Windows Server 2016' (& $labels $byName['SRV-E3'])
Assert-Equal 'one item per product version' 5 @($cr.eol).Count
$g1 = $cr.groups[$byName['PC-E1'].osGroup]; $g2 = $cr.groups[$byName['PC-E2'].osGroup]
Assert-True  'behind every known month: 2 or more' ($g1.mb -eq 2 -and $g1.mbx -eq $true)
Assert-True  'behind one month of two: exactly 1' ($g2.mb -eq 1 -and -not $g2.mbx)
$crOff = Invoke-VdCorrelate -Sources @($cs) -Msrc $cm -Nvd @{} -Cfg (Get-VdDefaultConfig) -Eol @{ Enabled = $false; Products = @{} }
Assert-Equal 'switched off: no end of support items' 0 @($crOff.eol).Count

# The months kept from run to run.
$omPath = Join-Path ([IO.Path]::GetTempPath()) ('bws-months-' + [Guid]::NewGuid().ToString('N') + '.json')
try {
    $mo2 = (Get-Date).AddMonths(-2).ToString('yyyy-MM'); $mo3 = (Get-Date).AddMonths(-3).ToString('yyyy-MM'); $moOld = (Get-Date).AddMonths(-60).ToString('yyyy-MM')
    Write-VdJsonFile $omPath @{ 'client|10.0.26100' = @{ $mo3 = 50; $mo2 = 70; $moOld = 5 }; 'client|10.0.19045' = @{ $mo2 = 9 } }
    $om = @{ OsMonthMax = @{ 'client|10.0.26100' = @{ $mo1 = 100; $mo0 = 200 } } }
    $nMo = Update-VdOsMonths $om $omPath
    Assert-Equal 'months behind counts over the saved months too' 4 $nMo
    Assert-True  'a month older than three years is dropped' (-not $om.OsMonthMax['client|10.0.26100'].ContainsKey($moOld))
    Assert-True  'a version Microsoft no longer lists is not brought back' (-not $om.OsMonthMax.ContainsKey('client|10.0.19045'))
    $omSaved = Read-VdJsonFile $omPath
    Assert-True  'the months file keeps both versions' ($omSaved['client|10.0.26100'].Count -eq 4 -and $omSaved['client|10.0.19045'].Count -eq 1)
    Remove-Item $omPath -Force
    $om2 = @{ OsMonthMax = @{ 'client|10.0.26100' = @{ $mo0 = 200 } } }
    Assert-Equal 'a first run counts the months it read' 1 (Update-VdOsMonths $om2 $omPath)
} finally { Remove-Item $omPath -Force -ErrorAction SilentlyContinue }

Write-Host ''
$color = if ($script:fail) { 'Red' } else { 'Green' }
Write-Host "$($script:pass) passed, $($script:fail) failed" -ForegroundColor $color
exit $script:fail
