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
        (New-TestDevice 's5' 'LAB-01' 'Windows' 'SNLAB2' $null)) }
    @{ kind = 'intune'; devices = @(
        (New-TestDevice 'i1' 'LAPTOP-7' 'Windows' 'SN777' 'aaaaaaaa-0000-0000-0000-000000000001'),
        (New-TestDevice 'i2' 'MAC-01' 'macOS' 'C02XYZ' $null)) }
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
Assert-Equal 'unique device count'                  8 $m.list.Count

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

Write-Host ''
$color = if ($script:fail) { 'Red' } else { 'Green' }
Write-Host "$($script:pass) passed, $($script:fail) failed" -ForegroundColor $color
exit $script:fail
