/* Template for the detection script on each CVE page. app.js fills in __CVE__, __TITLE__, __MADE__ and __RULES__.
   PowerShell 5.1. No backticks and no dollar-brace in the template: this is a JavaScript template string. */
window.BWS_DETECT = String.raw`<#
.SYNOPSIS
  Checks whether computers have __CVE__. Read-only: it changes nothing.
.DESCRIPTION
  __TITLE__

  Made by Bworld Secure on __MADE__. The rules come from that day's data.
  The script reads the Windows build, the installed programs and the installed updates.
  It connects with PowerShell remoting (WinRM). If that fails, it uses WMI instead.
  Run it as an account that is an administrator on the computers you check.

  Status values:
    Vulnerable      The computer has the vulnerable version.
    Not vulnerable  The affected software is there, and it has the fix.
    Not affected    None of the affected software is on the computer.
    Check           The script cannot decide. Details says why.
    No connection   WinRM and WMI both failed. Details has the errors.
.PARAMETER ComputerName
  One or more computer names. You can also pipe names in.
.PARAMETER Credential
  Another account to connect with. Optional.
.EXAMPLE
  .\Detect-__CVE__.ps1 PC001
.EXAMPLE
  .\Detect-__CVE__.ps1 PC001, PC002 | Format-Table
.EXAMPLE
  Get-Content C:\Temp\computers.txt | .\Detect-__CVE__.ps1 | Export-Csv C:\Temp\__CVE__.csv -NoTypeInformation
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
    [Alias('Name', 'CN', 'Computer')]
    [string[]]$ComputerName,
    [pscredential]$Credential
)

begin {
    $Cve = '__CVE__'
    $Rules = @'
__RULES__
'@ | ConvertFrom-Json
    $NeedApps = [bool](@($Rules.ar).Count -or @($Rules.df).Count)
    $NeedKbs = [bool](@($Rules.kb).Count)

    # Same order as Bworld Secure: numbers compare as numbers, and letters sort below numbers (1.0beta < 1.0).
    function Compare-Ver([string]$A, [string]$B) {
        $pa = @([regex]::Matches($A.ToLowerInvariant(), '\d+|[a-z]+') | ForEach-Object { $_.Value })
        $pb = @([regex]::Matches($B.ToLowerInvariant(), '\d+|[a-z]+') | ForEach-Object { $_.Value })
        $n = [Math]::Max($pa.Count, $pb.Count)
        for ($i = 0; $i -lt $n; $i++) {
            $x = if ($i -lt $pa.Count) { $pa[$i] } else { $null }
            $y = if ($i -lt $pb.Count) { $pb[$i] } else { $null }
            $xn = ($null -eq $x) -or ($x -match '^\d+$'); $yn = ($null -eq $y) -or ($y -match '^\d+$')
            if ($xn -and $yn) {
                $xs = if ($null -eq $x) { '0' } else { $x.TrimStart('0') }; if ($xs -eq '') { $xs = '0' }
                $ys = if ($null -eq $y) { '0' } else { $y.TrimStart('0') }; if ($ys -eq '') { $ys = '0' }
                if ($xs.Length -ne $ys.Length) { if ($xs.Length -lt $ys.Length) { return -1 } else { return 1 } }
                $c = [string]::CompareOrdinal($xs, $ys); if ($c -ne 0) { if ($c -lt 0) { return -1 } else { return 1 } }
            } elseif ($xn) { return 1 } elseif ($yn) { return -1 } else {
                $c = [string]::CompareOrdinal($x, $y); if ($c -ne 0) { if ($c -lt 0) { return -1 } else { return 1 } }
            }
        }
        return 0
    }

    # A range from NVD: start including, start excluding, end including, end excluding, exact version.
    function Test-InRange([string]$Ver, $R) {
        $vsi = [string]$R[0]; $vse = [string]$R[1]; $vei = [string]$R[2]; $vee = [string]$R[3]; $ex = [string]$R[4]
        if ($vsi -or $vse -or $vei -or $vee) {
            if ($vsi -and (Compare-Ver $Ver $vsi) -lt 0) { return $false }
            if ($vse -and (Compare-Ver $Ver $vse) -le 0) { return $false }
            if ($vei -and (Compare-Ver $Ver $vei) -gt 0) { return $false }
            if ($vee -and (Compare-Ver $Ver $vee) -ge 0) { return $false }
            return $true
        }
        return ($ex -and (Compare-Ver $Ver $ex) -eq 0)
    }

    function Get-Range([object]$R) {
        $p = @()
        if ($R[0]) { $p += 'from ' + $R[0] } elseif ($R[1]) { $p += 'after ' + $R[1] }
        if ($R[3]) { $p += 'before ' + $R[3] } elseif ($R[2]) { $p += 'up to ' + $R[2] }
        if (-not $p.Count -and $R[4]) { $p += 'version ' + $R[4] }
        return ($p -join ' ')
    }

    # "7-Zip 23.01 (x64)" also matches "7-Zip 19.00 (x64)": numbers in a name can change between versions.
    function Get-NamePattern([string]$Name) { return '^' + ([regex]::Escape($Name) -replace '\d+', '\d+') + '$' }

    # Runs on the target computer. Reads only.
    $Collect = {
        param([bool]$NeedApps, [bool]$NeedKbs)
        $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
        $os = @{ Product = [string]$cv.ProductName; Type = [string]$cv.InstallationType; Ver = [string]$cv.CurrentVersion; Build = [string]$cv.CurrentBuildNumber
            Display = [string]$cv.DisplayVersion; Major = $cv.CurrentMajorVersionNumber; Minor = $cv.CurrentMinorVersionNumber; Ubr = $cv.UBR }
        $apps = @()
        if ($NeedApps) {
            $paths = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*')
            foreach ($h in Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue) {
                if ($h.PSChildName -notlike '*_Classes') { $paths += 'Registry::' + $h.Name + '\Software\Microsoft\Windows\CurrentVersion\Uninstall\*' }
            }
            foreach ($p in $paths) {
                foreach ($i in Get-ItemProperty $p -ErrorAction SilentlyContinue) {
                    if ($i.DisplayName) { $apps += [pscustomobject]@{ N = [string]$i.DisplayName; V = [string]$i.DisplayVersion } }
                }
            }
        }
        $kbs = @()
        if ($NeedKbs) {
            try { $kbs += @(Get-HotFix -ErrorAction Stop | ForEach-Object { [string]$_.HotFixID }) } catch { }
            try {
                $s = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
                $n = $s.GetTotalHistoryCount()
                if ($n -gt 0) { foreach ($e in $s.QueryHistory(0, $n)) { if ($e.ResultCode -eq 2 -and $e.Title -match 'KB(\d{6,8})') { $kbs += 'KB' + $Matches[1] } } }
            } catch { }
            foreach ($p in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*') {
                foreach ($i in Get-ItemProperty $p -ErrorAction SilentlyContinue) { if ([string]$i.DisplayName -match '\bKB(\d{6,8})\b') { $kbs += 'KB' + $Matches[1] } }
            }
        }
        [pscustomobject]@{ Os = $os; Apps = $apps; Kbs = @($kbs | Sort-Object -Unique) }
    }

    # Fallback when WinRM is off: the registry and installed updates through WMI (DCOM).
    function Get-FactsWmi([string]$Computer) {
        $p = @{ ComputerName = $Computer; SessionOption = (New-CimSessionOption -Protocol Dcom); ErrorAction = 'Stop' }
        if ($Credential) { $p.Credential = $Credential }
        $s = New-CimSession @p
        try {
            $HKLM = [uint32]2147483650; $HKU = [uint32]2147483651
            $call = { param($m, $hive, $key, $name)
                $a = @{ hDefKey = $hive; sSubKeyName = $key }; if ($name) { $a.sValueName = $name }
                Invoke-CimMethod -CimSession $s -Namespace 'root/default' -ClassName StdRegProv -MethodName $m -Arguments $a }
            $str = { param($hive, $key, $name) [string](& $call 'GetStringValue' $hive $key $name).sValue }
            $dw = { param($hive, $key, $name) $r = & $call 'GetDWORDValue' $hive $key $name; if ($r.ReturnValue -eq 0) { $r.uValue } else { $null } }
            $k = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion'
            $os = @{ Product = (& $str $HKLM $k 'ProductName'); Type = (& $str $HKLM $k 'InstallationType'); Ver = (& $str $HKLM $k 'CurrentVersion'); Build = (& $str $HKLM $k 'CurrentBuildNumber')
                Display = (& $str $HKLM $k 'DisplayVersion'); Major = (& $dw $HKLM $k 'CurrentMajorVersionNumber'); Minor = (& $dw $HKLM $k 'CurrentMinorVersionNumber'); Ubr = (& $dw $HKLM $k 'UBR') }
            $apps = @(); $kbs = @()
            if ($NeedApps -or $NeedKbs) {
                $roots = @(@($HKLM, 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'), @($HKLM, 'SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'))
                if ($NeedApps) { foreach ($sid in @((& $call 'EnumKey' $HKU '' $null).sNames)) { if ($sid -and $sid -notlike '*_Classes') { $roots += , @($HKU, ($sid + '\Software\Microsoft\Windows\CurrentVersion\Uninstall')) } } }
                foreach ($r in $roots) {
                    foreach ($sub in @((& $call 'EnumKey' $r[0] $r[1] $null).sNames)) {
                        if (-not $sub) { continue }
                        $kp = $r[1] + '\' + $sub
                        $n = & $str $r[0] $kp 'DisplayName'
                        if (-not $n) { continue }
                        if ($NeedApps) { $apps += [pscustomobject]@{ N = $n; V = (& $str $r[0] $kp 'DisplayVersion') } }
                        if ($n -match '\bKB(\d{6,8})\b') { $kbs += 'KB' + $Matches[1] }
                    }
                }
            }
            if ($NeedKbs) { $kbs += @(Get-CimInstance -CimSession $s -ClassName Win32_QuickFixEngineering -ErrorAction SilentlyContinue | ForEach-Object { [string]$_.HotFixID }) }
            return [pscustomobject]@{ Os = $os; Apps = $apps; Kbs = @($kbs | Sort-Object -Unique) }
        } finally { Remove-CimSession $s }
    }

    function Test-Computer([string]$Computer) {
        $out = [ordered]@{ ComputerName = $Computer; CVE = $Cve; Status = ''; Details = ''; Windows = ''; Via = '' }
        $facts = $null; $errs = @()
        $local = $Computer -in '.', 'localhost', $env:COMPUTERNAME
        if ($local -and -not $Credential) {
            $facts = & $Collect $NeedApps $NeedKbs; $out.Via = 'Local'
        } else {
            try {
                $p = @{ ComputerName = $Computer; ScriptBlock = $Collect; ArgumentList = @($NeedApps, $NeedKbs); ErrorAction = 'Stop' }
                if ($Credential) { $p.Credential = $Credential }
                $facts = Invoke-Command @p; $out.Via = 'WinRM'
            } catch { $errs += 'WinRM: ' + $_.Exception.Message }
            if (-not $facts) {
                try { $facts = Get-FactsWmi $Computer; $out.Via = 'WMI' } catch { $errs += 'WMI: ' + $_.Exception.Message }
            }
        }
        if (-not $facts) { $out.Status = 'No connection'; $out.Details = $errs -join ' | '; return [pscustomobject]$out }

        $o = $facts.Os
        $key3 = if ($null -ne $o.Major -and [string]$o.Major -ne '') { '{0}.{1}.{2}' -f $o.Major, $o.Minor, $o.Build } else { '{0}.{1}' -f $o.Ver, $o.Build }
        $family = if ([string]$o.Type -like 'Server*') { 'server' } else { 'client' }
        $fk = $family + '|' + $key3
        $out.Windows = ('{0} {1} build {2}.{3}' -f $o.Product, $o.Display, $key3, $o.Ubr) -replace '\s+', ' '
        $found = New-Object System.Collections.ArrayList
        $add = { param($s, $t) [void]$found.Add(@{ s = $s; t = $t }) }

        # Windows: compare the patch level (UBR) with the first build that has the fix (Microsoft),
        # or with the affected build ranges (NVD) for older CVEs.
        $need = if ($Rules.of) { $Rules.of.PSObject.Properties[$fk] } else { $null }
        $nvdR = if ($Rules.on) { $Rules.on.PSObject.Properties[$fk] } else { $null }
        $kb = if ($Rules.ok) { $Rules.ok.PSObject.Properties[$fk] } else { $null }
        $how = if ($kb -and $kb.Value) { ' Install KB' + $kb.Value + ' (the latest cumulative update) or a later one.' } else { ' Install the latest cumulative update.' }
        $full = $key3 + '.' + $o.Ubr
        if (($need -or $nvdR) -and $null -eq $o.Ubr) {
            & $add 'C' ('Windows did not report its patch level (UBR), so the build cannot be compared.')
        } elseif ($need) {
            if ([int]$o.Ubr -lt [int]$need.Value) { & $add 'V' ('Windows build ' + $full + ' is older than ' + $key3 + '.' + $need.Value + ', the first build with the fix.' + $how) }
            else { & $add 'OK' ('Windows build ' + $full + ' has the fix (' + $key3 + '.' + $need.Value + ' or later).') }
        } elseif ($nvdR) {
            $inR = $null; foreach ($r in @($nvdR.Value)) { if (Test-InRange $full $r) { $inR = $r; break } }
            if ($inR) { & $add 'V' ('Windows build ' + $full + ' is in the affected range (' + (Get-Range $inR) + ').' + $how) }
            else { & $add 'OK' ('Windows build ' + $full + ' is outside the affected builds.') }
        } elseif ($Rules.of -or $Rules.on) {
            & $add 'C' ('No fix is listed for this Windows version (build ' + $key3 + '). An out-of-support version gets no fix and stays exposed. A newer version may not be affected.')
        }

        # Apps: installed programs whose name matches, checked against the affected version ranges from NVD.
        $decided = @{}
        foreach ($ar in @($Rules.ar)) {
            if (-not $ar) { continue }
            $pats = @($ar.n | ForEach-Object { Get-NamePattern $_ })
            foreach ($app in @($facts.Apps)) {
                $hit = $false; foreach ($pt in $pats) { if ($app.N -match $pt) { $hit = $true; break } }
                if (-not $hit) { continue }
                $label = if ($app.V -and -not $app.N.Contains($app.V)) { $app.N + ' ' + $app.V } else { $app.N }
                $rs = @($ar.r)
                if (-not $rs.Count) { & $add 'C' ($label + ' is installed. NVD gives no version range for this CVE. Check the vendor advisory.'); continue }
                if (-not $app.V) { & $add 'C' ($app.N + ' is installed, but it reports no version.'); continue }
                $inR = $null; foreach ($r in $rs) { if (Test-InRange $app.V $r) { $inR = $r; break } }
                $decided[$app.N + '|' + $app.V] = 1
                if ($inR) { & $add 'V' ($label + ' is in the affected range (' + (Get-Range $inR) + '). Update it.') }
                else { & $add 'OK' ($label + ' is outside the affected versions.') }
            }
        }

        # Defender: programs whose name has every word of the product name. Defender flagged these exact versions.
        foreach ($df in @($Rules.df)) {
            if (-not $df) { continue }
            $words = @(([string]$df.p) -split '\s+' | Where-Object { $_ })
            $vers = @($df.v)
            foreach ($app in @($facts.Apps)) {
                $miss = $false; foreach ($w in $words) { if ($app.N -notmatch [regex]::Escape($w)) { $miss = $true; break } }
                if ($miss) { continue }
                $label = if ($app.V -and -not $app.N.Contains($app.V)) { $app.N + ' ' + $app.V } else { $app.N }
                if ($vers -contains $app.V) { & $add 'V' ($label + ': Defender reports this version as vulnerable. Update it.') }
                elseif ($decided.ContainsKey($app.N + '|' + $app.V)) { continue }
                else { & $add 'C' ($label + ' is installed. Defender flagged other versions (' + ($vers -join ', ') + '). Check this computer in Defender.') }
            }
        }

        # Microsoft updates for Office, .NET, SQL and other products: is one of the KBs installed?
        if (@($Rules.kb).Count) {
            $have = @($Rules.kb | Where-Object { @($facts.Kbs) -contains ('KB' + $_) })
            $list = (@($Rules.kb) | ForEach-Object { 'KB' + $_ }) -join ', '
            if ($have.Count) { & $add 'OK' ('KB' + ($have -join ', KB') + ' is installed.') }
            else { & $add 'C' ('None of these updates is installed: ' + $list + '. If ' + $Rules.pr + ' is on this computer, it is likely vulnerable. A later update can also include the fix.') }
        }

        $st = @($found | ForEach-Object { $_.s })
        $out.Status = if ($st -contains 'V') { 'Vulnerable' } elseif ($st -contains 'C') { 'Check' } elseif ($st -contains 'OK') { 'Not vulnerable' } else { 'Not affected' }
        $order = @{ V = 0; C = 1; OK = 2 }
        $out.Details = if ($found.Count) { (@($found | Sort-Object { $order[$_.s] } | ForEach-Object { $_.t }) | Select-Object -Unique) -join ' | ' } else { 'None of the affected software was found.' }
        return [pscustomobject]$out
    }
}

process {
    foreach ($c in $ComputerName) {
        $c = $c.Trim()
        if ($c) { Test-Computer $c }
    }
}
`;
