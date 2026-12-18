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

/* The same check in VBScript, for computers where PowerShell is blocked. app.js fills in __CVE__, __TITLE__, __MADE__
   and __RULES__ (VBScript statements, not JSON). No backticks and no dollar-brace in the template. */
window.BWS_DETECT_VBS = String.raw`' Detect-__CVE__.vbs
' Checks whether computers have __CVE__. Read-only: it changes nothing.
'
' __TITLE__
'
' Made by Bworld Secure on __MADE__. The rules come from that day's data.
' For computers where PowerShell is blocked. It gives the same answers as the PowerShell script.
' The script reads the Windows build, the installed programs and the installed updates.
' It reads other computers through WMI. Run it as an administrator of the computers you check.
'
' How to run it:
'   Double-click the file                              checks this computer, shows one message
'   Detect-__CVE__.vbs PC001                           checks PC001, saves PC001.txt, opens no window
'   cscript //nologo Detect-__CVE__.vbs PC001 PC002    the same, and also prints CSV
'   cscript //nologo Detect-__CVE__.vbs /list:C:\Temp\computers.txt > C:\Temp\__CVE__.csv
'
' With a computer name, the result is saved as <computer name>.txt in the folder of this script.
' Add /out:C:\Results to save in another folder. Add /nofile to save no file.
'
' All result files in one file:
'   Detect-__CVE__.vbs /merge                          reads every result file next to this script
'   Detect-__CVE__.vbs /merge:C:\Results               reads the result files of that folder
' It saves All-results.csv in that folder, with the columns ComputerName, CVE, Status, Fix, Windows, Details.
' Vulnerable computers come first. Fix says what to install.
' The CSV columns are ComputerName, CVE, Status, Details, Windows.
' Status values:
'   Vulnerable      The computer has the vulnerable version.
'   Not vulnerable  The affected software is there, and it has the fix.
'   Not affected    None of the affected software is on the computer.
'   Check           The script cannot decide. Details says why.
'   No connection   WMI failed. Details has the error.
' Exit code, the worst result of all computers: 0 not vulnerable or not affected, 1 vulnerable, 2 check, 3 no connection.
Option Explicit

Const HKLM = &H80000002
Const HKU = &H80000003
Const UNINST = "SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
Const UNINST32 = "SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"

Dim Cve, Pr, HasOs, RuleOf, RuleOn, RuleOk, ArN, ArR, DfP, DfV, RuleKb
Cve = "__CVE__"
Pr = "the affected product"
HasOs = False
Set RuleOf = CreateObject("Scripting.Dictionary")
Set RuleOn = CreateObject("Scripting.Dictionary")
Set RuleOk = CreateObject("Scripting.Dictionary")
Set ArN = CreateObject("Scripting.Dictionary")
Set ArR = CreateObject("Scripting.Dictionary")
Set DfP = CreateObject("Scripting.Dictionary")
Set DfV = CreateObject("Scripting.Dictionary")
Set RuleKb = CreateObject("Scripting.Dictionary")

' ---- Rules for this CVE, written by Bworld Secure.
__RULES__
' ---- End of the rules.

Sub AddOf(fk, ubr)
    RuleOf(fk) = ubr
End Sub
Sub AddOn(fk, a, b, c, d, e)
    If Not RuleOn.Exists(fk) Then Set RuleOn(fk) = CreateObject("Scripting.Dictionary")
    RuleOn(fk).Add RuleOn(fk).Count, Array(a, b, c, d, e)
End Sub
Sub AddOk(fk, kb)
    RuleOk(fk) = kb
End Sub
Sub ArNew()
    Dim i
    i = ArN.Count
    Set ArN(i) = CreateObject("Scripting.Dictionary")
    Set ArR(i) = CreateObject("Scripting.Dictionary")
End Sub
Sub ArName(n)
    ArN(ArN.Count - 1).Add ArN(ArN.Count - 1).Count, n
End Sub
Sub ArRange(a, b, c, d, e)
    ArR(ArR.Count - 1).Add ArR(ArR.Count - 1).Count, Array(a, b, c, d, e)
End Sub
Sub DfNew(p)
    Dim i
    i = DfP.Count
    DfP(i) = p
    Set DfV(i) = CreateObject("Scripting.Dictionary")
End Sub
Sub DfVer(v)
    DfV(DfV.Count - 1).Add DfV(DfV.Count - 1).Count, v
End Sub
Sub AddKb(kb)
    RuleKb.Add RuleKb.Count, kb
End Sub

Dim NeedApps, NeedKbs
NeedApps = (ArN.Count > 0) Or (DfP.Count > 0)
NeedKbs = (RuleKb.Count > 0)

' Same order as Bworld Secure: numbers compare as numbers, and letters sort below numbers (1.0beta < 1.0).
Function Tokens(s)
    Dim re
    Set re = New RegExp
    re.Global = True
    re.Pattern = "\d+|[a-z]+"
    Set Tokens = re.Execute(LCase(CStr(s)))
End Function
Function IsDigits(t)
    IsDigits = False
    If Len(t) > 0 Then IsDigits = (InStr("0123456789", Left(t, 1)) > 0)
End Function
Function TrimZero(t)
    Dim s
    s = t
    Do While Len(s) > 1 And Left(s, 1) = "0"
        s = Mid(s, 2)
    Loop
    If s = "" Then s = "0"
    TrimZero = s
End Function
Function CompareVer(a, b)
    Dim ma, mb, n, i, x, y, hx, hy, xn, yn, c
    CompareVer = 0
    Set ma = Tokens(a)
    Set mb = Tokens(b)
    n = ma.Count
    If mb.Count > n Then n = mb.Count
    For i = 0 To n - 1
        hx = (i < ma.Count)
        hy = (i < mb.Count)
        x = ""
        y = ""
        If hx Then x = ma(i).Value
        If hy Then y = mb(i).Value
        xn = (Not hx) Or IsDigits(x)
        yn = (Not hy) Or IsDigits(y)
        If xn And yn Then
            x = TrimZero(x)
            y = TrimZero(y)
            If Len(x) <> Len(y) Then
                If Len(x) < Len(y) Then CompareVer = -1 Else CompareVer = 1
                Exit Function
            End If
            c = StrComp(x, y, vbBinaryCompare)
            If c <> 0 Then
                CompareVer = c
                Exit Function
            End If
        ElseIf xn Then
            CompareVer = 1
            Exit Function
        ElseIf yn Then
            CompareVer = -1
            Exit Function
        Else
            c = StrComp(x, y, vbBinaryCompare)
            If c <> 0 Then
                CompareVer = c
                Exit Function
            End If
        End If
    Next
End Function

' A range from NVD: start including, start excluding, end including, end excluding, exact version.
Function InRange(ver, r)
    InRange = False
    If r(0) <> "" Or r(1) <> "" Or r(2) <> "" Or r(3) <> "" Then
        If r(0) <> "" Then
            If CompareVer(ver, r(0)) < 0 Then Exit Function
        End If
        If r(1) <> "" Then
            If CompareVer(ver, r(1)) <= 0 Then Exit Function
        End If
        If r(2) <> "" Then
            If CompareVer(ver, r(2)) > 0 Then Exit Function
        End If
        If r(3) <> "" Then
            If CompareVer(ver, r(3)) >= 0 Then Exit Function
        End If
        InRange = True
        Exit Function
    End If
    If r(4) <> "" Then InRange = (CompareVer(ver, r(4)) = 0)
End Function
Function RangeText(r)
    Dim s
    s = ""
    If r(0) <> "" Then
        s = "from " & r(0)
    ElseIf r(1) <> "" Then
        s = "after " & r(1)
    End If
    If r(3) <> "" Then
        If s <> "" Then s = s & " "
        s = s & "before " & r(3)
    ElseIf r(2) <> "" Then
        If s <> "" Then s = s & " "
        s = s & "up to " & r(2)
    End If
    If s = "" And r(4) <> "" Then s = "version " & r(4)
    RangeText = s
End Function

' "7-Zip 23.01 (x64)" also matches "7-Zip 19.00 (x64)": numbers in a name can change between versions.
Function NamePattern(n)
    Dim re
    Set re = New RegExp
    re.Global = True
    re.Pattern = "([\\\^\$\.\|\?\*\+\(\)\[\]\{\}])"
    NamePattern = re.Replace(n, "\$1")
    re.Pattern = "\d+"
    NamePattern = "^" & re.Replace(NamePattern, "\d+") & "$"
End Function
Function NameMatches(pattern, n)
    Dim re
    Set re = New RegExp
    re.IgnoreCase = True
    re.Pattern = pattern
    NameMatches = re.Test(n)
End Function

Function RegStr(reg, hive, key, name)
    Dim v
    v = Null
    RegStr = ""
    On Error Resume Next
    reg.GetStringValue hive, key, name, v
    On Error GoTo 0
    If Not IsNull(v) Then RegStr = CStr(v)
End Function
Function RegDw(reg, hive, key, name)
    Dim v, rc
    v = Null
    rc = 1
    RegDw = Null
    On Error Resume Next
    rc = reg.GetDWORDValue(hive, key, name, v)
    On Error GoTo 0
    If rc = 0 And Not IsNull(v) Then RegDw = v
End Function
Function RegKeys(reg, hive, key)
    Dim names
    names = Null
    On Error Resume Next
    reg.EnumKey hive, key, names
    On Error GoTo 0
    If IsArray(names) Then RegKeys = names Else RegKeys = Array()
End Function

Function IsLocal(computer)
    Dim net
    Set net = CreateObject("WScript.Network")
    IsLocal = (computer = "." Or LCase(computer) = "localhost" Or LCase(computer) = LCase(net.ComputerName))
End Function

Sub AddKbName(kbs, text)
    Dim re, m
    Set re = New RegExp
    re.Global = True
    re.IgnoreCase = True
    re.Pattern = "\bKB(\d{6,8})\b"
    For Each m In re.Execute(text)
        kbs("KB" & m.SubMatches(0)) = 1
    Next
End Sub

Dim FoundS(), FoundT(), FoundN
Sub Found(s, t)
    Dim i
    For i = 0 To FoundN - 1
        If FoundS(i) = s And FoundT(i) = t Then Exit Sub
    Next
    ReDim Preserve FoundS(FoundN)
    ReDim Preserve FoundT(FoundN)
    FoundS(FoundN) = s
    FoundT(FoundN) = t
    FoundN = FoundN + 1
End Sub
Function AppLabel(n, v)
    If v <> "" And InStr(n, v) = 0 Then AppLabel = n & " " & v Else AppLabel = n
End Function

' Checks one computer. Returns Array(ComputerName, CVE, Status, Details, Windows).
Function TestComputer(computer)
    Dim reg, target, errText, local
    Dim product, itype, ver, build, display, major, minor, ubr, key3, family, fk, full, how
    Dim appN, appV, kbs, roots, r, sub1, kp, n, sids, sid, i, j, k
    local = IsLocal(computer)
    target = computer
    If local Then target = "."

    On Error Resume Next
    Err.Clear
    Set reg = GetObject("winmgmts:{impersonationLevel=impersonate}!\\" & target & "\root\default:StdRegProv")
    If Err.Number <> 0 Then
        errText = "WMI: " & Trim(Replace(Replace(Err.Description, vbCr, " "), vbLf, " "))
        If Trim(Err.Description) = "" Then errText = "WMI: error " & Hex(Err.Number)
        Err.Clear
        On Error GoTo 0
        TestComputer = Array(computer, Cve, "No connection", errText, "")
        Exit Function
    End If
    On Error GoTo 0

    k = "SOFTWARE\Microsoft\Windows NT\CurrentVersion"
    product = RegStr(reg, HKLM, k, "ProductName")
    itype = RegStr(reg, HKLM, k, "InstallationType")
    ver = RegStr(reg, HKLM, k, "CurrentVersion")
    build = RegStr(reg, HKLM, k, "CurrentBuildNumber")
    display = RegStr(reg, HKLM, k, "DisplayVersion")
    major = RegDw(reg, HKLM, k, "CurrentMajorVersionNumber")
    minor = RegDw(reg, HKLM, k, "CurrentMinorVersionNumber")
    ubr = RegDw(reg, HKLM, k, "UBR")
    If build = "" Then
        TestComputer = Array(computer, Cve, "No connection", "WMI: the registry of the computer could not be read.", "")
        Exit Function
    End If
    If Not IsNull(major) Then
        key3 = major & "." & minor & "." & build
    Else
        key3 = ver & "." & build
    End If
    family = "client"
    If LCase(Left(itype, 6)) = "server" Then family = "server"
    fk = family & "|" & key3

    ' Installed programs and updates, from the registry.
    Set appN = CreateObject("Scripting.Dictionary")
    Set appV = CreateObject("Scripting.Dictionary")
    Set kbs = CreateObject("Scripting.Dictionary")
    If NeedApps Or NeedKbs Then
        Set roots = CreateObject("Scripting.Dictionary")
        roots.Add 0, Array(HKLM, UNINST)
        roots.Add 1, Array(HKLM, UNINST32)
        If NeedApps Then
            sids = RegKeys(reg, HKU, "")
            For Each sid In sids
                If sid <> "" And LCase(Right(sid, 8)) <> "_classes" Then roots.Add roots.Count, Array(HKU, sid & "\Software\Microsoft\Windows\CurrentVersion\Uninstall")
            Next
        End If
        For i = 0 To roots.Count - 1
            r = roots(i)
            For Each sub1 In RegKeys(reg, r(0), r(1))
                If sub1 <> "" Then
                    kp = r(1) & "\" & sub1
                    n = RegStr(reg, r(0), kp, "DisplayName")
                    If n <> "" Then
                        If NeedApps Then
                            appN.Add appN.Count, n
                            appV.Add appV.Count, RegStr(reg, r(0), kp, "DisplayVersion")
                        End If
                        If NeedKbs Then AddKbName kbs, n
                    End If
                End If
            Next
        Next
    End If
    If NeedKbs Then
        Dim wmi, q, item, session, searcher, total, entry
        On Error Resume Next
        Set wmi = GetObject("winmgmts:{impersonationLevel=impersonate}!\\" & target & "\root\cimv2")
        If Err.Number = 0 Then
            Set q = wmi.ExecQuery("SELECT HotFixID FROM Win32_QuickFixEngineering")
            For Each item In q
                AddKbName kbs, CStr(item.HotFixID)
            Next
        End If
        Err.Clear
        If local Then
            Set session = CreateObject("Microsoft.Update.Session")
            Set searcher = session.CreateUpdateSearcher()
            total = searcher.GetTotalHistoryCount()
            If Err.Number = 0 And total > 0 Then
                For Each entry In searcher.QueryHistory(0, total)
                    If entry.ResultCode = 2 Then AddKbName kbs, CStr(entry.Title)
                Next
            End If
            Err.Clear
        End If
        On Error GoTo 0
    End If

    FoundN = 0
    Erase FoundS
    Erase FoundT

    ' Windows: compare the patch level (UBR) with the first build that has the fix (Microsoft),
    ' or with the affected build ranges (NVD) for older CVEs.
    how = " Install the latest cumulative update."
    If RuleOk.Exists(fk) Then
        If RuleOk(fk) <> "" Then how = " Install KB" & RuleOk(fk) & " (the latest cumulative update) or a later one."
    End If
    If (RuleOf.Exists(fk) Or RuleOn.Exists(fk)) And IsNull(ubr) Then
        Found "C", "Windows did not report its patch level (UBR), so the build cannot be compared."
    ElseIf RuleOf.Exists(fk) Then
        full = key3 & "." & ubr
        If CLng(ubr) < CLng(RuleOf(fk)) Then
            Found "V", "Windows build " & full & " is older than " & key3 & "." & RuleOf(fk) & ", the first build with the fix." & how
        Else
            Found "OK", "Windows build " & full & " has the fix (" & key3 & "." & RuleOf(fk) & " or later)."
        End If
    ElseIf RuleOn.Exists(fk) Then
        Dim hitR
        full = key3 & "." & ubr
        hitR = Empty
        For j = 0 To RuleOn(fk).Count - 1
            If IsEmpty(hitR) Then
                If InRange(full, RuleOn(fk)(j)) Then hitR = RuleOn(fk)(j)
            End If
        Next
        If Not IsEmpty(hitR) Then
            Found "V", "Windows build " & full & " is in the affected range (" & RangeText(hitR) & ")." & how
        Else
            Found "OK", "Windows build " & full & " is outside the affected builds."
        End If
    ElseIf HasOs Then
        Found "C", "No fix is listed for this Windows version (build " & key3 & "). An out-of-support version gets no fix and stays exposed. A newer version may not be affected."
    End If

    ' Apps: installed programs whose name matches, checked against the affected version ranges from NVD.
    Dim decided, a, p, hit, label, inR, an, av
    Set decided = CreateObject("Scripting.Dictionary")
    For a = 0 To ArN.Count - 1
        For i = 0 To appN.Count - 1
            an = appN(i)
            av = appV(i)
            hit = False
            For p = 0 To ArN(a).Count - 1
                If Not hit Then hit = NameMatches(NamePattern(ArN(a)(p)), an)
            Next
            If hit Then
                label = AppLabel(an, av)
                If ArR(a).Count = 0 Then
                    Found "C", label & " is installed. NVD gives no version range for this CVE. Check the vendor advisory."
                ElseIf av = "" Then
                    Found "C", an & " is installed, but it reports no version."
                Else
                    inR = Empty
                    For j = 0 To ArR(a).Count - 1
                        If IsEmpty(inR) Then
                            If InRange(av, ArR(a)(j)) Then inR = ArR(a)(j)
                        End If
                    Next
                    decided(an & "|" & av) = 1
                    If Not IsEmpty(inR) Then
                        Found "V", label & " is in the affected range (" & RangeText(inR) & "). Update it."
                    Else
                        Found "OK", label & " is outside the affected versions."
                    End If
                End If
            End If
        Next
    Next

    ' Defender: programs whose name has every word of the product name. Defender flagged these exact versions.
    Dim words, w, miss, flagged, verList
    For a = 0 To DfP.Count - 1
        words = Split(Trim(DfP(a)), " ")
        verList = ""
        For j = 0 To DfV(a).Count - 1
            If verList <> "" Then verList = verList & ", "
            verList = verList & DfV(a)(j)
        Next
        For i = 0 To appN.Count - 1
            an = appN(i)
            av = appV(i)
            miss = False
            For Each w In words
                If w <> "" Then
                    If InStr(1, an, w, vbTextCompare) = 0 Then miss = True
                End If
            Next
            If Not miss Then
                label = AppLabel(an, av)
                flagged = False
                For j = 0 To DfV(a).Count - 1
                    If LCase(DfV(a)(j)) = LCase(av) Then flagged = True
                Next
                If flagged Then
                    Found "V", label & ": Defender reports this version as vulnerable. Update it."
                ElseIf Not decided.Exists(an & "|" & av) Then
                    Found "C", label & " is installed. Defender flagged other versions (" & verList & "). Check this computer in Defender."
                End If
            End If
        Next
    Next

    ' Microsoft updates for Office, .NET, SQL and other products: is one of the KBs installed?
    If RuleKb.Count > 0 Then
        Dim have, list
        have = ""
        list = ""
        For j = 0 To RuleKb.Count - 1
            If list <> "" Then list = list & ", "
            list = list & "KB" & RuleKb(j)
            If kbs.Exists("KB" & RuleKb(j)) Then
                If have <> "" Then have = have & ", "
                have = have & "KB" & RuleKb(j)
            End If
        Next
        If have <> "" Then
            Found "OK", have & " is installed."
        Else
            Found "C", "None of these updates is installed: " & list & ". If " & Pr & " is on this computer, it is likely vulnerable. A later update can also include the fix."
        End If
    End If

    Dim status, details, order, o
    status = "Not affected"
    details = ""
    order = Array("V", "C", "OK")
    For Each o In order
        For i = 0 To FoundN - 1
            If FoundS(i) = o Then
                If details <> "" Then details = details & " | "
                details = details & FoundT(i)
            End If
        Next
    Next
    For i = 0 To FoundN - 1
        If FoundS(i) = "OK" And status = "Not affected" Then status = "Not vulnerable"
    Next
    For i = 0 To FoundN - 1
        If FoundS(i) = "C" And status <> "Vulnerable" Then status = "Check"
    Next
    For i = 0 To FoundN - 1
        If FoundS(i) = "V" Then status = "Vulnerable"
    Next
    If FoundN = 0 Then details = "None of the affected software was found."

    Dim win
    win = product & " " & display & " build " & key3
    If Not IsNull(ubr) Then win = win & "." & ubr
    Do While InStr(win, "  ") > 0
        win = Replace(win, "  ", " ")
    Loop
    TestComputer = Array(computer, Cve, status, details, Trim(win))
End Function

Function Csv(v)
    Csv = """" & Replace(CStr(v), """", """""") & """"
End Function
Function Code(status)
    Code = 0
    If status = "Vulnerable" Then Code = 1
    If status = "Check" Then Code = 2
    If status = "No connection" Then Code = 3
End Function

' ---- Main
Dim names, arg, fso, file, line, res, worst, name, console, net0, named, outDir, saveFiles
Set fso = CreateObject("Scripting.FileSystemObject")
Set names = CreateObject("Scripting.Dictionary")
console = (InStr(LCase(WScript.FullName), "cscript") > 0)
For Each arg In WScript.Arguments.Unnamed
    For Each name In Split(arg, ",")
        If Trim(name) <> "" Then names.Add names.Count, Trim(name)
    Next
Next
If WScript.Arguments.Named.Exists("list") Then
    If Not fso.FileExists(WScript.Arguments.Named("list")) Then
        If console Then WScript.Echo "The list file was not found: " & WScript.Arguments.Named("list")
        WScript.Quit 3
    End If
    Set file = fso.OpenTextFile(WScript.Arguments.Named("list"), 1, False, -2)
    Do While Not file.AtEndOfStream
        line = Trim(file.ReadLine)
        If line <> "" Then names.Add names.Count, line
    Loop
    file.Close
End If
named = (names.Count > 0)
If Not named Then
    Set net0 = CreateObject("WScript.Network")
    names.Add 0, net0.ComputerName
End If

' With a computer name, the result is saved as <computer name>.txt, and no window opens.
' The folder is the one of this script, or the one given with /out.
outDir = fso.GetParentFolderName(WScript.ScriptFullName)
If WScript.Arguments.Named.Exists("out") Then outDir = WScript.Arguments.Named("out")
saveFiles = (named Or WScript.Arguments.Named.Exists("out")) And Not WScript.Arguments.Named.Exists("nofile")

Function SafeCheck(computer)
    Dim r, msg
    On Error Resume Next
    Err.Clear
    r = TestComputer(computer)
    If Err.Number <> 0 Or Not IsArray(r) Then
        msg = Trim(Replace(Replace(Err.Description, vbCr, " "), vbLf, " "))
        r = Array(computer, Cve, "Check", "The script stopped with an error: " & msg & " (" & Hex(Err.Number) & ")", "")
        Err.Clear
    End If
    On Error GoTo 0
    SafeCheck = r
End Function
Function FileName(computer)
    Dim re
    Set re = New RegExp
    re.Global = True
    re.Pattern = "[^A-Za-z0-9._-]"
    FileName = re.Replace(computer, "_") & ".txt"
End Function
Function SaveResult(r)
    Dim f
    SaveResult = False
    On Error Resume Next
    Err.Clear
    If Not fso.FolderExists(outDir) Then fso.CreateFolder outDir
    Set f = fso.CreateTextFile(fso.BuildPath(outDir, FileName(r(0))), True, True)
    If Err.Number = 0 Then
        f.WriteLine "Computer: " & r(0)
        f.WriteLine "CVE:      " & r(1)
        f.WriteLine "Status:   " & r(2)
        f.WriteLine "Windows:  " & r(4)
        f.WriteLine "Details:  " & Replace(r(3), " | ", vbCrLf & "          ")
        f.Close
        SaveResult = (Err.Number = 0)
    End If
    Err.Clear
    On Error GoTo 0
End Function

' ---- /merge: every result file of a folder in one CSV file. It checks no computer.
Function ReadText(path)
    Dim t, head, mode
    ReadText = ""
    On Error Resume Next
    Err.Clear
    mode = 0
    head = ""
    Set t = fso.OpenTextFile(path, 1, False, 0)
    If Err.Number = 0 Then
        If Not t.AtEndOfStream Then head = t.Read(2)
        t.Close
        If Len(head) = 2 Then
            If Asc(Left(head, 1)) = 255 And Asc(Right(head, 1)) = 254 Then mode = -1
        End If
        Set t = fso.OpenTextFile(path, 1, False, mode)
        If Err.Number = 0 Then
            If Not t.AtEndOfStream Then ReadText = t.ReadAll
            t.Close
        End If
    End If
    Err.Clear
    On Error GoTo 0
End Function
Function ParseResult(text)
    Dim ln, p, key, last, c, v, s, d, w
    ParseResult = Empty
    last = ""
    c = "": v = "": s = "": d = "": w = ""
    For Each ln In Split(Replace(text, vbCrLf, vbLf), vbLf)
        key = ""
        p = InStr(ln, ":")
        If p > 1 And p < 10 Then key = Left(ln, p - 1)
        Select Case key
        Case "Computer"
            c = Trim(Mid(ln, p + 1)): last = key
        Case "CVE"
            v = Trim(Mid(ln, p + 1)): last = key
        Case "Status"
            s = Trim(Mid(ln, p + 1)): last = key
        Case "Windows"
            w = Trim(Mid(ln, p + 1)): last = key
        Case "Details"
            d = Trim(Mid(ln, p + 1)): last = key
        Case Else
            If last = "Details" And Trim(ln) <> "" Then d = d & " | " & Trim(ln)
        End Select
    Next
    If c <> "" And s <> "" Then ParseResult = Array(c, v, s, d, w)
End Function
' What to do for one result, taken from its status and details.
Function FixOf(status, details)
    Dim part, p, s, out
    out = ""
    Select Case status
    Case "Vulnerable"
        For Each part In Split(details, " | ")
            s = ""
            p = InStr(part, "Install ")
            If p > 0 Then
                s = Mid(part, p)
            ElseIf Right(part, 10) = "Update it." Then
                p = InStr(part, " is in the affected range")
                If p = 0 Then p = InStr(part, ": Defender reports")
                If p > 1 Then s = "Update " & Left(part, p - 1) & "."
            End If
            If s <> "" And InStr(out, s) = 0 Then
                If out <> "" Then out = out & " "
                out = out & s
            End If
        Next
        If out = "" Then out = "See Details."
    Case "Check"
        out = "Check by hand. Details says why."
    Case "No connection"
        out = "Not checked. Fix the connection, then run the script again."
    Case Else
        out = "Nothing to do."
    End Select
    FixOf = out
End Function
Function Plain(v)
    Dim i, ch, n, s
    s = CStr(v)
    Plain = ""
    For i = 1 To Len(s)
        ch = Mid(s, i, 1)
        n = AscW(ch)
        If n < 32 Or n > 126 Then ch = "?"
        Plain = Plain & ch
    Next
End Function
If WScript.Arguments.Named.Exists("merge") Then
    Dim mDir, mPath, mFile, mRow, mRows, mOut, mOrder, mStatus, mCount, mMsg, mN
    mDir = outDir
    If WScript.Arguments.Named("merge") <> "" Then mDir = WScript.Arguments.Named("merge")
    If Not fso.FolderExists(mDir) Then
        mMsg = "The folder was not found: " & mDir
        If console Then WScript.Echo mMsg Else MsgBox mMsg, vbExclamation, "Bworld Secure: " & Cve
        WScript.Quit 3
    End If
    mPath = fso.BuildPath(mDir, "All-results.csv")
    Set mRows = CreateObject("Scripting.Dictionary")
    For Each mFile In fso.GetFolder(mDir).Files
        If LCase(fso.GetExtensionName(mFile.Name)) = "txt" And mFile.Size < 262144 Then
            mRow = ParseResult(ReadText(mFile.Path))
            If IsArray(mRow) Then mRows.Add mRows.Count, mRow
        End If
    Next
    mOrder = Array("Vulnerable", "Check", "No connection", "Not vulnerable", "Not affected")
    mMsg = ""
    On Error Resume Next
    Err.Clear
    Set mOut = fso.CreateTextFile(mPath, True, False)
    If Err.Number <> 0 Then
        On Error GoTo 0
        mMsg = "Could not save " & mPath & ". Close the file if it is open in Excel."
        If console Then WScript.Echo mMsg Else MsgBox mMsg, vbExclamation, "Bworld Secure: " & Cve
        WScript.Quit 3
    End If
    On Error GoTo 0
    mOut.WriteLine "ComputerName,CVE,Status,Fix,Windows,Details"
    For Each mStatus In mOrder
        mCount = 0
        For Each mN In mRows.Keys
            mRow = mRows(mN)
            If mRow(2) = mStatus Then
                mCount = mCount + 1
                mOut.WriteLine Csv(Plain(mRow(0))) & "," & Csv(Plain(mRow(1))) & "," & Csv(Plain(mRow(2))) & "," & Csv(Plain(FixOf(mRow(2), mRow(3)))) & "," & Csv(Plain(mRow(4))) & "," & Csv(Plain(mRow(3)))
            End If
        Next
        If mCount > 0 Then mMsg = mMsg & vbCrLf & mStatus & ": " & mCount
    Next
    mOut.Close
    mMsg = mRows.Count & " results saved in " & mPath & mMsg
    If console Then WScript.Echo mMsg Else MsgBox mMsg, vbInformation, "Bworld Secure: " & Cve
    WScript.Quit 0
End If

worst = 0
If console Then WScript.Echo "ComputerName,CVE,Status,Details,Windows"
For Each name In names.Items
    res = SafeCheck(name)
    If Code(res(2)) > worst Then worst = Code(res(2))
    If console Then WScript.Echo Csv(res(0)) & "," & Csv(res(1)) & "," & Csv(res(2)) & "," & Csv(res(3)) & "," & Csv(res(4))
    If saveFiles Then
        If Not SaveResult(res) And console Then WScript.StdErr.WriteLine "Could not save the result of " & res(0) & " in " & outDir
    End If
Next
' Started with a double-click and no computer name: one message for this computer.
If Not console And Not saveFiles Then
    MsgBox res(0) & vbCrLf & res(4) & vbCrLf & vbCrLf & Cve & ": " & res(2) & vbCrLf & vbCrLf & Replace(res(3), " | ", vbCrLf & vbCrLf), vbInformation, "Bworld Secure: " & Cve
End If
WScript.Quit worst
`;

/* A script that asks the SCCM client on a computer to report again. Bworld Secure does not run it: the Live check tab
   offers it as a download. No backticks and no dollar-brace in the template. */
window.BWS_SCCM_VBS = String.raw`' Ask-SCCM-Client.vbs
' Asks the SCCM client on a computer to send its inventory to SCCM again, and to scan for updates.
' Use it when SCCM shows old data for a computer.
'
' It installs nothing and restarts nothing. It starts four actions of the SCCM client. They are the same
' actions as in the Configuration Manager control panel of the computer:
'   Discovery Data Collection, Hardware Inventory, Software Updates Scan, Software Updates Deployment Evaluation.
' SCCM shows the new data when the client has sent it. This takes from a few minutes to about an hour.
'
' Made by Bworld Secure. Bworld Secure itself does not run this script. You run it.
' Run it as an administrator of the computers.
'
' How to run it:
'   Double-click the file                              asks this computer, shows one message
'   Ask-SCCM-Client.vbs PC001                          asks PC001, saves PC001.txt, opens no window
'   cscript //nologo Ask-SCCM-Client.vbs PC001 PC002   the same, and also prints the result
'   cscript //nologo Ask-SCCM-Client.vbs /list:C:\Temp\computers.txt
'
' With a computer name, the result is saved as <computer name>.txt in the folder of this script.
' Add /out:C:\Results to save in another folder. Add /nofile to save no file.
'
' The result is one line: ComputerName,Status,Details
' Status values:
'   Asked           The SCCM client accepted all four actions.
'   Partly asked    The SCCM client refused some actions. Details names them.
'   No SCCM client  The computer answers, but it has no SCCM client.
'   No connection   WMI failed. Details has the error.
'   Bad name        The name cannot be a computer name.
' Exit code, the worst result of all computers: 0 asked, 1 partly asked, 2 no SCCM client, 3 no connection or bad name.
Option Explicit

Dim Ids, Acts
Ids = Array("{00000000-0000-0000-0000-000000000003}", "{00000000-0000-0000-0000-000000000001}", "{00000000-0000-0000-0000-000000000113}", "{00000000-0000-0000-0000-000000000108}")
Acts = Array("Discovery Data Collection", "Hardware Inventory", "Software Updates Scan", "Software Updates Deployment Evaluation")

Function Clean(s)
    Clean = Trim(Replace(Replace(Replace(CStr(s), vbCr, " "), vbLf, " "), ",", ";"))
End Function

Function GoodName(s)
    Dim re
    Set re = New RegExp
    re.Pattern = "^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$"
    GoodName = (Len(s) <= 253) And re.Test(s) And (InStr(s, "..") = 0)
End Function

' Returns Array(status, details, code).
Function AskOne(pc)
    Dim loc, svc, cls, i, bad, n
    On Error Resume Next
    Set loc = CreateObject("WbemScripting.SWbemLocator")
    Set svc = loc.ConnectServer(pc, "root\ccm")
    If Err.Number <> 0 Then
        If Hex(Err.Number) = "8004100E" Then
            AskOne = Array("No SCCM client", "The computer answers, but it has no SCCM client.", 2)
        Else
            AskOne = Array("No connection", Clean(Err.Description & " (error " & Hex(Err.Number) & ")"), 3)
        End If
        Err.Clear
        Exit Function
    End If
    svc.Security_.ImpersonationLevel = 3
    Err.Clear
    Set cls = svc.Get("SMS_Client")
    If Err.Number <> 0 Then
        AskOne = Array("No SCCM client", "The SCCM client does not answer. (error " & Hex(Err.Number) & ")", 2)
        Err.Clear
        Exit Function
    End If
    bad = ""
    n = 0
    For i = 0 To UBound(Ids)
        Err.Clear
        cls.TriggerSchedule Ids(i)
        If Err.Number <> 0 Then
            If bad <> "" Then bad = bad & "; "
            bad = bad & Acts(i)
        Else
            n = n + 1
        End If
    Next
    Err.Clear
    If bad = "" Then
        AskOne = Array("Asked", "The SCCM client will send its inventory and scan for updates.", 0)
    ElseIf n = 0 Then
        AskOne = Array("No SCCM client", "The SCCM client refused every action.", 2)
    Else
        AskOne = Array("Partly asked", "Refused: " & bad, 1)
    End If
End Function

Dim fso, outDir, saveFiles, console, pcs, i, a, ts, line, pc, res, worst, me1, f
Set fso = CreateObject("Scripting.FileSystemObject")
outDir = fso.GetParentFolderName(WScript.ScriptFullName)
saveFiles = True
console = (InStr(LCase(WScript.FullName), "cscript.exe") > 0)
Set pcs = CreateObject("Scripting.Dictionary")
For i = 0 To WScript.Arguments.Count - 1
    a = WScript.Arguments(i)
    If LCase(Left(a, 5)) = "/out:" Then
        outDir = Mid(a, 6)
    ElseIf LCase(a) = "/nofile" Then
        saveFiles = False
    ElseIf LCase(Left(a, 6)) = "/list:" Then
        If fso.FileExists(Mid(a, 7)) Then
            Set ts = fso.OpenTextFile(Mid(a, 7), 1)
            Do While Not ts.AtEndOfStream
                line = Trim(ts.ReadLine)
                If line <> "" And Not pcs.Exists(LCase(line)) Then pcs.Add LCase(line), line
            Loop
            ts.Close
        ElseIf console Then
            WScript.StdErr.WriteLine "The list file was not found: " & Mid(a, 7)
        End If
    ElseIf Left(a, 1) <> "/" Then
        If Not pcs.Exists(LCase(a)) Then pcs.Add LCase(a), a
    End If
Next

' Started with no computer name: this computer, one message, no file.
If pcs.Count = 0 Then
    me1 = CreateObject("WScript.Network").ComputerName
    res = AskOne(".")
    If console Then
        WScript.Echo me1 & "," & res(0) & "," & res(1)
    Else
        MsgBox me1 & vbCrLf & vbCrLf & res(0) & vbCrLf & res(1), vbInformation, "Bworld Secure: ask the SCCM client"
    End If
    WScript.Quit res(2)
End If

worst = 0
For Each a In pcs.Keys
    pc = pcs(a)
    If GoodName(pc) Then
        res = AskOne(pc)
    Else
        res = Array("Bad name", "The name cannot be a computer name.", 3)
    End If
    If res(2) > worst Then worst = res(2)
    line = Clean(pc) & "," & res(0) & "," & res(1)
    If console Then WScript.Echo line
    If saveFiles And GoodName(pc) Then
        On Error Resume Next
        Set f = fso.CreateTextFile(fso.BuildPath(outDir, pc & ".txt"), True)
        If Err.Number = 0 Then
            f.WriteLine "ComputerName,Status,Details"
            f.WriteLine line
            f.Close
        ElseIf console Then
            WScript.StdErr.WriteLine "Could not save the result of " & pc & " in " & outDir
        End If
        Err.Clear
        On Error GoTo 0
    End If
Next
WScript.Quit worst
`;
