# This computer as a source: one device with its Windows build, its installed programs
# and the updates that Windows Update reports as missing. It reads only.

# Builds the full Windows build (10.0.19045.5011) from the values of the CurrentVersion registry key.
function Get-VdLocalBuild($K) {
    $major = $K['CurrentMajorVersionNumber']; $minor = $K['CurrentMinorVersionNumber']
    if ($null -eq $major) {
        $cv = ([string]$K['CurrentVersion']).Split('.')
        $major = $cv[0]; $minor = if ($cv.Count -gt 1) { $cv[1] } else { 0 }
    }
    $build = [string]$K['CurrentBuildNumber']
    if (-not $build) { $build = [string]$K['CurrentBuild'] }
    if (-not $major -or -not $build) { return '' }
    $b = "$major.$([int]$minor).$build"
    if ($null -ne $K['UBR']) { $b += ".$([int]$K['UBR'])" }
    return $b
}

# The Windows name. The registry of Windows 11 still says Windows 10, so the build decides.
function Get-VdLocalOsName($K) {
    $name = [string]$K['ProductName']
    $n = 0
    if ($name -match '^Windows 10' -and [int]::TryParse([string]$K['CurrentBuildNumber'], [ref]$n) -and $n -ge 22000) { $name = $name -replace '^Windows 10', 'Windows 11' }
    if ($name -and $name -notmatch '^Microsoft') { $name = "Microsoft $name" }
    return $name
}

# One uninstall registry entry as an app row, or $null for an entry that is no program.
function ConvertTo-VdLocalApp($P) {
    $n = ([string]$P['DisplayName']).Trim()
    if (-not $n) { return $null }
    if ([string]$P['SystemComponent'] -eq '1') { return $null }
    if ([string]$P['ParentKeyName']) { return $null }
    if ([string]$P['ReleaseType'] -match 'Update|Hotfix') { return $null }
    return @{ n = $n; v = ([string]$P['DisplayVersion']).Trim(); p = ([string]$P['Publisher']).Trim() }
}

function Get-VdLocalApps {
    $seen = @{}
    $out = New-Object System.Collections.ArrayList
    $roots = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
             'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall',
             'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
    foreach ($root in $roots) {
        if (-not (Test-Path $root)) { continue }
        foreach ($key in @(Get-ChildItem -Path $root -ErrorAction SilentlyContinue)) {
            $p = @{}
            try { foreach ($vn in 'DisplayName', 'DisplayVersion', 'Publisher', 'SystemComponent', 'ParentKeyName', 'ReleaseType') { $p[$vn] = $key.GetValue($vn) } } catch { continue }
            $a = ConvertTo-VdLocalApp $p
            if (-not $a) { continue }
            $k = "$($a.n)|$($a.v)"
            if ($seen.ContainsKey($k)) { continue }
            $seen[$k] = 1
            [void]$out.Add($a)
        }
    }
    return $out
}

# Asks Windows Update which updates this computer still needs. Returns rows of @{ kb; title }.
# It searches only. It downloads and installs nothing.
function Get-VdLocalMissingUpdates {
    $out = New-Object System.Collections.ArrayList
    $session = New-Object -ComObject Microsoft.Update.Session
    $searcher = $session.CreateUpdateSearcher()
    $found = $searcher.Search('IsInstalled=0 and IsHidden=0')
    foreach ($u in $found.Updates) {
        $kbs = @($u.KBArticleIDs | ForEach-Object { [string]$_ })
        if ($kbs.Count -eq 0) { [void]$out.Add(@{ kb = ''; title = [string]$u.Title }) }
        foreach ($kb in $kbs) { [void]$out.Add(@{ kb = $kb; title = [string]$u.Title }) }
    }
    return $out
}

function Get-VdLocalOsKey {
    $k = @{}
    $reg = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    foreach ($vn in 'CurrentMajorVersionNumber', 'CurrentMinorVersionNumber', 'CurrentVersion', 'CurrentBuildNumber', 'CurrentBuild', 'UBR', 'ProductName', 'InstallationType') { $k[$vn] = $reg.$vn }
    return $k
}

function Get-VdLocalInventory($Cfg) {
    Write-VdLog 'This computer: reading the Windows build and installed programs'
    $warnings = New-Object System.Collections.ArrayList
    $k = Get-VdLocalOsKey
    $osName = Get-VdLocalOsName $k
    $build = Get-VdLocalBuild $k
    $serial = $null; $model = $null
    try { $serial = [string](Get-CimInstance Win32_BIOS -ErrorAction Stop).SerialNumber } catch { Write-VdLog 'This computer: the serial number could not be read' 'WARN' }
    try { $model = [string](Get-CimInstance Win32_ComputerSystem -ErrorAction Stop).Model } catch { Write-VdLog 'This computer: the model could not be read' 'WARN' }
    $dev = @{
        id = 'local:1'; name = [string]$env:COMPUTERNAME; osName = $osName; build = $build
        platform = 'Windows'; isServer = ($osName -match 'Server' -or [string]$k['InstallationType'] -match 'Server'); user = [string]$env:USERNAME; domain = [string]$env:USERDOMAIN; site = $null; dept = $null; coll = $null
        serial = $serial; lastSeen = (Get-VdIsoNow); model = $model; caption = $osName; aadId = $null
    }
    $apps = @()
    try { $apps = @(Get-VdLocalApps) } catch { [void]$warnings.Add("Could not read the installed programs of this computer: $($_.Exception.Message)") }
    $counted = New-Object System.Collections.ArrayList
    foreach ($a in $apps) { [void]$counted.Add(@{ n = $a.n; v = $a.v; p = $a.p; c = 1 }) }
    Write-VdLog "This computer: $osName, build $build, $($apps.Count) installed programs"

    $missing = @()
    if ($Cfg.Local.CheckUpdates) {
        Write-VdLog 'This computer: asking Windows Update which updates are missing. This can take a few minutes.'
        try {
            $missing = @(Get-VdLocalMissingUpdates)
            if ($missing.Count -eq 0) { Write-VdLog 'This computer: Windows Update reports no missing update' }
            else {
                Write-VdLog "This computer: Windows Update reports $($missing.Count) missing updates"
                foreach ($u in $missing) { Write-VdLog "This computer: missing $(if ($u.kb) { "KB$($u.kb) " })$($u.title)" }
            }
        } catch {
            [void]$warnings.Add("Windows Update could not be asked which updates are missing: $($_.Exception.Message)")
            Write-VdLog "This computer: Windows Update search failed: $($_.Exception.Message)" 'WARN'
        }
    }
    return @{ kind = 'local'; name = 'This computer'; devices = @($dev); warnings = $warnings; distinctApps = $counted; cfg = $Cfg; apps = $apps; missing = $missing }
}

# Returns rows of @(deviceId, name, version) for the matched app names.
function Get-VdLocalInstalls($Src, $Names) {
    $out = New-Object System.Collections.ArrayList
    foreach ($a in $Src.apps) { if ($Names.ContainsKey($a.n)) { [void]$out.Add(@('local:1', $a.n, $a.v)) } }
    return $out
}

# Returns rows of @(deviceId, kb) for the asked KBs that Windows Update reports as missing.
function Get-VdLocalRequiredKbs($Src, [string[]]$Kbs) {
    $want = @{}; foreach ($kb in $Kbs) { $want[[string]$kb] = 1 }
    $out = New-Object System.Collections.ArrayList
    $done = @{}
    foreach ($u in $Src.missing) {
        if (-not $u.kb -or -not $want.ContainsKey($u.kb) -or $done.ContainsKey($u.kb)) { continue }
        $done[$u.kb] = 1
        [void]$out.Add(@('local:1', $u.kb))
    }
    return $out
}

function Test-VdLocal($Cfg) {
    $k = Get-VdLocalOsKey
    $apps = @(Get-VdLocalApps)
    return "$(Get-VdLocalOsName $k), build $(Get-VdLocalBuild $k). $($apps.Count) installed programs found."
}
