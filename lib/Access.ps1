# Who may use the page. Windows says who is asking; these functions decide what that person may do.
# No accounts and no passwords are kept here.

# The role of one caller: 'admin', 'viewer' or 'none'.
#   CallerSid   the Windows account of the person who asks
#   RunSid      the Windows account that runs Bworld Secure. It is always an administrator.
#   InGroup     a script block that answers: is the caller in this Windows group?
function Get-VdRole([string]$CallerSid, [string]$RunSid, [scriptblock]$InGroup, [string]$AdminGroup, [string]$ViewerGroup) {
    if (-not $CallerSid) { return 'none' }
    if ($RunSid -and $CallerSid -eq $RunSid) { return 'admin' }
    $a = ([string]$AdminGroup).Trim(); $v = ([string]$ViewerGroup).Trim()
    if ($a -and (& $InGroup $a)) { return 'admin' }
    if ($v -and (& $InGroup $v)) { return 'viewer' }
    return 'none'
}

# What a viewer may ask for: the page, the results and the lists. Reading only, so GET only.
# Not here on purpose: Settings tests, the run log, certificates, the API keys, updates and AI help.
function Test-VdViewerRoute([string]$Method, [string]$Path) {
    if ($Method -ne 'GET') { return $false }
    return ($Path -match '^/$|^/(app\.js|detect\.js|app\.css|favicon\.png|logo\.png)$|^/data/(latest|history)\.js$|^/api/(whoami|status|settings|accepted|follow|evidence|events|livescan|code|code/libs)$')
}

# The settings a viewer gets: the report values, which the report and the due dates need. Nothing about servers, accounts or keys.
function Get-VdViewerConfig($Cfg) {
    $out = @{}
    foreach ($sec in $Cfg.Keys) { $out[$sec] = @{} }
    foreach ($k in $Cfg.Report.Keys) { $out['Report'][$k] = $Cfg.Report[$k] }
    return @{ ok = $true; config = $out; secretsSet = @{}; version = $script:VdVersion }
}

# A Windows group name as typed in Settings. Returns the reason it is refused, or nothing.
function Test-VdGroupName([string]$Label, [string]$Name) {
    if ($Name -and $Name -notmatch '^[^"<>|*?/\x00-\x1f]{1,256}$') { return "The $Label must be a Windows group name, such as CONTOSO\Security Team." }
    return ''
}

# Asks Windows for each group of Settings > This page. Throws on a name Windows does not know.
function Test-VdAccessGroups($Cfg) {
    $found = @()
    foreach ($p in @(@('administrators group', [string]$Cfg.Web.AdminGroup), @('viewers group', [string]$Cfg.Web.ViewerGroup))) {
        $g = $p[1].Trim()
        if (-not $g) { continue }
        try { [void](New-Object Security.Principal.NTAccount($g)).Translate([Security.Principal.SecurityIdentifier]) }
        catch { throw "Windows does not know the $($p[0]) '$g'. Check the spelling, for example CONTOSO\Security Team." }
        $found += "Windows knows the $($p[0])."
    }
    $run = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    if (-not $found.Count) { return "No group is set. Only $run can open Bworld Secure." }
    return (($found -join ' ') + " $run is always an administrator.")
}

# The page a person sees who is in neither group.
function Get-VdNoAccessHtml([string]$Name) {
    $n = [Net.WebUtility]::HtmlEncode($Name)
    return "<!doctype html><html lang=`"en`"><head><meta charset=`"utf-8`"><title>Bworld Secure</title><style>body{font:16px/1.5 Segoe UI,Arial,sans-serif;margin:48px auto;max-width:560px;padding:0 20px;color:#1c2430}h1{font-size:22px}</style></head><body><h1>You do not have access to Bworld Secure</h1><p>You are signed in to Windows as <b>$n</b>.</p><p>Ask the person who runs Bworld Secure on this server to add you to the viewers group or the administrators group. They are in Settings, under This page.</p></body></html>"
}
