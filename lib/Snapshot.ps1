# Writes a read-only copy of the page and the newest results to a folder, for example a file share.
# People open "Bworld Secure.html" in that folder. The copy has no Settings, no buttons that change anything and no secrets.
# Off unless Settings > Read-only copy is switched on. Dot-source after Common.ps1. Windows PowerShell 5.1 compatible.

$script:VdSnapMarker = 'bworld-secure-snapshot.txt'
$script:VdSnapWeb = @('index.html', 'app.js', 'app.css', 'detect.js', 'logo.png', 'favicon.png')

# Returns '' when the folder path is fine, or the reason it is not.
function Test-VdSnapshotPath([string]$Path) {
    $p = ([string]$Path).Trim()
    if (-not $p) { return 'Fill in the folder for the read-only copy.' }
    if ($p -notmatch '^[a-zA-Z]:\\' -and $p -notmatch '^\\\\[^\\/:*?"<>|]+\\[^\\/:*?"<>|]+') { return 'The folder for the read-only copy must be a full path, such as \\server\share\BworldSecure or D:\Reports\BworldSecure.' }
    if ($p -match '(^|\\)\.\.(\\|$)') { return 'The folder for the read-only copy cannot use ".." in the path.' }
    if ($p.Substring(2) -match '[/*?"<>|:]') { return 'The folder for the read-only copy has a character that Windows does not allow in a path.' }
    $full = $p.TrimEnd('\')
    $root = $script:VdRoot.TrimEnd('\')
    if ($full.Equals($root, [StringComparison]::OrdinalIgnoreCase) -or $full.StartsWith($root + '\', [StringComparison]::OrdinalIgnoreCase) -or $root.StartsWith($full + '\', [StringComparison]::OrdinalIgnoreCase)) {
        return 'The folder for the read-only copy cannot be the Bworld Secure folder, a folder inside it or a folder above it.'
    }
    return ''
}

function Get-VdSnapshotState { return (Read-VdJsonFile (Join-Path $script:VdData 'snapshot-state.json')) }
function Set-VdSnapshotState([bool]$Ok, [string]$Path, [string]$Message) {
    Write-VdJsonFile (Join-Path $script:VdData 'snapshot-state.json') @{ ok = $Ok; path = $Path; at = (Get-VdIsoNow); message = $Message }
}

# Copies the page and the results. Only writes its own files and never deletes anything in the folder.
# -DataDir lets the tests point at a results folder of their own.
function Publish-VdSnapshot {
    param($Cfg, [string]$DataDir = $script:VdData, [switch]$AllowDemo)
    $path = ([string]$Cfg.Snapshot.Path).Trim()
    $why = Test-VdSnapshotPath $path
    if ($why) { throw $why }
    $path = $path.TrimEnd('\')
    $latest = Join-Path $DataDir 'latest.js'
    if (-not (Test-Path -LiteralPath $latest)) { throw 'There are no results yet. Press Run now first.' }
    if (-not $AllowDemo) {
        $st = Read-VdJsonFile (Join-Path $DataDir 'status.json')
        if ($st -and [bool]$st['demo']) { throw 'The results are demo data, so no read-only copy was written. Run with your real sources first.' }
    }
    $who = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    try {
        if (-not (Test-Path -LiteralPath $path)) { New-Item -ItemType Directory -Force $path | Out-Null }
        $marker = Join-Path $path $script:VdSnapMarker
        if (-not (Test-Path -LiteralPath $marker)) {
            $other = @(Get-ChildItem -LiteralPath $path -Force | Select-Object -First 1)
            if ($other.Count) { throw "$path already has other files in it. Use an empty folder, so nothing of yours is overwritten." }
        }
        foreach ($d in 'web', 'data') { $dd = Join-Path $path $d; if (-not (Test-Path -LiteralPath $dd)) { New-Item -ItemType Directory -Force $dd | Out-Null } }
        $webFrom = Join-Path $script:VdRoot 'web'
        foreach ($f in $script:VdSnapWeb) {
            if ($f -eq 'index.html') { continue }
            [IO.File]::Copy((Join-Path $webFrom $f), (Join-Path $path "web\$f"), $true)
        }
        # The copy of the page loads one more small file, which tells it that it is a read-only copy.
        $html = [IO.File]::ReadAllText((Join-Path $webFrom 'index.html'), [Text.Encoding]::UTF8)
        $tag = '<script src="detect.js" defer></script>'
        if (-not $html.Contains($tag)) { throw 'The page file has changed and no read-only copy can be made from it. Update Bworld Secure.' }
        $html = $html.Replace($tag, '<script src="../data/snapshot.js"></script>' + "`r`n" + $tag)
        Write-VdTextFile (Join-Path $path 'web\index.html') $html
        Write-VdTextFile (Join-Path $path 'data\snapshot.js') ('window.VULNDASH_SNAPSHOT = ' + (ConvertTo-VdJson @{ at = (Get-VdIsoNow); version = $script:VdVersion }) + ';')
        $hist = Join-Path $DataDir 'history.js'
        if (Test-Path -LiteralPath $hist) { [IO.File]::Copy($hist, (Join-Path $path 'data\history.js'), $true) }
        else { Write-VdTextFile (Join-Path $path 'data\history.js') 'window.VULNDASH_HISTORY = [];' }
        # The results go last and through a temp name, so a reader never sees half a file.
        $tmp = Join-Path $path 'data\latest.js.tmp'
        [IO.File]::Copy($latest, $tmp, $true)
        $dst = Join-Path $path 'data\latest.js'
        if (Test-Path -LiteralPath $dst) { Remove-Item -LiteralPath $dst -Force }
        Move-Item -LiteralPath $tmp -Destination $dst -Force
        Write-VdTextFile (Join-Path $path 'Bworld Secure.html') ('<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta http-equiv="refresh" content="0; url=web/index.html"><title>Bworld Secure</title></head><body><a href="web/index.html">Open Bworld Secure</a></body></html>')
        Write-VdTextFile $marker ("Bworld Secure writes a read-only copy of its page into this folder after each run.`r`nOpen `"Bworld Secure.html`".`r`nThis folder holds device names and user names. Give read access only to people who may see them.`r`n")
    } catch {
        $m = $_.Exception.Message
        if ($_.Exception -is [UnauthorizedAccessException] -or $m -match 'denied') { $m = "$who cannot write to $path. Give that account Modify rights on the folder and on the share." }
        Set-VdSnapshotState $false $path $m
        throw $m
    }
    $msg = "The read-only copy was written to $path. Open `"Bworld Secure.html`" in that folder."
    Set-VdSnapshotState $true $path $msg
    Write-VdLog "Read-only copy written to $path"
    return $msg
}
