<#
.SYNOPSIS
  Checks every file before a release: script syntax, plain ASCII, no byte order mark, page script syntax,
  one version number everywhere. No network needed. GitHub runs this on every push.
.EXAMPLE
  powershell -NoProfile -ExecutionPolicy Bypass -File tests\Check-Repo.ps1
#>
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$bad = New-Object System.Collections.ArrayList
$skip = '\\(data|\.git|node_modules)\\'

$scripts = @(Get-ChildItem -LiteralPath $root -Recurse -File -Filter '*.ps1' | Where-Object { $_.FullName -notmatch $skip })
foreach ($f in $scripts) {
    $rel = $f.FullName.Substring($root.Length + 1)
    $tok = $null; $errs = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$tok, [ref]$errs)
    foreach ($e in $errs) { [void]$bad.Add("$rel line $($e.Extent.StartLineNumber): $($e.Message)") }
    $bytes = [IO.File]::ReadAllBytes($f.FullName)
    if ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) { [void]$bad.Add("$rel starts with a byte order mark. Save it without one.") }
    for ($i = 0; $i -lt $bytes.Length; $i++) {
        if ($bytes[$i] -gt 127) {
            $line = 1; for ($j = 0; $j -lt $i; $j++) { if ($bytes[$j] -eq 10) { $line++ } }
            [void]$bad.Add("$rel line ${line}: a character that is not plain ASCII. Windows PowerShell 5.1 misreads those.")
            break
        }
    }
}
Write-Host "Checked $($scripts.Count) PowerShell scripts."

# Files that every install needs. An update refuses a package without them.
foreach ($need in 'Serve.ps1', 'Collect.ps1', 'Start Bworld Secure.cmd', 'LICENSE', 'CHANGELOG.md', 'lib\Common.ps1', 'lib\Update.ps1', 'lib\Support.ps1', 'lib\Brand.ps1', 'lib\Access.ps1', 'lib\Snapshot.ps1', 'web\mcp-bridge.ps1', 'LiveScan.ps1', 'lib\LiveScan.ps1', 'LiveChecks.ps1', 'lib\LiveChecks.ps1', 'lib\Events.ps1', 'lib\Ai.ps1', 'lib\Local.ps1', 'lib\Eol.ps1', 'lib\eol-seed.json', 'lib\CodePack.ps1', 'lib\Query.ps1', 'lib\ApiAccess.ps1', 'lib\ApiTools.ps1', 'lib\ApiSetup.ps1', 'Api.ps1', 'web\api.html', 'codescan\Scan-Code.ps1', 'codescan\Scan my code.cmd', 'web\index.html', 'web\app.js', 'web\app.css', 'web\detect.js', 'web\logo.png', 'web\favicon.png') {
    if (-not (Test-Path -LiteralPath (Join-Path $root $need))) { [void]$bad.Add("$need is missing.") }
}

# Settings and results must never be in the repository.
$git = Get-Command git -ErrorAction SilentlyContinue
if ($git -and (Test-Path -LiteralPath (Join-Path $root '.git'))) {
    $tracked = @(& git -C $root ls-files)
    foreach ($t in $tracked) { if ($t -eq 'config.json' -or $t -like 'data/*') { [void]$bad.Add("$t is in the repository. Settings and results must stay out of it.") } }
    Write-Host "Checked $($tracked.Count) tracked files."
}

# The version in the code must have a section in the change log.
$common = [IO.File]::ReadAllText((Join-Path $root 'lib\Common.ps1'))
$m = [regex]::Match($common, '\$script:VdVersion\s*=\s*''([^'']+)''')
if (-not $m.Success) { [void]$bad.Add('lib\Common.ps1 has no version number.') }
else {
    $ver = $m.Groups[1].Value
    $log = [IO.File]::ReadAllText((Join-Path $root 'CHANGELOG.md'))
    if ($log -notmatch ('(?m)^##\s+v?' + [regex]::Escape($ver) + '\b')) { [void]$bad.Add("CHANGELOG.md has no section for version $ver.") }
    Write-Host "Version $ver."
}

# The page scripts: syntax check with Node.js when it is installed.
$node = Get-Command node -ErrorAction SilentlyContinue
if ($node) {
    foreach ($js in 'web\app.js', 'web\detect.js') {
        $out = & node --check (Join-Path $root $js) 2>&1
        if ($LASTEXITCODE -ne 0) { [void]$bad.Add("$js has a syntax error: $(($out | Out-String).Trim())") }
    }
    Write-Host 'Checked the page scripts.'
} else { Write-Host 'Node.js is not installed, so the page scripts were not checked.' }

# Build steps from other people are pinned to one exact commit. A version tag can be moved to other code.
foreach ($wf in (Get-ChildItem (Join-Path $root '.github\workflows') -Filter '*.yml' -ErrorAction SilentlyContinue)) {
    foreach ($line in [IO.File]::ReadAllLines($wf.FullName)) {
        if ($line -match '^\s*-?\s*uses:\s*(\S+)' -and $Matches[1] -notmatch '^\./' -and $Matches[1] -notmatch '@[0-9a-f]{40}$') { [void]$bad.Add("$($wf.Name) uses $($Matches[1]). Pin it to a full commit ID.") }
    }
}

# The page may only load its own files: no script, style or image from another site.
foreach ($f in 'web\index.html', 'web\app.js', 'web\app.css') {
    $text = [IO.File]::ReadAllText((Join-Path $root $f))
    if ($text -match '(?i)<script[^>]+src\s*=\s*["'']https?:' -or $text -match '(?i)<link[^>]+href\s*=\s*["'']https?:' -or $text -match '(?i)@import\s+(url\()?["'']?https?:') { [void]$bad.Add("$f loads a file from another site. The page must only use its own files.") }
}

Write-Host ''
if ($bad.Count) {
    foreach ($b in $bad) { Write-Host "  FAIL  $b" -ForegroundColor Red }
    Write-Host "$($bad.Count) problems" -ForegroundColor Red
    exit 1
}
Write-Host 'No problems found.' -ForegroundColor Green
exit 0
