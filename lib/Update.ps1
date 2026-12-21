# Updates Bworld Secure from GitHub, a folder or a .zip file. Runs only when someone presses a button in Settings.
# Keeps config.json and data\. Checks every script for syntax errors first and saves a backup copy before it changes anything.
# Dot-source after Common.ps1. Windows PowerShell 5.1 compatible.

Add-Type -AssemblyName System.IO.Compression.FileSystem

$script:VdUpdDir = Join-Path $script:VdData 'update'
# Top-level names an update never copies, backs up or replaces.
$script:VdUpdSkip = @('config.json', 'data', '.git', '.github', '.vscode')

function Get-VdUpdateSource($Cfg) {
    $src = ([string]$Cfg.Update.Source).Trim()
    if (-not $src) { throw 'Fill in "Get updates from" first.' }
    $isPath = $src -match '^[a-zA-Z]:' -or $src.StartsWith('\\')
    if (-not $isPath -and $src -match '^(?:https?://github\.com/)?([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?$') {
        $branch = ([string]$Cfg.Update.Branch).Trim(); if (-not $branch) { $branch = 'main' }
        $channel = if ([string]$Cfg.Update.Channel -eq 'Branch') { 'Branch' } else { 'Release' }
        return @{ kind = 'github'; owner = $Matches[1]; repo = $Matches[2]; branch = $branch; channel = $channel; label = "GitHub $($Matches[1])/$($Matches[2]) ($branch)" }
    }
    if (-not $isPath) { throw 'Use a GitHub repository (owner/name), a full folder path such as \\server\share\BworldSecure, or a full path to a .zip file.' }
    if (-not (Test-Path -LiteralPath $src)) { throw "$src was not found. Check the path, and that $([Security.Principal.WindowsIdentity]::GetCurrent().Name) can read it." }
    $item = Get-Item -LiteralPath $src
    if ($item.PSIsContainer) {
        if (Test-Path -LiteralPath (Join-Path $src 'lib\Common.ps1')) { return @{ kind = 'folder'; path = $item.FullName; label = $item.FullName } }
        $zip = Get-ChildItem -LiteralPath $src -Filter '*.zip' -File | Sort-Object LastWriteTime -Descending | Select-Object -First 1
        if (-not $zip) { throw "$src has no Bworld Secure files and no .zip file." }
        return @{ kind = 'zip'; path = $zip.FullName; label = $zip.FullName }
    }
    if ($item.Extension -ne '.zip') { throw "$src is not a .zip file." }
    return @{ kind = 'zip'; path = $item.FullName; label = $item.FullName }
}

function Get-VdGitHubHeaders($Cfg, [string]$Accept) {
    $h = @{ Accept = $Accept; 'X-GitHub-Api-Version' = '2022-11-28' }
    $tok = Get-VdSecret $Cfg 'Update' 'GitHubToken'
    if ($tok) { $h['Authorization'] = "Bearer $tok" }
    return $h
}

# Turns GitHub's answers into steps the reader can act on.
function Invoke-VdGitHub($Cfg, $Src, [string]$Uri, [string]$Accept, [string]$OutFile, [switch]$NullOn404) {
    $p = @{ Uri = $Uri; Headers = (Get-VdGitHubHeaders $Cfg $Accept); Retries = 1; TimeoutSec = 120 }
    if ($OutFile) { $p.OutFile = $OutFile }
    try { return Invoke-VdRequest @p }
    catch {
        $m = $_.Exception.Message
        $name = "$($Src.owner)/$($Src.repo)"
        if ($NullOn404 -and $m -match '^HTTP 404') { return $null }
        if ($m -match '^HTTP 404') {
            if (-not $p.Headers.ContainsKey('Authorization')) { throw "GitHub did not find $name. For a private repository, add a GitHub token." }
            throw "GitHub did not find $name on branch $($Src.branch), or the token cannot read it. The token needs read access to Contents of this repository."
        }
        if ($m -match '^HTTP 401') { throw 'GitHub did not accept the token. It may have expired. Make a new one and enter it again.' }
        if ($m -match '^HTTP 403') { throw "GitHub refused the request: $m" }
        throw
    }
}

# Finds what to install from GitHub: the newest published release, or the newest code on the branch.
# Then it reads the exact commit, so the check and the install use the same code.
function Resolve-VdGitHubRef($Cfg, $S) {
    $base = "https://api.github.com/repos/$($S.owner)/$($S.repo)"
    $ref = $S.branch; $what = "branch $($S.branch)"; $note = ''
    if ($S.channel -eq 'Release') {
        $r = Invoke-VdGitHub $Cfg $S "$base/releases/latest" 'application/vnd.github+json' '' -NullOn404
        $tag = ''
        if ($r -and $r.Content) { $tag = [string](ConvertFrom-VdJson $r.Content)['tag_name'] }
        if ($tag -and $tag -match '^[A-Za-z0-9._-]{1,100}$') { $ref = $tag; $what = "release $tag" }
        else { $note = " No published release was found, so the newest code on branch $($S.branch) was used." }
    }
    $sha = ''
    try {
        $c = (Invoke-VdGitHub $Cfg $S "$base/commits/$([Uri]::EscapeDataString($ref))" 'application/vnd.github.sha').Content
        if ($c -and $c.Trim() -match '^[0-9a-f]{40}$') { $sha = $c.Trim() }
    } catch { $sha = '' }
    $use = if ($sha) { $sha } else { $ref }
    $label = "GitHub $($S.owner)/$($S.repo) ($what$(if ($sha) { ', commit ' + $sha.Substring(0, 7) }))"
    return @{ ref = $ref; sha = $sha; use = $use; what = $what; note = $note; label = $label; key = "$($S.owner)/$($S.repo)|$($S.channel)|$($S.branch)"; at = [DateTime]::UtcNow }
}

# The install uses the commit that the last check showed, when that check is less than an hour old.
$script:VdUpdPinned = $null
function Get-VdPinnedRef($Cfg, $S) {
    $p = $script:VdUpdPinned
    $key = "$($S.owner)/$($S.repo)|$($S.channel)|$($S.branch)"
    if ($p -and $p.key -eq $key -and ([DateTime]::UtcNow - $p.at).TotalMinutes -lt 60) { return $p }
    $script:VdUpdPinned = Resolve-VdGitHubRef $Cfg $S
    return $script:VdUpdPinned
}

function Get-VdVersionFromText([string]$Text) {
    $m = [regex]::Match($Text, '\$script:VdVersion\s*=\s*''([^'']+)''')
    if (-not $m.Success) { throw 'The update has no version number. It is older than 1.2.0, so install it by hand.' }
    return $m.Groups[1].Value
}

# Reads lib/Common.ps1 from a zip without unpacking it. The files may sit in one top folder.
function Read-VdZipCommon([string]$ZipPath) {
    $z = [IO.Compression.ZipFile]::OpenRead($ZipPath)
    try {
        $hit = $z.Entries | Where-Object { $_.FullName -replace '\\', '/' -match '^([^/]+/)?lib/Common\.ps1$' } | Sort-Object { $_.FullName.Length } | Select-Object -First 1
        if (-not $hit) { throw "$ZipPath is not a Bworld Secure zip file. It has no lib\Common.ps1." }
        $sr = New-Object IO.StreamReader($hit.Open(), [Text.Encoding]::UTF8)
        try { return $sr.ReadToEnd() } finally { $sr.Close() }
    } finally { $z.Dispose() }
}

# Release notes: the "## 1.4.0" sections of CHANGELOG.md that are newer than this version.
function Get-VdReleaseNotes([string]$Text) {
    $out = New-Object System.Collections.ArrayList
    if (-not $Text) { return , $out.ToArray() }
    $cur = $null
    foreach ($line in ($Text -split '\r?\n')) {
        if ($line -match '^##\s+v?(\d+(\.\d+)+)') {
            $cur = $null
            if ((Compare-VdVersion $Matches[1] $script:VdVersion) -gt 0) { $cur = @{ v = $Matches[1]; items = (New-Object System.Collections.ArrayList) }; [void]$out.Add($cur) }
        } elseif ($cur -and $line -match '^\s*[-*]\s+(.+)$') { [void]$cur.items.Add($Matches[1].Trim()) }
    }
    return , $out.ToArray()
}

function Read-VdZipText([string]$ZipPath, [string]$Rel) {
    $z = [IO.Compression.ZipFile]::OpenRead($ZipPath)
    try {
        $pat = '^([^/]+/)?' + [regex]::Escape($Rel) + '$'
        $hit = $z.Entries | Where-Object { $_.FullName -replace '\\', '/' -match $pat } | Sort-Object { $_.FullName.Length } | Select-Object -First 1
        if (-not $hit) { return '' }
        $sr = New-Object IO.StreamReader($hit.Open(), [Text.Encoding]::UTF8)
        try { return $sr.ReadToEnd() } finally { $sr.Close() }
    } finally { $z.Dispose() }
}

function Get-VdUpdateInfo($Cfg) {
    Initialize-VdProxy $Cfg
    $s = Get-VdUpdateSource $Cfg
    switch ($s.kind) {
        'github' {
            $g = Resolve-VdGitHubRef $Cfg $s
            $script:VdUpdPinned = $g
            $s.label = $g.label
            $u = "https://api.github.com/repos/$($s.owner)/$($s.repo)/contents/lib/Common.ps1?ref=$([Uri]::EscapeDataString($g.use))"
            $text = (Invoke-VdGitHub $Cfg $s $u 'application/vnd.github.raw').Content
        }
        'folder' { $text = [IO.File]::ReadAllText((Join-Path $s.path 'lib\Common.ps1'), [Text.Encoding]::UTF8) }
        'zip' { $text = Read-VdZipCommon $s.path }
    }
    $latest = Get-VdVersionFromText $text
    $newer = (Compare-VdVersion $latest $script:VdVersion) -gt 0
    $notes = @()
    if ($newer) {
        try {
            $log = switch ($s.kind) {
                'github' { (Invoke-VdGitHub $Cfg $s "https://api.github.com/repos/$($s.owner)/$($s.repo)/contents/CHANGELOG.md?ref=$([Uri]::EscapeDataString($g.use))" 'application/vnd.github.raw').Content }
                'folder' { $f = Join-Path $s.path 'CHANGELOG.md'; if (Test-Path -LiteralPath $f) { [IO.File]::ReadAllText($f, [Text.Encoding]::UTF8) } else { '' } }
                'zip' { Read-VdZipText $s.path 'CHANGELOG.md' }
            }
            $notes = Get-VdReleaseNotes $log
        } catch { $notes = @() }
    }
    $msg = if ($newer) { "Version $latest is ready to install. This server runs $($script:VdVersion)." } else { "You have the latest version ($($script:VdVersion))." }
    $note = if ($s.kind -eq 'github') { $g.note } else { '' }
    return @{ ok = $true; current = $script:VdVersion; latest = $latest; newer = $newer; source = $s.label; message = "$msg Source: $($s.label).$note"; notes = $notes }
}

# Copies every file from $From to $To, except the names in VdUpdSkip at the top level.
function Copy-VdAppFiles([string]$From, [string]$To) {
    $from = (Resolve-Path -LiteralPath $From).ProviderPath.TrimEnd('\')
    $n = 0
    foreach ($f in Get-ChildItem -LiteralPath $from -Recurse -File -Force) {
        $rel = $f.FullName.Substring($from.Length + 1)
        if ($script:VdUpdSkip -contains $rel.Split('\')[0]) { continue }
        $dst = Join-Path $To $rel
        $dir = Split-Path -Parent $dst
        if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Force $dir | Out-Null }
        [IO.File]::Copy($f.FullName, $dst, $true)
        Unblock-File -LiteralPath $dst -ErrorAction SilentlyContinue
        $n++
    }
    return $n
}

# Finds the program folder inside an unpacked package and checks it. Returns the folder and its version.
function Test-VdUpdatePackage([string]$Dir) {
    $root = $Dir
    if (-not (Test-Path -LiteralPath (Join-Path $root 'lib\Common.ps1'))) {
        $sub = @(Get-ChildItem -LiteralPath $Dir -Directory | Where-Object { Test-Path -LiteralPath (Join-Path $_.FullName 'lib\Common.ps1') })
        if ($sub.Count -ne 1) { throw 'The update is not a Bworld Secure package. lib\Common.ps1 is missing.' }
        $root = $sub[0].FullName
    }
    foreach ($need in 'Serve.ps1', 'Collect.ps1', 'lib\Common.ps1', 'lib\Update.ps1', 'lib\Support.ps1', 'lib\Snapshot.ps1', 'web\index.html', 'web\app.js') {
        if (-not (Test-Path -LiteralPath (Join-Path $root $need))) { throw "The update is missing $need. Nothing was changed." }
    }
    $bad = @()
    foreach ($ps in Get-ChildItem -LiteralPath $root -Recurse -File -Filter '*.ps1') {
        $tok = $null; $errs = $null
        [void][System.Management.Automation.Language.Parser]::ParseFile($ps.FullName, [ref]$tok, [ref]$errs)
        if ($errs -and $errs.Count) { $bad += "$($ps.Name) line $($errs[0].Extent.StartLineNumber): $($errs[0].Message)" }
    }
    if ($bad.Count) { throw "The update has script errors, so nothing was changed. $($bad -join ' ')" }
    $ver = Get-VdVersionFromText ([IO.File]::ReadAllText((Join-Path $root 'lib\Common.ps1'), [Text.Encoding]::UTF8))
    return @{ root = $root; version = $ver }
}

function Get-VdUpdateBackups {
    if (-not (Test-Path $script:VdUpdDir)) { return @() }
    return @(Get-ChildItem -LiteralPath $script:VdUpdDir -Directory -Filter 'backup-*' | Sort-Object CreationTimeUtc -Descending)
}

function Get-VdUpdateState {
    $last = Read-VdJsonFile (Join-Path $script:VdUpdDir 'last.json')
    $b = Get-VdUpdateBackups
    return @{ last = $last; canUndo = [bool]$b.Count; undoTo = $(if ($b.Count -and $b[0].Name -match '^backup-(.+)-\d{8}-\d{6}$') { $Matches[1] } else { $null }) }
}

function Install-VdUpdate($Cfg) {
    Initialize-VdProxy $Cfg
    $s = Get-VdUpdateSource $Cfg
    $stage = Join-Path $script:VdUpdDir 'staging'
    if (Test-Path $stage) { Remove-Item -LiteralPath $stage -Recurse -Force }
    New-Item -ItemType Directory -Force $stage | Out-Null
    $hash = ''; $commit = ''
    try {
        switch ($s.kind) {
            'github' {
                $zip = Join-Path $script:VdUpdDir 'download.zip'
                $g = Get-VdPinnedRef $Cfg $s
                $script:VdUpdPinned = $null
                $s.label = $g.label; $commit = $g.sha
                $u = "https://api.github.com/repos/$($s.owner)/$($s.repo)/zipball/$([Uri]::EscapeDataString($g.use))"
                [void](Invoke-VdGitHub $Cfg $s $u 'application/vnd.github+json' $zip)
                $hash = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant()
                Assert-VdZipSize $zip 300MB 5000
                [IO.Compression.ZipFile]::ExtractToDirectory($zip, $stage)
                Remove-Item -LiteralPath $zip -Force
            }
            'zip' { $hash = (Get-FileHash -LiteralPath $s.path -Algorithm SHA256).Hash.ToLowerInvariant(); Assert-VdZipSize $s.path 300MB 5000; [IO.Compression.ZipFile]::ExtractToDirectory($s.path, $stage) }
            'folder' { [void](Copy-VdAppFiles $s.path $stage) }
        }
        $pkg = Test-VdUpdatePackage $stage
        if ((Compare-VdVersion $pkg.version $script:VdVersion) -le 0) { throw "You have the latest version ($($script:VdVersion)). The source has $($pkg.version)." }

        $old = $script:VdVersion
        $backup = Join-Path $script:VdUpdDir ('backup-{0}-{1}' -f $old, (Get-Date -Format 'yyyyMMdd-HHmmss'))
        [void](Copy-VdAppFiles $script:VdRoot $backup)
        try { $n = Copy-VdAppFiles $pkg.root $script:VdRoot }
        catch {
            $why = $_.Exception.Message
            [void](Copy-VdAppFiles $backup $script:VdRoot)
            throw "The update stopped part way, so the old version was put back. Reason: $why"
        }
        $signNote = ''
        if ($Cfg.Update.SigningThumbprint) { try { $signNote = ' ' + (Invoke-VdSignScripts $Cfg) } catch { $signNote = " The scripts were not signed: $($_.Exception.Message)" } }
        Get-VdUpdateBackups | Select-Object -Skip 3 | ForEach-Object { Remove-Item -LiteralPath $_.FullName -Recurse -Force -ErrorAction SilentlyContinue }
        Write-VdJsonFile (Join-Path $script:VdUpdDir 'last.json') @{ from = $old; to = $pkg.version; at = (Get-VdIsoNow); source = $s.label; files = $n; sha256 = $hash; commit = $commit }
        Write-VdLog "Updated Bworld Secure from $old to $($pkg.version) ($n files) from $($s.label). Backup: $backup"
        if ($commit) { Write-VdLog "Update package: GitHub commit $commit" }
        if ($hash) { Write-VdLog "Update package: zip file SHA-256 $hash" }
        return @{ ok = $true; from = $old; to = $pkg.version; message = "Updated from $old to $($pkg.version).$signNote Restarting..." }
    } finally {
        if (Test-Path $stage) { Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue }
    }
}

# Puts back the newest backup, then removes it. Pressing it again goes one more version back.
function Undo-VdUpdate($Cfg) {
    $b = Get-VdUpdateBackups
    if (-not $b.Count) { throw 'There is no backup to go back to.' }
    $pkg = Test-VdUpdatePackage $b[0].FullName
    $old = $script:VdVersion
    [void](Copy-VdAppFiles $pkg.root $script:VdRoot)
    Remove-Item -LiteralPath $b[0].FullName -Recurse -Force -ErrorAction SilentlyContinue
    Write-VdJsonFile (Join-Path $script:VdUpdDir 'last.json') @{ from = $old; to = $pkg.version; at = (Get-VdIsoNow); source = 'Undo last update'; files = 0 }
    Write-VdLog "Went back from $old to $($pkg.version) using $($b[0].Name)."
    if ($Cfg -and $Cfg.Update.SigningThumbprint) { try { [void](Invoke-VdSignScripts $Cfg) } catch { Write-VdLog "Scripts not signed after going back: $($_.Exception.Message)" 'WARN' } }
    return @{ ok = $true; from = $old; to = $pkg.version; message = "Went back to $($pkg.version). Restarting..." }
}

# ---------------------------------------------------------------- code signing
# Signs every script with a code-signing certificate from your personal or the computer store.
# Runs after each update when Settings > Updates has a thumbprint, so signed policies keep working.
function Get-VdSigningCert([string]$Thumb) {
    $t = ($Thumb -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
    if (-not $t) { throw 'Fill in the code-signing certificate thumbprint first.' }
    foreach ($store in 'Cert:\CurrentUser\My', 'Cert:\LocalMachine\My') {
        $c = Get-ChildItem $store -CodeSigningCert -ErrorAction SilentlyContinue | Where-Object { $_.Thumbprint -eq $t } | Select-Object -First 1
        if ($c) { return $c }
    }
    throw "No code-signing certificate with thumbprint $t and its private key was found in your personal store or the computer store."
}
function Invoke-VdSignScripts($Cfg) {
    $cert = Get-VdSigningCert ([string]$Cfg.Update.SigningThumbprint)
    $root = $script:VdRoot.TrimEnd('\')
    $n = 0; $bad = @(); $untrusted = $false
    foreach ($f in Get-ChildItem -LiteralPath $root -Recurse -File -Filter '*.ps1') {
        $rel = $f.FullName.Substring($root.Length + 1)
        if ($script:VdUpdSkip -contains $rel.Split('\')[0]) { continue }
        $r = Set-AuthenticodeSignature -FilePath $f.FullName -Certificate $cert -HashAlgorithm SHA256
        if ($r.Status -eq 'Valid') { $n++ }
        elseif ($r.SignerCertificate) { $n++; $untrusted = $true }
        else { $bad += "$rel ($($r.StatusMessage))" }
    }
    Write-VdLog "Signed $n scripts with certificate $($cert.Thumbprint)."
    if ($bad.Count) { throw "Signed $n scripts. These were not signed: $($bad -join '; ')" }
    $msg = "Signed $n scripts with $($cert.Subject)."
    if ($untrusted) { $msg += ' This server does not trust the root of that certificate, so a signed-scripts policy still blocks them. Add its root to Trusted Root Certification Authorities and the certificate to Trusted Publishers.' }
    return $msg
}
