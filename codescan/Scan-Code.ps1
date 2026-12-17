<#
.SYNOPSIS
  Bworld Secure code scan. Checks the libraries a project uses against known vulnerabilities and known malicious packages,
  and looks for passwords and keys left in the code. Read-only: it changes nothing in your project.
.DESCRIPTION
  Start "Scan my code.cmd" and pick a folder. Or run this script:
    Scan-Code.ps1 C:\Projects\my-app           scans one project, or every project under that folder
    Scan-Code.ps1 -Discover                    finds the projects on this computer and scans them
    Scan-Code.ps1 -Discover -Quiet             the same with no window, for a software deployment tool
    Scan-Code.ps1 C:\Projects\my-app -Sbom C:\Temp\sbom    also saves the list of libraries as a CycloneDX file
  It reads the advisory files in the "pack" folder next to this script. Nothing is sent to the internet.
  It saves a report you can open, and one result file in the "results" folder next to this script.
.PARAMETER Path
  One or more folders. A folder with a project file or a .git folder is one project. Any other folder is searched for projects.
.PARAMETER Discover
  Search the fixed drives of this computer for projects.
.PARAMETER Out
  Folder for the result file. Default: the "results" folder next to this script.
.PARAMETER Pack
  Folder with the advisory files. Default: the "pack" folder next to this script.
.PARAMETER NoSecrets
  Do not look for passwords and keys.
.PARAMETER Quiet
  No folder window, no report window, short output.
.PARAMETER NoSave
  Do not save a result file.
.PARAMETER PassThru
  Return the result as an object.
.PARAMETER Sbom
  Folder for a list of all libraries of each project (SBOM), one CycloneDX JSON file per project.
#>
param(
    [Parameter(Position = 0, ValueFromRemainingArguments = $true)][string[]]$Path,
    [switch]$Discover, [string]$Out, [string]$Pack, [switch]$NoSecrets, [switch]$Quiet, [switch]$NoSave, [switch]$PassThru, [string]$Report, [string]$Sbom
)
$ErrorActionPreference = 'Stop'
$ScanVersion = '1.1'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $Pack) { $Pack = Join-Path $here 'pack' }
if (-not $Out) { $Out = Join-Path $here 'results' }

# Folders that hold other people's code or build output. They are not searched.
$SkipDirs = @{}
foreach ($d in 'node_modules', '.git', '.hg', '.svn', 'vendor', 'bin', 'obj', 'dist', 'build', 'target', 'out', '.venv', 'venv', 'env', '__pycache__', 'site-packages', '.next', '.nuxt', '.gradle', '.idea', '.vs', '.vscode', 'bower_components', 'Pods', '.terraform', '.tox', 'coverage', '.cache') { $SkipDirs[$d] = 1 }
# Folders that are never a place for your own projects.
$SkipRoots = @{}
foreach ($d in 'Windows', 'Program Files', 'Program Files (x86)', 'ProgramData', 'AppData', '$Recycle.Bin', 'System Volume Information', 'Recovery', 'PerfLogs', 'MSOCache', 'Config.Msi', 'Intel', 'Drivers', 'OneDriveTemp', 'Application Data', 'Local Settings') { $SkipRoots[$d] = 1 }

$ManifestNames = @{}
foreach ($n in 'package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'pnpm-lock.yaml', 'package.json', 'poetry.lock', 'uv.lock', 'pdm.lock', 'Pipfile.lock', 'pyproject.toml',
    'packages.config', 'packages.lock.json', 'Directory.Packages.props', 'Directory.Build.props', 'pom.xml', 'build.gradle', 'build.gradle.kts', 'gradle.lockfile', 'go.mod', 'Cargo.lock',
    'composer.lock', 'Gemfile.lock', 'pubspec.lock', 'mix.lock', 'Package.resolved') { $ManifestNames[$n] = 1 }
function Test-Manifest([string]$Name) {
    if ($ManifestNames.ContainsKey($Name)) { return $true }
    if ($Name -match '\.(cs|vb|fs)proj$') { return $true }
    if ($Name -match '^(requirements|constraints)[^\\/]*\.txt$') { return $true }
    return $false
}

# ---------------------------------------------------------------- versions
$PreRank = @{ dev = 1; a = 2; alpha = 2; b = 3; beta = 3; m = 4; milestone = 4; rc = 5; c = 5; cr = 5; pre = 5; preview = 5; snapshot = 6; nightly = 1; canary = 1 }
$SameRank = @{ final = 1; ga = 1; release = 1; v = 1; r = 1; jre = 1; android = 1; incompatible = 1 }
function Split-Ver([string]$V) {
    $V = $V.Trim().ToLowerInvariant()
    if ($V.StartsWith('v')) { $V = $V.Substring(1) }
    $plus = $V.IndexOf('+'); if ($plus -gt 0) { $V = $V.Substring(0, $plus) }
    $out = New-Object System.Collections.ArrayList
    foreach ($m in [regex]::Matches($V, '\d+|[a-z]+')) {
        $t = $m.Value
        if ($t -match '^\d') { [void]$out.Add([decimal]$(if ($t.Length -gt 27) { $t.Substring(0, 27) } else { $t })) }
        elseif (-not $SameRank.ContainsKey($t)) { [void]$out.Add($t) }
    }
    return , $out
}
# -1, 0 or 1. Works for the usual version styles of every ecosystem. It is a best effort for unusual ones.
function Compare-Ver([string]$A, [string]$B) {
    $x = Split-Ver $A; $y = Split-Ver $B
    $n = [Math]::Max($x.Count, $y.Count)
    for ($i = 0; $i -lt $n; $i++) {
        $p = if ($i -lt $x.Count) { $x[$i] } else { $null }
        $q = if ($i -lt $y.Count) { $y[$i] } else { $null }
        if ($null -eq $p -or $null -eq $q) {
            $rest = if ($null -eq $p) { $q } else { $p }
            $sign = if ($null -eq $p) { -1 } else { 1 }
            if ($rest -is [decimal]) { if ($rest -eq 0) { continue }; return $sign }
            if ($PreRank.ContainsKey($rest)) { return - $sign }
            return $sign
        }
        $pn = $p -is [decimal]; $qn = $q -is [decimal]
        if ($pn -and $qn) { if ($p -lt $q) { return -1 }; if ($p -gt $q) { return 1 }; continue }
        if ($pn -ne $qn) {
            # A number against a word: a pre-release word is older, any other word is newer.
            $word = if ($pn) { $q } else { $p }
            $numOlder = -not $PreRank.ContainsKey($word)
            if ($pn) { if ($numOlder) { return -1 } else { return 1 } } else { if ($numOlder) { return 1 } else { return -1 } }
        }
        $pr = if ($PreRank.ContainsKey($p)) { $PreRank[$p] } else { 50 }
        $qr = if ($PreRank.ContainsKey($q)) { $PreRank[$q] } else { 50 }
        if ($pr -ne $qr) { if ($pr -lt $qr) { return -1 } else { return 1 } }
        if ($pr -eq 50) { $c = [string]::CompareOrdinal($p, $q); if ($c -lt 0) { return -1 }; if ($c -gt 0) { return 1 } }
    }
    return 0
}
# $Ranges = 'introduced~fixed~last' or '=version', separated by ';'. Returns $null, or the fixed version ('' when none is known).
function Test-Affected([string]$Ver, [string]$Ranges) {
    $hit = $false; $fix = ''
    foreach ($r in $Ranges.Split(';')) {
        if (-not $r) { continue }
        if ($r[0] -eq '=') { if ((Compare-Ver $Ver $r.Substring(1)) -eq 0) { $hit = $true }; continue }
        $p = $r.Split('~')
        if ($p.Count -lt 3) { continue }
        if ($p[0] -and $p[0] -ne '0' -and (Compare-Ver $Ver $p[0]) -lt 0) { continue }
        if ($p[1] -and (Compare-Ver $Ver $p[1]) -ge 0) { continue }
        if ($p[2] -and (Compare-Ver $Ver $p[2]) -gt 0) { continue }
        $hit = $true
        if ($p[1] -and (-not $fix -or (Compare-Ver $p[1] $fix) -gt 0)) { $fix = $p[1] }
    }
    if ($hit) { return $fix }
    return $null
}

function Get-PackageKey([string]$Eco, [string]$Name) {
    $n = $Name.Trim().ToLowerInvariant()
    if ($Eco -eq 'PyPI') { $n = $n -replace '[-_.]+', '-' }
    if ($Eco -eq 'SwiftURL') { $n = ($n -replace '^[a-z]+://', '') -replace '\.git$', '' }
    return $n
}

# ---------------------------------------------------------------- reading project files
$script:Json = $null
function Read-Json([string]$File) {
    if (-not $script:Json) {
        Add-Type -AssemblyName System.Web.Extensions
        $script:Json = New-Object System.Web.Script.Serialization.JavaScriptSerializer
        $script:Json.MaxJsonLength = [int]::MaxValue; $script:Json.RecursionLimit = 1000
    }
    return $script:Json.DeserializeObject([IO.File]::ReadAllText($File))
}
function Add-Dep($List, [string]$Eco, [string]$Name, [string]$Ver, [string]$File, [bool]$Declared) {
    $Ver = $Ver.Trim().Trim('"', "'")
    if ($Ver.StartsWith('v') -and $Ver.Length -gt 1) { $Ver = $Ver.Substring(1) }
    $Name = $Name.Trim().Trim('"', "'")
    if (-not $Name -or $Ver -notmatch '^\d' -or $Ver.Length -gt 60 -or $Name.Length -gt 200) { return }
    [void]$List.Add(@{ eco = $Eco; name = $Name; key = (Get-PackageKey $Eco $Name); ver = $Ver; file = $File; declared = $Declared })
}
function Add-NpmTree($List, $Deps, [string]$Rel, [int]$Depth) {
    if (-not $Deps -or $Depth -gt 60) { return }
    foreach ($k in $Deps.Keys) {
        $d = $Deps[$k]
        if (-not ($d -is [System.Collections.IDictionary])) { continue }
        Add-Dep $List 'npm' $k ([string]$d['version']) $Rel $false
        if ($d['dependencies']) { Add-NpmTree $List $d['dependencies'] $Rel ($Depth + 1) }
    }
}
# Reads [[package]] blocks with name and version: poetry.lock, uv.lock, pdm.lock, Cargo.lock.
function Add-TomlPackages($List, [string]$Eco, [string[]]$Lines, [string]$Rel) {
    $name = $null; $ver = $null; $in = $false
    foreach ($l in $Lines + '[end]') {
        if ($l -match '^\s*\[') {
            if ($in -and $name -and $ver) { Add-Dep $List $Eco $name $ver $Rel $false }
            $in = ($l -match '^\s*\[\[package\]\]'); $name = $null; $ver = $null
            continue
        }
        if (-not $in) { continue }
        if ($l -match '^\s*name\s*=\s*"([^"]+)"') { $name = $Matches[1] }
        elseif ($l -match '^\s*version\s*=\s*"([^"]+)"') { $ver = $Matches[1] }
    }
}
function Read-Manifest($List, [string]$File, [string]$Rel, [hashtable]$DirHas) {
    $name = [IO.Path]::GetFileName($File)
    switch -Regex ($name) {
        '^(package-lock\.json|npm-shrinkwrap\.json)$' {
            $j = Read-Json $File
            if ($j['packages']) {
                foreach ($k in $j['packages'].Keys) {
                    if (-not $k) { continue }
                    $p = $j['packages'][$k]
                    if (-not ($p -is [System.Collections.IDictionary]) -or $p['link']) { continue }
                    $i = $k.LastIndexOf('node_modules/')
                    $n = if ($i -ge 0) { $k.Substring($i + 13) } else { $k }
                    Add-Dep $List 'npm' $n ([string]$p['version']) $Rel $false
                }
            } else { Add-NpmTree $List $j['dependencies'] $Rel 0 }
            return
        }
        '^yarn\.lock$' {
            $cur = $null
            foreach ($l in [IO.File]::ReadAllLines($File)) {
                if ($l -match '^"?(@?[^@"\s]+)@') { $cur = $Matches[1]; continue }
                if ($cur -and $l -match '^\s+version:?\s+"?([^"\s]+)"?') { Add-Dep $List 'npm' $cur $Matches[1] $Rel $false; $cur = $null }
            }
            return
        }
        '^pnpm-lock\.yaml$' {
            foreach ($l in [IO.File]::ReadAllLines($File)) {
                if ($l -match "^\s{2}'?/?((?:@[^/@'\s]+/)?[^/@'\s:(]+)@(\d[^:'(\s]*)") { Add-Dep $List 'npm' $Matches[1] $Matches[2] $Rel $false }
                elseif ($l -match "^\s{2}/((?:@[^/]+/)?[^/@\s]+)/(\d[^:_(\s]*)") { Add-Dep $List 'npm' $Matches[1] $Matches[2] $Rel $false }
            }
            return
        }
        '^package\.json$' {
            if ($DirHas['package-lock.json'] -or $DirHas['yarn.lock'] -or $DirHas['pnpm-lock.yaml'] -or $DirHas['npm-shrinkwrap.json']) { return }
            $j = Read-Json $File
            foreach ($sec in 'dependencies', 'devDependencies', 'optionalDependencies') {
                $d = $j[$sec]
                if (-not ($d -is [System.Collections.IDictionary])) { continue }
                foreach ($k in $d.Keys) { $v = ([string]$d[$k]) -replace '^[\^~>=<\sv]+', ''; if ($v -match '^(\d+(?:\.\d+)*(?:-[0-9A-Za-z.]+)?)') { Add-Dep $List 'npm' $k $Matches[1] $Rel $true } }
            }
            return
        }
        '^(requirements|constraints)[^\\/]*\.txt$' {
            foreach ($l in [IO.File]::ReadAllLines($File)) {
                if ($l -match '^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(===?|>=|~=)\s*([0-9][^\s;,#\\]*)') { Add-Dep $List 'PyPI' $Matches[1] $Matches[3] $Rel ($Matches[2] -notlike '==*') }
            }
            return
        }
        '^(poetry\.lock|uv\.lock|pdm\.lock)$' { Add-TomlPackages $List 'PyPI' ([IO.File]::ReadAllLines($File)) $Rel; return }
        '^Pipfile\.lock$' {
            $j = Read-Json $File
            foreach ($sec in 'default', 'develop') {
                $d = $j[$sec]
                if (-not ($d -is [System.Collections.IDictionary])) { continue }
                foreach ($k in $d.Keys) { if ($d[$k] -is [System.Collections.IDictionary]) { Add-Dep $List 'PyPI' $k (([string]$d[$k]['version']) -replace '^=+', '') $Rel $false } }
            }
            return
        }
        '^pyproject\.toml$' {
            if ($DirHas['poetry.lock'] -or $DirHas['uv.lock'] -or $DirHas['pdm.lock']) { return }
            $text = [IO.File]::ReadAllText($File)
            foreach ($m in [regex]::Matches($text, '"([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(==|>=|~=)\s*([0-9][^",;\s]*)')) { Add-Dep $List 'PyPI' $m.Groups[1].Value $m.Groups[3].Value $Rel ($m.Groups[2].Value -ne '==') }
            foreach ($m in [regex]::Matches($text, '(?m)^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*=\s*"[\^~>=]*\s*([0-9][^",\s]*)"')) { if ($m.Groups[1].Value -notin 'python', 'version', 'requires-python') { Add-Dep $List 'PyPI' $m.Groups[1].Value $m.Groups[2].Value $Rel $true } }
            return
        }
        '(\.(cs|vb|fs)proj|^Directory\.(Packages|Build)\.props)$' {
            $text = [IO.File]::ReadAllText($File)
            foreach ($m in [regex]::Matches($text, '<(?:PackageReference|PackageVersion)\s+[^>]*?(?:Include|Update)\s*=\s*"([^"]+)"[^>]*?\sVersion\s*=\s*"\[?([^",\]]+)')) { Add-Dep $List 'NuGet' $m.Groups[1].Value $m.Groups[2].Value $Rel $false }
            foreach ($m in [regex]::Matches($text, '<PackageReference\s+[^>]*?Include\s*=\s*"([^"]+)"[^>/]*>\s*<Version>\s*\[?([^<,\]]+)')) { Add-Dep $List 'NuGet' $m.Groups[1].Value $m.Groups[2].Value $Rel $false }
            return
        }
        '^packages\.config$' {
            foreach ($m in [regex]::Matches([IO.File]::ReadAllText($File), '<package\s+[^>]*?id\s*=\s*"([^"]+)"[^>]*?\sversion\s*=\s*"([^"]+)"')) { Add-Dep $List 'NuGet' $m.Groups[1].Value $m.Groups[2].Value $Rel $false }
            return
        }
        '^packages\.lock\.json$' {
            $j = Read-Json $File
            if ($j['dependencies'] -is [System.Collections.IDictionary]) {
                foreach ($tfm in $j['dependencies'].Keys) {
                    $d = $j['dependencies'][$tfm]
                    if (-not ($d -is [System.Collections.IDictionary])) { continue }
                    foreach ($k in $d.Keys) { if ($d[$k] -is [System.Collections.IDictionary]) { Add-Dep $List 'NuGet' $k ([string]$d[$k]['resolved']) $Rel $false } }
                }
            }
            return
        }
        '^pom\.xml$' {
            $text = [IO.File]::ReadAllText($File)
            $props = @{}
            $pm = [regex]::Match($text, '(?s)<properties>(.*?)</properties>')
            if ($pm.Success) { foreach ($m in [regex]::Matches($pm.Groups[1].Value, '<([A-Za-z0-9_.-]+)>\s*([^<\s]+)\s*</')) { $props[$m.Groups[1].Value] = $m.Groups[2].Value } }
            foreach ($m in [regex]::Matches($text, '(?s)<dependency>(.*?)</dependency>')) {
                $b = $m.Groups[1].Value
                $g = [regex]::Match($b, '<groupId>\s*([^<\s]+)'); $a = [regex]::Match($b, '<artifactId>\s*([^<\s]+)'); $v = [regex]::Match($b, '<version>\s*([^<\s]+)')
                if (-not ($g.Success -and $a.Success -and $v.Success)) { continue }
                $ver = $v.Groups[1].Value
                if ($ver -match '^\$\{([^}]+)\}$') { $ver = [string]$props[$Matches[1]] }
                if ($ver) { Add-Dep $List 'Maven' "$($g.Groups[1].Value):$($a.Groups[1].Value)" ($ver.Trim('[', ']', '(', ')')) $Rel $false }
            }
            return
        }
        '^build\.gradle(\.kts)?$' {
            foreach ($m in [regex]::Matches([IO.File]::ReadAllText($File), '[''"]([A-Za-z0-9_.-]+):([A-Za-z0-9_.-]+):([0-9][A-Za-z0-9_.+-]*)[''"]')) { Add-Dep $List 'Maven' "$($m.Groups[1].Value):$($m.Groups[2].Value)" $m.Groups[3].Value $Rel $false }
            return
        }
        '^gradle\.lockfile$' {
            foreach ($l in [IO.File]::ReadAllLines($File)) { if ($l -match '^([A-Za-z0-9_.-]+):([A-Za-z0-9_.-]+):([0-9][^=\s]*)=') { Add-Dep $List 'Maven' "$($Matches[1]):$($Matches[2])" $Matches[3] $Rel $false } }
            return
        }
        '^go\.mod$' {
            foreach ($l in [IO.File]::ReadAllLines($File)) {
                if ($l -match '^\s*go\s+(\d+\.\d+\.\d+)\s*$') { Add-Dep $List 'Go' 'stdlib' $Matches[1] $Rel $false; continue }
                if ($l -match '^\s*(module|replace|exclude|retract|toolchain|//)') { continue }
                if ($l -match '^\s*(?:require\s+)?(\S+\.\S+)\s+v(\d[^\s+]*)') { Add-Dep $List 'Go' $Matches[1] $Matches[2] $Rel $false }
            }
            return
        }
        '^Cargo\.lock$' { Add-TomlPackages $List 'crates.io' ([IO.File]::ReadAllLines($File)) $Rel; return }
        '^composer\.lock$' {
            $j = Read-Json $File
            foreach ($sec in 'packages', 'packages-dev') { foreach ($p in @($j[$sec])) { if ($p -is [System.Collections.IDictionary]) { Add-Dep $List 'Packagist' ([string]$p['name']) ([string]$p['version']) $Rel $false } } }
            return
        }
        '^Gemfile\.lock$' {
            foreach ($l in [IO.File]::ReadAllLines($File)) { if ($l -match '^    ([A-Za-z0-9_.-]+) \((\d[^)\s]*)\)\s*$') { Add-Dep $List 'RubyGems' $Matches[1] $Matches[2] $Rel $false } }
            return
        }
        '^pubspec\.lock$' {
            $cur = $null
            foreach ($l in [IO.File]::ReadAllLines($File)) {
                if ($l -match '^  ([A-Za-z0-9_]+):\s*$') { $cur = $Matches[1]; continue }
                if ($cur -and $l -match '^    version:\s*"?([^"\s]+)') { Add-Dep $List 'Pub' $cur $Matches[1] $Rel $false; $cur = $null }
            }
            return
        }
        '^mix\.lock$' {
            foreach ($m in [regex]::Matches([IO.File]::ReadAllText($File), '"[^"]+":\s*\{:hex,\s*:"?([A-Za-z0-9_]+)"?,\s*"([^"]+)"')) { Add-Dep $List 'Hex' $m.Groups[1].Value $m.Groups[2].Value $Rel $false }
            return
        }
        '^Package\.resolved$' {
            $j = Read-Json $File
            $pins = if ($j['pins']) { $j['pins'] } elseif ($j['object']) { $j['object']['pins'] } else { $null }
            foreach ($p in @($pins)) {
                if (-not ($p -is [System.Collections.IDictionary]) -or -not $p['state']) { continue }
                $u = if ($p['location']) { [string]$p['location'] } else { [string]$p['repositoryURL'] }
                if ($u) { Add-Dep $List 'SwiftURL' $u ([string]$p['state']['version']) $Rel $false }
            }
            return
        }
    }
}
function Read-Workflow($List, [string]$File, [string]$Rel) {
    foreach ($m in [regex]::Matches([IO.File]::ReadAllText($File), '(?m)^\s*-?\s*uses:\s*([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)(?:/[^@\s]*)?@v?(\d+\.\d+[^\s#]*)')) { Add-Dep $List 'GitHub Actions' $m.Groups[1].Value $m.Groups[2].Value $Rel $false }
}

# ---------------------------------------------------------------- passwords and keys left in the code
$SecretRules = @(
    @('Private key', '-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY'),
    @('AWS access key', '\bAKIA[0-9A-Z]{16}\b'),
    @('GitHub token', '\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})'),
    @('Anthropic API key', '\bsk-ant-[A-Za-z0-9_-]{32,}'),
    @('OpenAI API key', '\bsk-(?:proj-)?[A-Za-z0-9_-]{40,}'),
    @('Google API key', '\bAIza[0-9A-Za-z_-]{35}\b'),
    @('Slack token', '\bxox[baprs]-[A-Za-z0-9-]{20,}'),
    @('Stripe live key', '\b[sr]k_live_[A-Za-z0-9]{20,}'),
    @('Azure storage key', 'AccountKey=[A-Za-z0-9+/=]{40,}'),
    @('Connection string with a password', '(?i)(?:Server|Data Source|Host)\s*=[^;\r\n]+;.*\b(?:Password|Pwd)\s*=\s*(?!\s*[;''"<$%{*])[^;''"\s]{4,}'),
    @('Password or key written in the code', '(?i)\b(?:api[_-]?key|apikey|secret|client[_-]?secret|access[_-]?token|auth[_-]?token|passwd|password)\b["'']?\s*[:=]\s*["'']([A-Za-z0-9+/_\-]{16,})["'']')
)
$SecretExt = @{}
foreach ($e in '.env', '.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.py', '.cs', '.vb', '.java', '.kt', '.go', '.rb', '.php', '.rs', '.swift', '.json', '.yml', '.yaml', '.xml', '.config', '.ini', '.toml', '.ps1', '.psm1', '.sh', '.bat', '.cmd', '.cfg', '.conf', '.properties', '.tf', '.tfvars', '.sql', '.ipynb', '.html', '.vue', '.svelte', '.txt', '.pem', '.key') { $SecretExt[$e] = 1 }
$SecretPlaceholder = '(?i)(example|sample|placeholder|changeme|your[_-]?|xxxx|dummy|fake|test|todo|\*\*\*\*|0000000|1234567)'
function Find-Secrets([string]$File, [string]$Rel, $List) {
    $n = 0
    foreach ($l in [IO.File]::ReadLines($File)) {
        $n++
        if ($l.Length -lt 12 -or $l.Length -gt 2000) { continue }
        foreach ($r in $SecretRules) {
            $m = [regex]::Match($l, $r[1])
            if (-not $m.Success) { continue }
            if ($r[0] -like 'Password or key*' -or $r[0] -like 'Connection string*') { if ($l -match $SecretPlaceholder -or $l -match 'process\.env|os\.environ|getenv|\$\{|%\w+%') { continue } }
            # The value is never saved. Only the kind, the file and the line.
            [void]$List.Add(@{ t = 'secret'; eco = ''; pkg = $r[0]; ver = ''; id = ''; cve = ''; sev = 'Secret'; kev = 0; fix = ''; file = $Rel; sum = $r[0]; line = $n })
            break
        }
        if ($List.Count -ge 50) { return }
    }
}

# ---------------------------------------------------------------- finding projects
function Test-ProjectDir([string]$Dir) {
    if (Test-Path -LiteralPath (Join-Path $Dir '.git')) { return $true }
    try { foreach ($f in [IO.Directory]::EnumerateFiles($Dir)) { if (Test-Manifest ([IO.Path]::GetFileName($f))) { return $true } } } catch { }
    return $false
}
function Find-Projects([string]$Root, [int]$MaxDepth, [bool]$TopLevel) {
    $found = New-Object System.Collections.ArrayList
    $queue = New-Object System.Collections.Queue
    $queue.Enqueue(@($Root, 0))
    while ($queue.Count -and $found.Count -lt 2000) {
        $cur = $queue.Dequeue(); $dir = $cur[0]; $depth = $cur[1]
        if ($depth -gt 0 -or -not $TopLevel) { if (Test-ProjectDir $dir) { [void]$found.Add($dir); continue } }
        if ($depth -ge $MaxDepth) { continue }
        try {
            foreach ($sub in [IO.Directory]::EnumerateDirectories($dir)) {
                $n = [IO.Path]::GetFileName($sub)
                if ($SkipDirs.ContainsKey($n) -or $SkipRoots.ContainsKey($n) -or $n.StartsWith('.') -or $n.StartsWith('$')) { continue }
                try { if (([IO.File]::GetAttributes($sub) -band [IO.FileAttributes]::ReparsePoint)) { continue } } catch { continue }
                $queue.Enqueue(@($sub, ($depth + 1)))
            }
        } catch { }
    }
    return , $found
}

# Every place this project is pushed to. Call it as @(Get-GitRemotes $dir).
function Get-GitRemotes([string]$Dir) {
    $found = New-Object System.Collections.ArrayList
    $cfg = Join-Path (Join-Path $Dir '.git') 'config'
    if (-not (Test-Path -LiteralPath $cfg)) { return $found }
    try {
        foreach ($l in [IO.File]::ReadAllLines($cfg)) {
            if ($l -match '^\s*(?:push)?url\s*=\s*(\S+)') {
                # Keep the host and the path. A user name or token in the address is dropped.
                $u = $Matches[1] -replace '^[a-z+]+://', '' -replace '^[^@/]+@', '' -replace '\.git$', ''
                $u = $u -replace ':', '/'
                if ($u -and $found -notcontains $u -and $found.Count -lt 5) { [void]$found.Add($u) }
            }
        }
    } catch { }
    return $found
}

# The list of libraries as a CycloneDX file (SBOM).
$PurlType = @{ 'npm' = 'npm'; 'PyPI' = 'pypi'; 'NuGet' = 'nuget'; 'Maven' = 'maven'; 'Go' = 'golang'; 'crates.io' = 'cargo'; 'Packagist' = 'composer'; 'RubyGems' = 'gem'; 'Pub' = 'pub'; 'Hex' = 'hex'; 'GitHub Actions' = 'githubactions'; 'SwiftURL' = 'swift' }
function Get-Purl([string]$Eco, [string]$Name, [string]$Ver) {
    $t = $PurlType[$Eco]
    if (-not $t) { return '' }
    $n = $Name
    if ($Eco -eq 'Maven') { $n = $n -replace ':', '/' }
    elseif ($Eco -eq 'PyPI') { $n = Get-PackageKey $Eco $n }
    elseif ($Eco -eq 'SwiftURL') { $n = $n -replace '^[a-z]+://', '' -replace '\.git$', '' }
    $n = (@($n -split '/') | ForEach-Object { [Uri]::EscapeDataString($_) }) -join '/'
    return "pkg:$t/$n@$([Uri]::EscapeDataString($Ver))"
}
function Write-Sbom([string]$Folder, [string]$Name, $Deps, [string]$When, [hashtable]$Used) {
    if (-not (Test-Path -LiteralPath $Folder)) { New-Item -ItemType Directory -Path $Folder -Force | Out-Null }
    $comps = New-Object System.Collections.ArrayList
    foreach ($d in $Deps) {
        $c = [ordered]@{ type = 'library'; name = $d.name; version = $d.ver }
        $u = Get-Purl $d.eco $d.name $d.ver
        if ($u) { $c['purl'] = $u }
        [void]$comps.Add($c)
    }
    $doc = [ordered]@{ bomFormat = 'CycloneDX'; specVersion = '1.5'; version = 1
        metadata = [ordered]@{ timestamp = $When; tools = @([ordered]@{ name = 'Bworld Secure code scan'; version = $ScanVersion }); component = [ordered]@{ type = 'application'; name = $Name } }
        components = $comps.ToArray() }
    $base = ($Name -replace '[^A-Za-z0-9._-]', '_'); $file = $base; $n = 1
    while ($Used.ContainsKey($file.ToLowerInvariant())) { $n++; $file = "$base-$n" }
    $Used[$file.ToLowerInvariant()] = 1
    [IO.File]::WriteAllText((Join-Path $Folder "$file.cdx.json"), ($doc | ConvertTo-Json -Depth 6), (New-Object Text.UTF8Encoding($false)))
}

function Scan-Project([string]$Dir) {
    $deps = New-Object System.Collections.ArrayList
    $secrets = New-Object System.Collections.ArrayList
    $stack = New-Object System.Collections.Stack
    $stack.Push(@($Dir, 0))
    $files = 0; $secretFiles = 0
    while ($stack.Count) {
        $cur = $stack.Pop(); $d = $cur[0]; $depth = $cur[1]
        $names = @{}; $list = @()
        try { $list = @([IO.Directory]::EnumerateFiles($d)) } catch { continue }
        foreach ($f in $list) { $names[[IO.Path]::GetFileName($f)] = 1 }
        $isWorkflow = $d.Replace('/', '\').EndsWith('\.github\workflows')
        foreach ($f in $list) {
            $files++
            $n = [IO.Path]::GetFileName($f)
            $rel = $f.Substring($Dir.Length).TrimStart('\')
            try {
                $len = (New-Object IO.FileInfo($f)).Length
                if ((Test-Manifest $n) -and $len -le 60MB) { Read-Manifest $deps $f $rel $names }
                elseif ($isWorkflow -and $n -match '\.ya?ml$' -and $len -le 1MB) { Read-Workflow $deps $f $rel }
                if (-not $NoSecrets -and $secrets.Count -lt 50 -and $secretFiles -lt 5000 -and $len -gt 0 -and $len -le 512KB -and $n -notmatch '(\.lock|-lock\.json|\.min\.js|\.map)$') {
                    $ext = [IO.Path]::GetExtension($n).ToLowerInvariant()
                    if ($SecretExt.ContainsKey($ext) -or $n -like '.env*') { $secretFiles++; Find-Secrets $f $rel $secrets }
                }
            } catch { }
        }
        if ($depth -ge 10) { continue }
        try {
            foreach ($sub in [IO.Directory]::EnumerateDirectories($d)) {
                $n = [IO.Path]::GetFileName($sub)
                if ($SkipDirs.ContainsKey($n)) { continue }
                if ($n.StartsWith('.') -and $n -ne '.github') { continue }
                try { if (([IO.File]::GetAttributes($sub) -band [IO.FileAttributes]::ReparsePoint)) { continue } } catch { continue }
                $stack.Push(@($sub, ($depth + 1)))
            }
        } catch { }
    }
    # One entry per package and version.
    $seen = @{}; $uniq = New-Object System.Collections.ArrayList
    foreach ($x in $deps) { $k = "$($x.eco)|$($x.key)|$($x.ver)"; if (-not $seen.ContainsKey($k)) { $seen[$k] = 1; [void]$uniq.Add($x) } }
    return @{ deps = $uniq; secrets = $secrets; files = $files }
}

# ---------------------------------------------------------------- the advisory pack
function Get-EcoFile([string]$Eco) { return (($Eco.ToLowerInvariant() -replace '[^a-z0-9]+', '-').Trim('-')) }
# Reads only the lines of the packages that the projects use.
function Read-Pack([string]$Eco, [hashtable]$Wanted) {
    $rows = @{}
    $file = Join-Path $Pack ((Get-EcoFile $Eco) + '.tsv')
    if (-not (Test-Path -LiteralPath $file)) { return $null }
    $sr = New-Object IO.StreamReader($file, [Text.Encoding]::UTF8)
    try {
        while ($null -ne ($l = $sr.ReadLine())) {
            $i = $l.IndexOf("`t")
            if ($i -lt 1) { continue }
            $k = $l.Substring(0, $i)
            if (-not $Wanted.ContainsKey($k)) { continue }
            if (-not $rows.ContainsKey($k)) { $rows[$k] = New-Object System.Collections.ArrayList }
            [void]$rows[$k].Add($l.Split("`t"))
        }
    } finally { $sr.Close() }
    return $rows
}

function ConvertTo-HtmlText([string]$S) { return [System.Net.WebUtility]::HtmlEncode($S) }

# ---------------------------------------------------------------- main
$say = { param($t) if (-not $Quiet) { Write-Host $t } }
$packIndex = Join-Path $Pack 'index.json'
if (-not (Test-Path -LiteralPath $packIndex)) {
    Write-Host "The advisory files were not found in $Pack. Ask your administrator for the full Bworld Secure code scan kit."
    if ($PassThru) { throw "The advisory files were not found in $Pack." }
    exit 3
}
$packMade = ''
try { $packMade = [string](Read-Json $packIndex)['made'] } catch { }

$targets = New-Object System.Collections.ArrayList
if ($Discover) {
    & $say 'Looking for projects on this computer...'
    foreach ($drv in [IO.DriveInfo]::GetDrives()) {
        if ($drv.DriveType -ne 'Fixed' -or -not $drv.IsReady) { continue }
        foreach ($p in (Find-Projects $drv.RootDirectory.FullName 7 $true)) { [void]$targets.Add($p) }
    }
} else {
    if (-not $Path -and -not $Quiet) {
        Add-Type -AssemblyName System.Windows.Forms
        $dlg = New-Object System.Windows.Forms.FolderBrowserDialog
        $dlg.Description = 'Pick your project folder, or a folder that holds several projects.'
        $dlg.ShowNewFolderButton = $false
        if ($dlg.ShowDialog() -ne 'OK') { Write-Host 'No folder picked.'; exit 0 }
        $Path = @($dlg.SelectedPath)
    }
    foreach ($p in @($Path)) {
        if (-not $p) { continue }
        if (-not (Test-Path -LiteralPath $p -PathType Container)) { Write-Host "Folder not found: $p"; continue }
        $full = (Resolve-Path -LiteralPath $p).ProviderPath.TrimEnd('\')
        if (Test-ProjectDir $full) { [void]$targets.Add($full) }
        else { $sub = Find-Projects $full 6 $true; if ($sub.Count) { foreach ($s in $sub) { [void]$targets.Add($s) } } else { [void]$targets.Add($full) } }
    }
}
if (-not $targets.Count) { Write-Host 'No project folder to scan.'; if ($PassThru) { return $null }; exit 0 }

$now = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
$scans = New-Object System.Collections.ArrayList
$wanted = @{}
foreach ($t in $targets) {
    & $say "Reading $t"
    $s = Scan-Project $t
    foreach ($d in $s.deps) { if (-not $wanted.ContainsKey($d.eco)) { $wanted[$d.eco] = @{} }; $wanted[$d.eco][$d.key] = 1 }
    [void]$scans.Add(@{ dir = $t; scan = $s })
}
$advisories = @{}; $missing = @()
foreach ($eco in $wanted.Keys) { $r = Read-Pack $eco $wanted[$eco]; if ($null -eq $r) { $missing += $eco } else { $advisories[$eco] = $r } }

$projects = New-Object System.Collections.ArrayList
$sbomUsed = @{}; $sbomCount = 0
foreach ($x in $scans) {
    $findings = New-Object System.Collections.ArrayList
    $ecos = @{}
    foreach ($d in $x.scan.deps) {
        $ecos[$d.eco] = 1
        if (-not $advisories.ContainsKey($d.eco) -or -not $advisories[$d.eco].ContainsKey($d.key)) { continue }
        foreach ($row in $advisories[$d.eco][$d.key]) {
            if ($row.Count -lt 7) { continue }
            $fix = Test-Affected $d.ver $row[5]
            if ($null -eq $fix) { continue }
            $mal = ($row[3] -eq 'Malware')
            [void]$findings.Add(@{ t = $(if ($mal) { 'malware' } else { 'vuln' }); eco = $d.eco; pkg = $d.name; ver = $d.ver; id = $row[1]; cve = $row[2]; sev = $row[3]; kev = [int]$row[4]; fix = $fix; file = $d.file
                sum = $(if ($d.declared) { $row[6] + ' (version taken from the project file; the installed one can differ)' } else { $row[6] }); line = 0 })
        }
    }
    foreach ($s in $x.scan.secrets) { [void]$findings.Add($s) }
    $pname = [IO.Path]::GetFileName($x.dir)
    if ($pname -in 'src', 'app', 'api', 'web', 'server', 'client', 'backend', 'frontend', 'source') { $up = [IO.Path]::GetFileName([IO.Path]::GetDirectoryName($x.dir)); if ($up) { $pname = "$up\$pname" } }
    $remotes = @(Get-GitRemotes $x.dir)
    # Every library and its version, so a library can be looked up later across all projects.
    $libs = New-Object System.Collections.ArrayList
    foreach ($d in $x.scan.deps) { if ($libs.Count -ge 5000) { break }; if (-not $d.name.Contains('|')) { [void]$libs.Add("$($d.eco)|$($d.name)|$($d.ver)") } }
    [void]$projects.Add(@{ path = $x.dir; name = $pname; remote = $(if ($remotes.Count) { $remotes[0] } else { '' }); remotes = $remotes; git = (Test-Path -LiteralPath (Join-Path $x.dir '.git')); deps = $x.scan.deps.Count
        ecos = @($ecos.Keys | Sort-Object); at = $now; findings = $findings.ToArray(); libs = $libs.ToArray() })
    if ($Sbom) { try { Write-Sbom $Sbom $pname $x.scan.deps $now $sbomUsed; $sbomCount++ } catch { & $say "The library list of $pname was not saved in $Sbom : $($_.Exception.Message)" } }
}
$user = try { [Security.Principal.WindowsIdentity]::GetCurrent().Name } catch { $env:USERNAME }
$result = @{ v = 1; scanner = $ScanVersion; computer = $env:COMPUTERNAME; user = $user; at = $now; pack = $packMade; projects = $projects.ToArray() }

# Counts for the summary.
$sevOrder = @{ Malware = 0; Critical = 1; High = 2; Medium = 3; Low = 4; Unknown = 5; Secret = 6 }
$nVuln = 0; $nKev = 0; $nMal = 0; $nSec = 0
foreach ($p in $projects) { foreach ($f in $p.findings) { if ($f.t -eq 'vuln') { $nVuln++; if ($f.kev) { $nKev++ } } elseif ($f.t -eq 'malware') { $nMal++ } else { $nSec++ } } }

# The report: one page you can open in a browser.
if (-not $Report) { $Report = Join-Path ([IO.Path]::GetTempPath()) 'Bworld-Secure-code-scan.html' }
if (-not $PassThru -or $PSBoundParameters.ContainsKey('Report')) {
    $sb = New-Object Text.StringBuilder
    [void]$sb.Append('<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>Code scan</title><style>body{font-family:Segoe UI,Arial,sans-serif;color:#191919;margin:24px;max-width:1200px;line-height:1.5}h1{margin:0 0 4px}h2{margin:28px 0 6px}table{border-collapse:collapse;width:100%;font-size:13px}th,td{text-align:left;padding:6px 10px;border-bottom:1px solid #ddd;vertical-align:top}th{color:#5c5c5c}.muted{color:#5c5c5c}.tiles{display:flex;gap:12px;flex-wrap:wrap;margin:14px 0}.tile{border:1px solid #ccc;border-radius:6px;padding:10px 14px;min-width:150px}.tile b{display:block;font-size:24px}.bad{color:#b42318;font-weight:600}.ok{color:#067647;font-weight:600}textarea{width:100%;height:150px;font-family:Consolas,monospace;font-size:12.5px}code{font-family:Consolas,monospace}</style></head><body>')
    [void]$sb.Append("<h1>Code scan</h1><div class=""muted"">$(ConvertTo-HtmlText $env:COMPUTERNAME) &middot; $(ConvertTo-HtmlText ((Get-Date).ToString('yyyy-MM-dd HH:mm'))) &middot; advisory files from $(ConvertTo-HtmlText $(if ($packMade.Length -ge 10) { $packMade.Substring(0, 10) } else { 'an unknown date' }))</div>")
    [void]$sb.Append("<div class=""tiles""><div class=""tile""><b>$($projects.Count)</b>projects</div><div class=""tile""><b>$nVuln</b>vulnerabilities in libraries</div><div class=""tile""><b>$nKev</b>of them known exploited</div><div class=""tile""><b>$nMal</b>malicious packages</div><div class=""tile""><b>$nSec</b>passwords or keys in the code</div></div>")
    if ($missing.Count) { [void]$sb.Append("<p class=""bad"">No advisory file for: $(ConvertTo-HtmlText ($missing -join ', ')). Those libraries were not checked.</p>") }
    foreach ($p in $projects) {
        [void]$sb.Append("<h2>$(ConvertTo-HtmlText $p.name)</h2><div class=""muted"">$(ConvertTo-HtmlText $p.path) &middot; $($p.deps) libraries$(if ($p.ecos.Count) { ' (' + (ConvertTo-HtmlText ($p.ecos -join ', ')) + ')' })</div>")
        if (-not $p.findings.Count) { [void]$sb.Append($(if ($p.deps) { '<p class="ok">Nothing found.</p>' } else { '<p class="muted">No library list was found in this folder, so there was nothing to check.</p>' })); continue }
        [void]$sb.Append('<table><tr><th>Severity</th><th>What</th><th>You have</th><th>What to do</th><th>Where</th></tr>')
        $updates = @{}; $removes = @{}; $moves = @{}
        foreach ($f in ($p.findings | Sort-Object { $sevOrder[$_.sev] }, { - $_.kev }, { $_.pkg })) {
            if ($f.t -eq 'secret') { $what = ConvertTo-HtmlText $f.sum; $do = 'Take it out of the code, and change that password or key. Keep it in a secret store or an environment variable.'; $have = ''; $where = "$(ConvertTo-HtmlText $f.file) line $($f.line)"; $moves["$($f.file) line $($f.line): $($f.sum)"] = 1 }
            elseif ($f.t -eq 'malware') { $what = "<b>$(ConvertTo-HtmlText $f.pkg)</b> is a known malicious package ($(ConvertTo-HtmlText $f.id))"; $do = 'Remove it now. Tell your security team, and change every password and key this computer used.'; $have = ConvertTo-HtmlText $f.ver; $where = ConvertTo-HtmlText $f.file; $removes["$($f.pkg) ($($f.eco))"] = 1 }
            else {
                $what = "<b>$(ConvertTo-HtmlText $f.pkg)</b>: $(ConvertTo-HtmlText $f.sum) <span class=""muted"">$(ConvertTo-HtmlText $(if ($f.cve) { $f.cve } else { $f.id }))</span>$(if ($f.kev) { ' <span class="bad">Known exploited</span>' })"
                $do = if ($f.fix) { "Update to <code>$(ConvertTo-HtmlText $f.fix)</code> or later" } else { 'No fixed version is listed. Look for another library.' }
                $have = ConvertTo-HtmlText $f.ver; $where = ConvertTo-HtmlText $f.file
                if ($f.fix) { $k = "$($f.pkg) ($($f.eco))"; if (-not $updates.ContainsKey($k) -or (Compare-Ver $f.fix $updates[$k]) -gt 0) { $updates[$k] = $f.fix } }
            }
            [void]$sb.Append("<tr><td class=""$(if ($f.sev -in 'Malware', 'Critical', 'Secret') { 'bad' })"">$(ConvertTo-HtmlText $f.sev)</td><td>$what</td><td>$have</td><td>$do</td><td>$where</td></tr>")
        }
        [void]$sb.Append('</table>')
        # A ready request for an AI coding assistant.
        $ask = New-Object System.Collections.ArrayList
        [void]$ask.Add("Fix these security problems in the project $($p.name). Change only what is needed, then run the tests and tell me what changed.")
        if ($removes.Count) { [void]$ask.Add(''); [void]$ask.Add('Remove these malicious packages and every use of them:'); foreach ($k in ($removes.Keys | Sort-Object)) { [void]$ask.Add("- $k") } }
        if ($updates.Count) { [void]$ask.Add(''); [void]$ask.Add('Update these libraries to at least the version shown, and update the lock file:'); foreach ($k in ($updates.Keys | Sort-Object)) { [void]$ask.Add("- $k to $($updates[$k]) or later") } }
        if ($moves.Count) { [void]$ask.Add(''); [void]$ask.Add('Move these passwords and keys out of the code into environment variables. Do not print their values:'); foreach ($k in ($moves.Keys | Sort-Object)) { [void]$ask.Add("- $k") } }
        [void]$sb.Append("<p><b>Ask your AI coding assistant to fix it.</b> Copy this text into it:</p><textarea readonly>$(ConvertTo-HtmlText ($ask -join "`r`n"))</textarea>")
    }
    [void]$sb.Append('<p class="muted">This scan reads the list of libraries in each project. It does not read your own code for mistakes, and it cannot tell whether your code uses the weak part of a library.</p></body></html>')
    try { [IO.File]::WriteAllText($Report, $sb.ToString(), (New-Object Text.UTF8Encoding($true))) } catch { $Report = '' }
}

# The result file: one per computer and user. Projects scanned before stay in it.
if (-not $NoSave) {
    try {
        if (-not (Test-Path -LiteralPath $Out)) { New-Item -ItemType Directory -Path $Out -Force | Out-Null }
        $file = Join-Path $Out ((("$($env:COMPUTERNAME)__$user") -replace '[^A-Za-z0-9._-]', '_') + '.json')
        $keep = New-Object System.Collections.ArrayList
        $mine = @{}; foreach ($p in $projects) { $mine[$p.path.ToLowerInvariant()] = 1 }
        if (Test-Path -LiteralPath $file) {
            try {
                $cut = (Get-Date).ToUniversalTime().AddDays(-90).ToString('yyyy-MM-ddTHH:mm:ssZ')
                foreach ($p in @((Read-Json $file)['projects'])) {
                    if (-not ($p -is [System.Collections.IDictionary]) -or $mine.ContainsKey(([string]$p['path']).ToLowerInvariant())) { continue }
                    # A full search of the computer replaces the list. A scan of picked folders adds to it.
                    if ($Discover -or [string]$p['at'] -lt $cut -or -not (Test-Path -LiteralPath ([string]$p['path']))) { continue }
                    [void]$keep.Add($p)
                }
            } catch { }
        }
        $save = @{ v = 1; scanner = $ScanVersion; computer = $env:COMPUTERNAME; user = $user; at = $now; pack = $packMade; projects = @($projects.ToArray()) + @($keep.ToArray()) }
        [IO.File]::WriteAllText($file, ($save | ConvertTo-Json -Depth 8 -Compress), (New-Object Text.UTF8Encoding($false)))
    } catch { & $say "The result file was not saved in $Out : $($_.Exception.Message)" }
}

if (-not $Quiet) {
    Write-Host ''
    Write-Host "$($projects.Count) projects scanned."
    Write-Host "  Vulnerabilities in libraries:  $nVuln ($nKev known exploited)"
    Write-Host "  Malicious packages:            $nMal"
    Write-Host "  Passwords or keys in the code: $nSec"
    if ($missing.Count) { Write-Host "  Not checked, no advisory file: $($missing -join ', ')" }
    if ($Sbom) { Write-Host "  Library lists (CycloneDX):     $sbomCount files in $Sbom" }
    if ($packMade -and $packMade -lt (Get-Date).ToUniversalTime().AddDays(-7).ToString('yyyy-MM-ddTHH:mm:ssZ')) { Write-Host '  The advisory files are more than 7 days old. Ask your administrator for a newer kit.' }
    if ($Report -and -not $PassThru) { Write-Host "  Report: $Report"; try { Start-Process $Report } catch { } }
}
if ($PassThru) { return $result }
if ($nVuln + $nMal + $nSec) { exit 1 }
exit 0
