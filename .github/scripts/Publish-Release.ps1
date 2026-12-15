<#
.SYNOPSIS
  Makes the GitHub release for a tag. Run by .github\workflows\release.yml.
  The tag must match the version number in lib\Common.ps1. The notes come from CHANGELOG.md.
#>
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$tag = [string]$env:RELEASE_TAG
if ($tag -notmatch '^v\d+(\.\d+){1,3}$') { throw "The tag '$tag' does not look like v1.2.3." }

$common = [IO.File]::ReadAllText((Join-Path $root 'lib\Common.ps1'))
$m = [regex]::Match($common, '\$script:VdVersion\s*=\s*''([^'']+)''')
if (-not $m.Success) { throw 'lib\Common.ps1 has no version number.' }
$ver = $m.Groups[1].Value
if ($tag -ne "v$ver") { throw "The tag is $tag, but the code says version $ver. They must match." }

# The section of CHANGELOG.md for this version.
$notes = New-Object System.Collections.ArrayList
$on = $false
foreach ($line in ([IO.File]::ReadAllText((Join-Path $root 'CHANGELOG.md')) -split '\r?\n')) {
    if ($line -match '^##\s+v?(\d+(\.\d+)+)') { $on = ($Matches[1] -eq $ver); continue }
    if ($on) { [void]$notes.Add($line) }
}
$text = ($notes -join "`n").Trim()
if (-not $text) { throw "CHANGELOG.md has no notes for version $ver." }
$file = Join-Path $env:RUNNER_TEMP 'release-notes.md'
[IO.File]::WriteAllText($file, $text + "`n", (New-Object Text.UTF8Encoding($false)))

# gh writes "release not found" to the error stream. Windows PowerShell 5.1 would stop on that, so cmd runs it.
$ErrorActionPreference = 'Continue'
cmd /c "gh release view $tag >nul 2>nul"
if ($LASTEXITCODE -eq 0) { Write-Host "Release $tag is already published."; exit 0 }
cmd /c "gh release create $tag --title `"Bworld Secure $ver`" --notes-file `"$file`" --verify-tag 2>&1"
if ($LASTEXITCODE -ne 0) { Write-Host "gh could not make release $tag."; exit 1 }
Write-Host "Published release $tag."
