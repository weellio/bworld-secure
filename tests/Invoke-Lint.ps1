<#
.SYNOPSIS
  Runs PSScriptAnalyzer on every script. Errors fail the check. Warnings are listed and do not fail it.
  GitHub runs this on every push. It installs PSScriptAnalyzer for the current user when it is missing.
.EXAMPLE
  powershell -NoProfile -ExecutionPolicy Bypass -File tests\Invoke-Lint.ps1
#>
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
if (-not (Get-Module -ListAvailable -Name PSScriptAnalyzer)) {
    Write-Host 'Installing PSScriptAnalyzer for this user...'
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    if (-not (Get-PackageProvider -ListAvailable -Name NuGet -ErrorAction SilentlyContinue)) { Install-PackageProvider -Name NuGet -Scope CurrentUser -Force | Out-Null }
    Install-Module -Name PSScriptAnalyzer -Scope CurrentUser -Force -SkipPublisherCheck
}
Import-Module PSScriptAnalyzer

# Rules that do not fit this tool, with the reason for each.
$skipRules = @(
    'PSAvoidUsingConvertToSecureStringWithPlainText'   # The task password and SMTP password arrive as text from the page and are used once.
    'PSAvoidUsingWriteHost'                            # The test scripts and the console window print for a person to read.
    'PSUseShouldProcessForStateChangingFunctions'      # Functions are internal. Nothing here is a public cmdlet.
    'PSUseSingularNouns'
    'PSAvoidGlobalVars'
    'PSUseDeclaredVarsMoreThanAssignments'             # Many false alarms with dot-sourced files and script blocks.
    'PSReviewUnusedParameter'
    'PSUseBOMForUnicodeEncodedFile'                    # Files are plain ASCII with no byte order mark, on purpose.
)
$files = @(Get-ChildItem -LiteralPath $root -Recurse -File -Filter '*.ps1' | Where-Object { $_.FullName -notmatch '\\(data|\.git)\\' })
$all = New-Object System.Collections.ArrayList
foreach ($f in $files) {
    foreach ($r in @(Invoke-ScriptAnalyzer -Path $f.FullName -ExcludeRule $skipRules)) { [void]$all.Add($r) }
}
$errs = @($all | Where-Object { $_.Severity -in 'Error', 'ParseError' })
$warns = @($all | Where-Object { $_.Severity -eq 'Warning' })
Write-Host "Checked $($files.Count) scripts: $($errs.Count) errors, $($warns.Count) warnings."
foreach ($g in ($warns | Group-Object RuleName | Sort-Object Count -Descending)) { Write-Host ("  warning  {0,4}  {1}" -f $g.Count, $g.Name) }
foreach ($e in $errs) { Write-Host ("  FAIL  {0} line {1}: {2} ({3})" -f $e.ScriptName, $e.Line, $e.Message, $e.RuleName) -ForegroundColor Red }
if ($errs.Count) { exit 1 }
exit 0
