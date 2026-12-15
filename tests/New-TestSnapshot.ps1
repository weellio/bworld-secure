<#
.SYNOPSIS
  Writes a read-only copy of the page to a test folder. Used by tests\Browser-Tests.py.
  Demo results are allowed here, because the folder is a test folder.
.EXAMPLE
  powershell -NoProfile -ExecutionPolicy Bypass -File tests\New-TestSnapshot.ps1 -Path C:\Temp\copy-test
#>
param([Parameter(Mandatory)][string]$Path)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'lib\Common.ps1')
. (Join-Path $root 'lib\Snapshot.ps1')
$cfg = Get-VdDefaultConfig
$cfg.Snapshot.Enabled = $true
$cfg.Snapshot.Path = $Path
$stateFile = Join-Path $script:VdData 'snapshot-state.json'
$before = if (Test-Path -LiteralPath $stateFile) { [IO.File]::ReadAllText($stateFile) } else { $null }
try { Publish-VdSnapshot -Cfg $cfg -AllowDemo }
finally {
    # A test must not change what Settings shows about the real copy.
    if ($null -ne $before) { [IO.File]::WriteAllText($stateFile, $before, (New-Object Text.UTF8Encoding($false))) }
    elseif (Test-Path -LiteralPath $stateFile) { Remove-Item -LiteralPath $stateFile -Force }
}
