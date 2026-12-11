# Prints a summary of data\latest.js: each group, its CVE counts and how many devices use it.
. (Join-Path (Split-Path -Parent $PSScriptRoot) 'lib\Common.ps1')
$raw = [IO.File]::ReadAllText((Join-Path $script:VdData 'latest.js'))
$json = $raw.Substring($raw.IndexOf('=') + 1).Trim().TrimEnd(';')
$d = ConvertFrom-VdJson $json
Write-Host ("latest.js size: {0:N1} MB" -f ($raw.Length / 1MB))
$use = @{}
foreach ($dev in $d['devices']) { foreach ($g in $dev['g']) { $use[[int]$g] = 1 + [int]$use[[int]$g] } }
$i = 0
foreach ($g in $d['groups']) {
    $kevN = @($g['c'] | Where-Object { $d['vulns'][$_]['kev'] }).Count
    $kevIds = (@($g['c'] | Where-Object { $d['vulns'][$_]['kev'] }) | Select-Object -First 4) -join ' '
    '{0,3} {1,-4} {2,-45} {3,-22} st={4,-11} dev={5,3} c={6,4} p={7,3} kev={8,3} {9}' -f $i, $g['k'], ([string]$g['l']).Substring(0, [Math]::Min(45, ([string]$g['l']).Length)), $g['v'], $g['st'], $use[$i], @($g['c']).Count, @($g['p']).Count, $kevN, $kevIds
    $i++
}
$d['meta']['summary'] | Format-Table | Out-String | Write-Host
