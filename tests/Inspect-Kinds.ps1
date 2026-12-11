# Counts groups by kind and devices by source in data\latest.js.
. (Join-Path (Split-Path -Parent $PSScriptRoot) 'lib\Common.ps1')
$raw = [IO.File]::ReadAllText((Join-Path $script:VdData 'latest.js'))
$d = ConvertFrom-VdJson ($raw.Substring($raw.IndexOf('=') + 1).Trim().TrimEnd(';'))
$d['groups'] | Group-Object { $_['k'] } | ForEach-Object { 'groups {0,-4} {1}' -f $_.Name, $_.Count }
$d['devices'] | Group-Object { ($_['src'] -join '+') } | ForEach-Object { 'devices {0,-22} {1}' -f $_.Name, $_.Count }
$d['groups'] | Where-Object { $_['k'] -eq 'dfd' } | Select-Object -First 8 | ForEach-Object { 'dfd {0} {1} c={2}' -f $_['l'], $_['v'], @($_['c']).Count }
'products: ' + ((@($d['groups'] | ForEach-Object { $_['prod'] }) | Sort-Object -Unique) -join ' | ')
'collections: ' + ($d['meta']['collections'] -join ' | ')
$d['meta']['sources'] | ForEach-Object { 'source {0} ok={1} devices={2}' -f $_['name'], $_['ok'], $_['devices'] }
