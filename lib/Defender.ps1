# Microsoft Defender for Endpoint / Defender Vulnerability Management (read-only).
# App permissions (WindowsDefenderATP API, admin consent): Machine.Read.All, Vulnerability.Read.All, Software.Read.All

function ConvertTo-VdDefenderPlatform([string]$P) {
    switch -Regex ($P) {
        '^Windows' { return 'Windows' }
        '^iOS' { return 'iOS' }
        '^iPadOS' { return 'iPadOS' }
        '^mac' { return 'macOS' }
        '^Android' { return 'Android' }
        '^Linux|^Ubuntu|^RedHat|^CentOS|^Debian|^SuSE' { return 'Linux' }
        default { return $(if ($P) { $P } else { 'Other' }) }
    }
}

function ConvertTo-VdTitle([string]$S) {
    if (-not $S) { return '' }
    $words = ($S -replace '[_]+', ' ').Split(' ') | Where-Object { $_ } | ForEach-Object { if ($_.Length -le 3 -and $_ -match '^[a-z]+$' -and $_ -notin 'for', 'and', 'the') { $_.ToUpperInvariant() } else { $_.Substring(0, 1).ToUpperInvariant() + $_.Substring(1) } }
    return ($words -join ' ')
}

function Test-VdDefender($Cfg) {
    $a = Get-VdGraphToken $Cfg 'defender'
    $j = Invoke-VdJson -Uri "$($a.base)/api/machines?`$top=1" -Headers @{ Authorization = "Bearer $($a.token)" }
    return "Signed in to the Defender API. Machine read works ($(@($j['value']).Count) returned on the test page)."
}

function Get-VdDefenderInventory($Cfg) {
    $auth = Get-VdGraphToken $Cfg 'defender'
    $h = @{ Authorization = "Bearer $($auth.token)" }
    Write-VdLog 'Defender: reading machines'
    $machines = New-Object System.Collections.ArrayList
    $uri = "$($auth.base)/api/machines?`$top=10000"
    while ($uri) {
        $j = Invoke-VdJson -Uri $uri -Headers $h
        foreach ($m in $j['value']) { [void]$machines.Add($m) }
        $uri = $j['@odata.nextLink']
    }
    $devices = New-Object System.Collections.ArrayList
    foreach ($m in $machines) {
        if ($m['onboardingStatus'] -and $m['onboardingStatus'] -ne 'Onboarded') { continue }
        $plat = ConvertTo-VdDefenderPlatform ([string]$m['osPlatform'])
        $build = if ($plat -eq 'Windows' -and $m['osBuild']) { "10.0.$($m['osBuild'])" } else { [string]$m['osVersion'] }
        $dns = [string]$m['computerDnsName']
        [void]$devices.Add(@{
            id = "defender:$($m['id'])"; name = $(if ($dns) { $dns.Split('.')[0].ToUpperInvariant() } else { [string]$m['id'] }); osName = [string]$m['osPlatform']; build = $build
            platform = $plat; isServer = ([string]$m['osPlatform'] -match 'Server'); lastSeen = [string]$m['lastSeen']; aadId = [string]$m['aadDeviceId']
            dfHealth = [string]$m['healthStatus']; dfExposure = [string]$m['exposureLevel']
        })
    }
    Write-VdLog "Defender: $($devices.Count) onboarded machines"

    $src = @{ kind = 'defender'; name = 'Defender'; devices = $devices.ToArray(); warnings = (New-Object System.Collections.ArrayList); distinctApps = @()
        findings = @{}; cveMeta = @{}; swMeta = @{} }
    $add = {
        param($row)
        $dev = "defender:$($row['DeviceId'])"; $cve = [string]$row['CveId']
        if (-not $cve) { return }
        $sw = "$($row['SoftwareVendor'])|$($row['SoftwareName'])|$($row['SoftwareVersion'])"
        if (-not $src.findings.ContainsKey($dev)) { $src.findings[$dev] = @{} }
        if (-not $src.findings[$dev].ContainsKey($sw)) { $src.findings[$dev][$sw] = @{} }
        $src.findings[$dev][$sw][$cve] = 1
        if (-not $src.swMeta.ContainsKey($sw)) {
            $src.swMeta[$sw] = @{ vendor = [string]$row['SoftwareVendor']; name = [string]$row['SoftwareName']; version = [string]$row['SoftwareVersion']; fix = [string]$row['RecommendedSecurityUpdate'] }
        }
        if (-not $src.cveMeta.ContainsKey($cve)) {
            $src.cveMeta[$cve] = @{ sev = [string]$row['VulnerabilitySeverityLevel']; cvss = $row['CvssScore']; expl = [string]$row['ExploitabilityLevel'] }
        }
    }

    Write-VdLog 'Defender: requesting the vulnerabilities-per-device export'
    $rows = 0
    try {
        $ex = Invoke-VdJson -Uri "$($auth.base)/api/machines/SoftwareVulnerabilitiesExport?sasValidHours=2" -Headers $h -TimeoutSec 900
        $files = @($ex['exportFiles'])
        $i = 0
        foreach ($u in $files) {
            $i++
            $gz = Join-Path $script:VdCache "defender-vuln-$i.json.gz"
            Invoke-VdRequest -Uri $u -OutFile $gz -TimeoutSec 1800 | Out-Null
            $fs = [IO.File]::OpenRead($gz)
            try {
                $z = New-Object IO.Compression.GZipStream($fs, [IO.Compression.CompressionMode]::Decompress)
                $sr = New-Object IO.StreamReader($z)
                $ser = New-VdSerializer
                while ($null -ne ($line = $sr.ReadLine())) {
                    if (-not $line) { continue }
                    & $add ($ser.DeserializeObject($line)); $rows++
                }
                $sr.Close()
            } finally { $fs.Close(); Remove-Item $gz -Force -ErrorAction SilentlyContinue }
            Write-VdLog "Defender: export file $i of $($files.Count) read ($rows rows so far)"
        }
    } catch {
        Write-VdLog "Defender export failed, using the paged API instead: $($_.Exception.Message)" 'WARN'
        $uri = "$($auth.base)/api/machines/SoftwareVulnerabilitiesByMachine?pageSize=50000"
        while ($uri) {
            $j = Invoke-VdJson -Uri $uri -Headers $h -TimeoutSec 900
            foreach ($r in $j['value']) { & $add $r; $rows++ }
            $uri = $j['@odata.nextLink']
        }
    }
    Write-VdLog "Defender: $rows vulnerability rows on $($src.findings.Count) machines"
    return $src
}
