# Captures real traffic on every adapter of a Windows machine without Npcap.
# Run as Administrator; needs internet access.
param([Parameter(Mandatory)][string]$App)
$ErrorActionPreference = 'Stop'
function Check($ok, $what) { if (-not $ok) { Write-Host "FAIL: $what"; exit 1 } }

& $App --field check
$adapters = @(& $App --field interfaces)
$adapters
Check ($LASTEXITCODE -eq 0 -and $adapters.Count -ge 1) 'adapters listed'

# By name: an adapter that Windows adds during the test moves the numbers of the others.
$names = @($adapters | ForEach-Object { ($_ -replace '^\d+\. ', '') -split '  ' | Select-Object -First 1 })
$seen = $false
foreach ($number in 1..$names.Count) {
    $name = $names[$number - 1]
    foreach ($mode in @(), @('promisc')) {
        $file = Join-Path $env:RUNNER_TEMP "lab-$number-$($mode.Count).pcap"
        $traffic = Start-Job { 1..8 | ForEach-Object { curl.exe -s -m 3 http://example.com -o NUL; Start-Sleep 1 } }
        & $App --field capture $name 8 $file @mode
        $code = $LASTEXITCODE
        Wait-Job $traffic | Out-Null
        if ($code -ne 0) { continue }
        $report = & $App --inspect-pcap $file
        Check ($LASTEXITCODE -eq 0) 'saved file is readable'
        $raw = [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($file))
        Check (-not $raw.Contains('Example Domain') -and -not $raw.Contains('Host: example')) 'no content saved'
        if ($report -match '->80 TCP') { $seen = $true; $report | Select-Object -First 12 }
    }
}
Check $seen 'TCP traffic captured'

& $App --field listen 1 3 (Join-Path $env:RUNNER_TEMP 'map')
Check ($LASTEXITCODE -eq 3) 'listening works; this network sends no LLDP'
Check (-not (Get-ChildItem $env:TEMP -Filter 'eye_horus_capture_*')) 'temporary recordings removed'
$status = pktmon status | Out-String
Check ($status -match 'not running') 'own recording stopped'
Check ((pktmon filter list | Out-String) -notmatch 'EyeHorus') 'filters removed'
pktmon start --capture --counters-only | Out-Null
Check ($LASTEXITCODE -eq 0) 'no recording left running'
pktmon status
& $App --field capture 1 2 (Join-Path $env:RUNNER_TEMP 'busy.pcap')
Check ($LASTEXITCODE -ne 0) 'refuses while another recording runs'
$status = pktmon status | Out-String
$status
Check ($status -notmatch 'not running') 'the other recording was left alone'
pktmon stop | Out-Null
Write-Host 'WINDOWS CAPTURE OK'
exit 0
