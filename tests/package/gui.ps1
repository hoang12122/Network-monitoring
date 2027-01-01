# Starts the graphical interface without opening it, reads it as the page does, stops it.
param([Parameter(Mandatory)][string]$App)
$ErrorActionPreference = 'Stop'
$data = Join-Path $env:RUNNER_TEMP 'gui data'
$out = Join-Path $env:RUNNER_TEMP 'gui.txt'
$p = Start-Process $App -ArgumentList '--gui', '--no-open', '--data-dir', "`"$data`"" -RedirectStandardOutput $out -NoNewWindow -PassThru
$url = $null
for ($i = 0; $i -lt 40 -and -not $url; $i++) {
    Start-Sleep -Milliseconds 500
    if ((Get-Content $out -Raw) -match 'http://127\.0\.0\.1:\d+/\?key=[0-9a-f]{32}') { $url = $Matches[0] }
}
if (-not $url) { Write-Host 'FAIL: no address printed'; exit 1 }
$page = Invoke-WebRequest $url -SessionVariable session -UseBasicParsing
$root = $url.Substring(0, $url.IndexOf('?'))
Start-Sleep 3
$state = Invoke-RestMethod "${root}api/state" -WebSession $session
$traffic = Invoke-RestMethod "${root}api/traffic" -WebSession $session
$share = Invoke-RestMethod "${root}api/share" -WebSession $session
Write-Host "page $($page.Content.Length) bytes, platform $($state.platform), $($traffic.interfaces.Count) interfaces, sharing $($share.state)"
Invoke-RestMethod "${root}api/quit" -Method Post -Headers @{ 'X-Eye-Horus' = '1' } -WebSession $session | Out-Null
if (-not $p.WaitForExit(15000)) { Write-Host 'FAIL: does not stop'; exit 1 }
if ($state.platform -ne 'windows' -or $traffic.interfaces.Count -lt 1 -or $share.state -ne 'off') { Write-Host 'FAIL: unexpected answers'; exit 1 }
Write-Host 'GUI OK'
exit 0
