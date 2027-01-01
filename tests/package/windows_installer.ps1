# Installs without questions, runs the program, removes it; the user's data must stay.
param([Parameter(Mandatory)][string]$Setup)
$ErrorActionPreference = 'Stop'
function Check($ok, $what) { if (-not $ok) { Write-Host "FAIL: $what"; exit 1 } }

$folder = Join-Path $env:RUNNER_TEMP 'Eye Horus (test)'
$log = Join-Path $env:RUNNER_TEMP 'setup.log'
$p = Start-Process $Setup -ArgumentList '/VERYSILENT', '/SUPPRESSMSGBOXES', '/CURRENTUSER', "/DIR=`"$folder`"", "/LOG=`"$log`"" -Wait -PassThru
if ($p.ExitCode -ne 0) { Get-Content $log -Tail 40 }
Check ($p.ExitCode -eq 0) "setup exit code $($p.ExitCode)"
Get-ChildItem $folder -Recurse -File | ForEach-Object { $_.FullName.Substring($folder.Length) }
$app = Join-Path $folder 'bin\eye_horus.exe'
& $app --version
Check ($LASTEXITCODE -eq 0) 'installed program starts'
& $app --dashboard --smoke
Check ($LASTEXITCODE -eq 0) 'installed program works'
& (Join-Path $folder 'eye-horus.cmd') --version
Check ($LASTEXITCODE -eq 0) 'launcher works from a folder with spaces'
& (Join-Path $PSScriptRoot 'gui.ps1') $app
Check ($LASTEXITCODE -eq 0) 'graphical interface answers'
$menu = Join-Path ([Environment]::GetFolderPath('Programs')) 'Eye Horus'
Check ((Get-ChildItem $menu -Filter *.lnk).Count -eq 3) 'Start menu entries'

Add-Content (Join-Path $folder 'data\devices.csv') '4,Mine,192.0.2.1,80,1,kept'
$p = Start-Process $Setup -ArgumentList '/VERYSILENT', '/SUPPRESSMSGBOXES', '/CURRENTUSER', "/DIR=`"$folder`"" -Wait -PassThru
Check ($p.ExitCode -eq 0) 'installing again over it'
Check ((Get-Content (Join-Path $folder 'data\devices.csv') -Raw) -match 'Mine') 'devices kept by an update'
Start-Process (Join-Path $folder 'unins000.exe') -ArgumentList '/VERYSILENT', '/SUPPRESSMSGBOXES' -Wait
for ($i = 0; $i -lt 20 -and (Test-Path $app); $i++) { Start-Sleep 1 }
Check (-not (Test-Path $app)) 'program removed'
Check (-not (Test-Path $menu)) 'Start menu entries removed'
Check ((Get-Content (Join-Path $folder 'data\devices.csv') -Raw) -match 'Mine') 'devices kept after removal'
Write-Host 'INSTALLER OK'
exit 0
