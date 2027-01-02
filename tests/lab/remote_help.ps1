# Isolates, releases and collects from this real Windows computer through its administrative
# shares, as an administrator of another computer would. For a machine that is thrown away.
param([Parameter(Mandatory)][string]$Program, [string[]]$Before = @(), [string[]]$Login = @(), [string]$Data = "$env:TEMP\eh-remote")
$ErrorActionPreference = 'Stop'
$address = '127.0.0.1'
function Outside { (Test-NetConnection github.com -Port 443 -WarningAction SilentlyContinue).TcpTestSucceeded }
function Help([string]$Action) {
    & $Program @Before --ransom $Action $address --yes --by CI --en --data-dir $Data @Login | Tee-Object -Variable said | Out-Host
    $script:said = $said
    if ($LASTEXITCODE -ne 0) {
        Get-ChildItem C:\Windows\EyeHorus-* -Recurse -Force -ErrorAction SilentlyContinue | Out-String | Write-Host
        throw "$Action failed with $LASTEXITCODE"
    }
}
$rules = (Get-NetFirewallRule -Enabled True).Count
if (-not (Outside)) { throw 'No way out before the test' }
try {
    Help isolate
    $open = Get-NetFirewallRule -Enabled True
    Write-Host "rules in use while isolated: $($open.Count)"
    if (Outside) { throw 'Still connected to the outside' }
    if ($open | Where-Object DisplayName -ne 'Eye Horus') { throw 'Another rule is still in use' }
} finally {
    Help release
}
Start-Sleep 3
if (-not (Outside)) { throw 'Not connected again after the release' }
if ((Get-NetFirewallRule -Enabled True).Count -ne $rules) { throw 'The old rules did not come back' }
Help collect
# This folder is missing here, and a missing folder must not turn into the whole drive.
if (-not ($said -match 'cryptoguard: 0 files')) { throw 'Files came for a folder that is missing' }
if ($said -match 'evtx: 0 files') { throw 'No event log came' }
$acl = (Get-Acl C:\Windows\EyeHorus-evidence).Access.IdentityReference.Value
Write-Host "may read the folder: $acl"
if ($acl -match 'Users') { throw 'Everybody can read the registry copy' }
if (Get-Service 'EyeHorus*' -ErrorAction SilentlyContinue) { throw 'A service was left' }
Write-Host 'remote help OK'
