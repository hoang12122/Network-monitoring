# Builds only the Net-SNMP client library, static with the static C runtime.
# Run in a Visual Studio x64 environment. Usage: build.ps1 <prefix> <OpenSSL prefix>
param([Parameter(Mandatory)][string]$Prefix, [Parameter(Mandatory)][string]$OpenSsl)
$ErrorActionPreference = 'Stop'
$version = '5.9.5.2'
$sha256 = 'dc67748f382f7c0d2c17b62aabb1445724d80bb20a09081b7f010c9c86b84d45'
$work = Join-Path ([IO.Path]::GetTempPath()) "net-snmp-$PID"
New-Item -ItemType Directory $work | Out-Null
$archive = Join-Path $work 'net-snmp.tar.gz'
Invoke-WebRequest "https://github.com/net-snmp/net-snmp/archive/refs/tags/v$version.tar.gz" -OutFile $archive
if ((Get-FileHash $archive -Algorithm SHA256).Hash -ne $sha256) { throw 'Net-SNMP archive has the wrong SHA-256' }
& "$env:SystemRoot\System32\tar.exe" -xzf $archive -C $work
if ($LASTEXITCODE -ne 0) { throw 'cannot extract Net-SNMP' }
$source = Join-Path $work "net-snmp-$version"

# The OpenSSL libraries are linked by CMake, under the names vcpkg gives them.
$template = Join-Path $source 'win32/net-snmp/net-snmp-config.h.in'
(Get-Content $template) -notmatch 'pragma comment\(lib, "lib(crypto|ssl)' | Set-Content $template -Encoding ascii
Push-Location (Join-Path $source 'win32')
perl Configure --config=release --linktype=static --with-ssl --with-sdk "--with-sslincdir=$OpenSsl/include" "--with-ssllibdir=$OpenSsl/lib"
if ($LASTEXITCODE -ne 0) { throw 'Net-SNMP Configure failed' }
Set-Location libsnmp
(Get-Content Makefile) -replace '/MD ', '/MT ' -replace '/Zi ', '' -replace '/FR\S+', '' | Set-Content Makefile -Encoding ascii
nmake /nologo
if ($LASTEXITCODE -ne 0) { throw 'Net-SNMP build failed' }
Pop-Location

New-Item -ItemType Directory -Force "$Prefix/include", "$Prefix/lib" | Out-Null
Copy-Item "$source/include/net-snmp" "$Prefix/include" -Recurse -Force
Copy-Item "$source/win32/net-snmp/*.h" "$Prefix/include/net-snmp" -Force
Copy-Item "$source/win32/snmpv3-security-includes.h" "$Prefix/include/net-snmp/library"
Copy-Item (Get-ChildItem "$source/win32/lib" -Recurse -Filter netsnmp.lib).FullName "$Prefix/lib"
Copy-Item "$source/COPYING" $Prefix
Remove-Item $work -Recurse -Force
