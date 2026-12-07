@echo off
setlocal DisableDelayedExpansion
set "VERSION=0.1.10"
set "ASSET=Work-VPN-%VERSION%-Windows-x64.msi"
set "EXPECTED_SHA=c3c2a7c9f235b63a149312128be318f9ad164924d43784467acf0e2232e12f30"
set "PF=%ProgramFiles%"
set "ARCH=%PROCESSOR_ARCHITECTURE%"
if defined ProgramW6432 set "PF=%ProgramW6432%"
if defined PROCESSOR_ARCHITEW6432 set "ARCH=%PROCESSOR_ARCHITEW6432%"
set "MANAGER=%PF%\WorkVPN\work-vpn.exe"
set "PROFILE=%ProgramData%\WorkVPN\profile.json"
set "MODE=%ProgramData%\WorkVPN\enabled"
set "CLEANUP=%ProgramData%\WorkVPN\cleanup.json"
set "PS=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"

if /i not "%ARCH%"=="AMD64" (
    echo Work VPN requires Windows x64.
    exit /b 1
)

"%PS%" -NoProfile -Command ^
    "$ErrorActionPreference='Stop';" ^
    "if ([Environment]::OSVersion.Version.Build -lt 19041) { throw 'Work VPN requires Windows 10 build 19041 or newer.' };" ^
    "$identity=[Security.Principal.WindowsIdentity]::GetCurrent();" ^
    "try { $principal=[Security.Principal.WindowsPrincipal]::new($identity); if (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Open PowerShell as administrator and run setup again.' } } finally { $identity.Dispose() };" ^
    "if (Test-Path -LiteralPath $env:MODE) { if ([IO.File]::ReadAllText($env:MODE).Trim() -cne 'off') { throw 'Work VPN is enabled or its saved mode is invalid. Setup requires Work VPN OFF.' } }" ^
    "elseif (Test-Path -LiteralPath $env:CLEANUP) { throw 'A cleanup journal exists but its Work VPN OFF mode cannot be verified.' };" ^
    "if (!(Test-Path -LiteralPath $env:MANAGER -PathType Leaf)) { exit 0 };" ^
    "$installed=[version](Get-Item -LiteralPath $env:MANAGER).VersionInfo.ProductVersion; $expected=[version]$env:VERSION;" ^
    "if ($installed -gt $expected) { throw ('Work VPN '+$installed+' is already installed. Use setup for that version.') };" ^
    "if ($installed -eq $expected) { exit 10 }; exit 0"
set "RESULT=%ERRORLEVEL%"
if "%RESULT%"=="10" goto configure
if not "%RESULT%"=="0" exit /b %RESULT%

set "SOURCE=%~dp0%ASSET%"
set "STAGING=%PF%\WorkVPN.Setup.%RANDOM%-%RANDOM%"
set "PACKAGE=%STAGING%\%ASSET%"
md "%STAGING%" || exit /b 1
"%PS%" -NoProfile -Command ^
    "$ErrorActionPreference='Stop';" ^
    "if (Test-Path -LiteralPath $env:SOURCE -PathType Leaf) { Copy-Item -LiteralPath $env:SOURCE -Destination $env:PACKAGE }" ^
    "else { $repo=$env:WORKVPN_RELEASE_REPOSITORY; if ($repo -notmatch '^[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9_][A-Za-z0-9_.-]*$') { throw 'Extract the complete Work VPN setup ZIP, or provide WORKVPN_RELEASE_REPOSITORY as owner/repo.' }; Write-Host ('Downloading Work VPN '+$env:VERSION+'...'); Invoke-WebRequest -UseBasicParsing -Uri ('https://github.com/'+$repo+'/releases/download/v'+$env:VERSION+'/'+$env:ASSET) -OutFile $env:PACKAGE -TimeoutSec 120 };" ^
    "$stream=[IO.File]::OpenRead($env:PACKAGE); $sha=[Security.Cryptography.SHA256]::Create();" ^
    "try { $digest=[BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-','') } finally { $sha.Dispose(); $stream.Dispose() };" ^
    "if ($digest -ne $env:EXPECTED_SHA) { throw 'The MSI does not match the SHA-256 for this release.' }"
if errorlevel 1 (
    rd /s /q "%STAGING%"
    exit /b 1
)

echo Installing Work VPN %VERSION%...
start "" /wait "%SystemRoot%\System32\msiexec.exe" /i "%PACKAGE%" /qn /norestart
set "RESULT=%ERRORLEVEL%"
rd /s /q "%STAGING%"
if "%RESULT%"=="3010" (
    echo Windows needs a restart. Restart and run the same setup command to finish.
    exit /b 3010
)
if not "%RESULT%"=="0" (
    echo Windows Installer returned %RESULT%.
    exit /b %RESULT%
)

:configure
"%PS%" -NoProfile -Command ^
    "$ErrorActionPreference='Stop';" ^
    "if ([version](Get-Item -LiteralPath $env:MANAGER).VersionInfo.ProductVersion -ne [version]$env:VERSION) { throw 'The installed Work VPN version could not be verified.' };" ^
    "(Get-Service -Name 'WorkVPN').WaitForStatus([ServiceProcess.ServiceControllerStatus]::Running, [TimeSpan]::FromSeconds(45))"
if errorlevel 1 exit /b 1

"%MANAGER%" prepare-setup
if errorlevel 1 (
    echo Work VPN setup stopped before profile entry. See the cleanup reason above.
    exit /b 1
)

if exist "%PROFILE%" (
    echo Using the existing Work VPN profile.
) else (
    echo Set up your VPN profile. Enter the password directly in this terminal.
    "%MANAGER%" setup
    if errorlevel 1 (
        echo Profile setup failed. Run the same command to try again.
        exit /b 1
    )
)

"%PS%" -NoProfile -Command ^
    "$status=(& $env:MANAGER status | Out-String).Trim();" ^
    "if ($LASTEXITCODE -ne 0 -or $status -cne 'VPN off.') { if ($status) { Write-Host $status }; exit 1 }; Write-Host $status"
if errorlevel 1 exit /b 1
echo Setup complete. Use work-vpn on, work-vpn status, or work-vpn off.
exit /b 0
