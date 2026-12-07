[CmdletBinding()]
param(
    [string]$EngineDirectory,
    [string]$Output,
    [string]$WixUtilExtension = 'WixToolset.Util.wixext',
    [switch]$ManagerOnly
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if ($env:OS -ne 'Windows_NT') { throw 'Windows SDK and MSVC are required.' }
if (-not (Get-Command cl.exe -ErrorAction SilentlyContinue)) {
    throw 'Run this script from an x64 Visual Studio Developer PowerShell.'
}
function Check-Exit($Operation) {
    if ($LASTEXITCODE -ne 0) { throw "$Operation failed ($LASTEXITCODE)." }
}
function Assert-Amd64([string]$Path) {
    $reader = [IO.BinaryReader]::new([IO.File]::OpenRead($Path))
    try {
        if ($reader.ReadUInt16() -ne 0x5a4d) { throw "Missing DOS header: $Path" }
        $reader.BaseStream.Position = 0x3c
        $reader.BaseStream.Position = $reader.ReadUInt32()
        if ($reader.ReadUInt32() -ne 0x00004550 -or $reader.ReadUInt16() -ne 0x8664) {
            throw "Expected an AMD64 PE binary: $Path"
        }
    } finally { $reader.Dispose() }
}
if (-not $Output) { $Output = Join-Path $PSScriptRoot 'build' }
$Output = [IO.Path]::GetFullPath($Output)
New-Item $Output -ItemType Directory -Force | Out-Null
$payload = Join-Path $Output 'payload'
if (Test-Path $payload) { throw 'Choose a fresh output directory to avoid mixing builds.' }
dotnet publish (Join-Path $PSScriptRoot 'WorkVpn.App/WorkVpn.App.csproj') -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:DebugType=None -o $payload
Check-Exit 'Publish'
Push-Location $Output
try {
    cl.exe /nologo /LD /EHsc /std:c++17 /O2 /MT /W4 /D_WIN32_WINNT=0x0A00 `
        (Join-Path $PSScriptRoot 'native/guard.cpp') (Join-Path $PSScriptRoot 'native/routing.cpp') /link "/OUT:$payload\work-vpn-guard.dll"
    Check-Exit 'Native WFP build'
}
finally { Pop-Location }
Assert-Amd64 (Join-Path $payload 'work-vpn.exe')
Assert-Amd64 (Join-Path $payload 'work-vpn-guard.dll')
if ($ManagerOnly) {
    Write-Host "Manager and native guard built in $payload (engine not bundled)."
    return
}
if (-not $EngineDirectory) { throw 'Supply a vetted Windows OpenConnect 9.21 bundle with routing script and runtime DLLs.' }
$enginePath = (Resolve-Path $EngineDirectory).Path
foreach ($file in 'openconnect.exe', 'wintun.dll') {
    if (-not (Test-Path (Join-Path $enginePath $file) -PathType Leaf)) { throw "Missing $file" }
}
Get-ChildItem -LiteralPath $enginePath -File -Recurse |
    Where-Object { $_.Extension -in '.exe','.dll','.sys' } |
    ForEach-Object { Assert-Amd64 $_.FullName }
$version = & (Join-Path $enginePath 'openconnect.exe') --version 2>&1 | Out-String
Check-Exit 'Engine version'
if ($version -notmatch '(?m)^OpenConnect version v?9\.21[ \t]*\r?$') { throw 'Expected OpenConnect 9.21.' }
if (-not (Get-ChildItem -LiteralPath (Join-Path $enginePath 'LICENSES') -File -ErrorAction SilentlyContinue)) {
    throw 'Include third-party license notices in LICENSES.'
}
$engineOut = Join-Path $payload 'engine'
New-Item -Path $engineOut -ItemType Directory | Out-Null
Get-ChildItem -LiteralPath $enginePath -File | Where-Object { $_.Name -eq 'openconnect.exe' -or $_.Extension -eq '.dll' } |
    Copy-Item -Destination $engineOut
Copy-Item -LiteralPath (Join-Path $enginePath 'LICENSES') -Destination $engineOut -Recurse
$notices = Join-Path $PSScriptRoot '../../docs'
$licenses = Join-Path $engineOut 'LICENSES'
Copy-Item -LiteralPath (Join-Path $notices 'third-party.md') -Destination (Join-Path $licenses 'Dependency-notices.txt') -Force
Copy-Item -LiteralPath (Join-Path $notices 'wintun-license.txt') -Destination $licenses -Force
$routingScript = Join-Path $PSScriptRoot 'routing/work-vpn-tunnel.js'
$bundledScript = Join-Path $engineOut 'work-vpn-tunnel.js'
Copy-Item -LiteralPath $routingScript -Destination $bundledScript
if ((Get-FileHash -LiteralPath $routingScript).Hash -ne (Get-FileHash -LiteralPath $bundledScript).Hash) {
    throw 'Packaged routing callback does not match source.'
}
if (-not (Get-Command wix -ErrorAction SilentlyContinue)) { throw 'WiX CLI 6 is required to build the MSI.' }
$wixVersion = wix --version
Check-Exit 'WiX version'
if ($wixVersion -notmatch '^6\.') { throw 'WiX CLI 6 is required to build the MSI.' }
$msi = Join-Path $Output 'work-vpn-windows-x64.msi'
wix build (Join-Path $PSScriptRoot 'installer/WorkVpn.wxs') -arch x64 -ext $WixUtilExtension -d "Payload=$payload" -o $msi
Check-Exit 'MSI build'
(Get-FileHash $msi -Algorithm SHA256).Hash.ToLowerInvariant() + '  ' + [IO.Path]::GetFileName($msi) |
    Set-Content (Join-Path $Output 'SHA256SUMS.txt') -Encoding ascii
Write-Host "Preview MSI built: $msi"
