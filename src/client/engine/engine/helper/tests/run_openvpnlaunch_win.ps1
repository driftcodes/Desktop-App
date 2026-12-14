# Builds and runs openvpnlaunch.test.cpp (review of 2a44341b, finding 1) with MSVC and the vcpkg tree
# (Boost.Serialization, spdlog, fmt). Touches nothing in build/. Usage:
#   powershell -File run_openvpnlaunch_win.ps1 [-Vcpkg <installed tree>] [-Work <scratch dir>]
param(
    [string]$Vcpkg = 'C:\vcpkg\installed-ws-x64-windows-static-release\ws-x64-windows-static-release',
    [string]$Work = (Join-Path $env:TEMP 'ws-openvpnlaunch-test'),
    [string]$VcVars = 'C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat'
)
$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..\..\..\..')).Path
New-Item -ItemType Directory -Force $Work | Out-Null
$t = Join-Path $repo 'src\client\engine\engine\helper\tests'
$libs = (Get-ChildItem "$Vcpkg\lib" -Filter 'boost_serialization-*.lib' | Select-Object -First 1).Name + ' ' +
        (Get-ChildItem "$Vcpkg\lib" -Filter 'boost_wserialization-*.lib' | Select-Object -First 1).Name +
        ' spdlog.lib fmt.lib ws2_32.lib'
$cl = "cl /nologo /std:c++17 /EHsc /utf-8 /permissive- /Zc:__cplusplus /MT /bigobj /DNOMINMAX /DWIN32_LEAN_AND_MEAN " +
      "/DSPDLOG_COMPILED_LIB /DSPDLOG_FMT_EXTERNAL /DBOOST_ALL_NO_LIB /Fo$Work\ /Fe$Work\openvpnlaunch.exe " +
      "/I$repo\src\client\client-common /I$Vcpkg\include $t\openvpnlaunch.test.cpp " +
      "$repo\src\client\client-common\types\ipaddress.cpp /link /LIBPATH:$Vcpkg\lib $libs"
cmd /c "call `"$VcVars`" >nul 2>&1 && $cl" | Out-Host
if ($LASTEXITCODE -ne 0) { Write-Host 'build failed'; exit 1 }
& "$Work\openvpnlaunch.exe"
exit $LASTEXITCODE
