# Builds and runs the connection state test (T0, ignored Disconnect) on Windows with MSVC and a static Qt from
# vcpkg. Touches nothing in build/. Usage:
#   powershell -File run_connectstatehelper_win.ps1 [-Vcpkg <installed tree>] [-Work <scratch dir>]
param(
    [string]$Vcpkg = 'C:\vcpkg\installed-ws-x64-windows-static-release\ws-x64-windows-static-release',
    [string]$Work = (Join-Path $env:TEMP 'ws-connectstatehelper-test'),
    [string]$VcVars = 'C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat'
)
$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..\..\..\..')).Path
$t = Join-Path $repo 'src\client\frontend\frontend-common\backend'
New-Item -ItemType Directory -Force $Work | Out-Null
$moc = Join-Path $Vcpkg 'tools\Qt6\bin\moc.exe'
& $moc -I"$repo\src\client\client-common" "$t\connectstatehelper.h" -o "$Work\moc_csh.cpp"
& $moc "$t\tests\connectstatehelper.test.h" -o "$Work\moc_test.cpp"
$libs = 'Qt6Test.lib Qt6Core.lib Qt6BundledZLIB.lib Qt6BundledPcre2.lib synchronization.lib mpr.lib userenv.lib ' +
        'advapi32.lib authz.lib kernel32.lib netapi32.lib ntdll.lib ole32.lib runtimeobject.lib shell32.lib ' +
        'user32.lib uuid.lib version.lib winmm.lib ws2_32.lib icuuc.lib icuin.lib'
$cl = "cl /nologo /std:c++17 /EHsc /Zc:__cplusplus /permissive- /MT /bigobj /DQT_STATIC /DNOMINMAX " +
      "/Fo$Work\ /Fe$Work\connectstatehelper.exe /I$repo\src\client\client-common /I$repo\src " +
      "/I$Vcpkg\include /I$Vcpkg\include\Qt6 /I$Vcpkg\include\Qt6\QtCore /I$Vcpkg\include\Qt6\QtTest " +
      "$t\tests\connectstatehelper.test.cpp $t\connectstatehelper.cpp $Work\moc_csh.cpp $Work\moc_test.cpp " +
      "/link /LIBPATH:$Vcpkg\lib $libs"
cmd /c "call `"$VcVars`" >nul 2>&1 && $cl" | Out-Host
if ($LASTEXITCODE -ne 0) { Write-Host 'build failed'; exit 1 }
# The static Qt build does not print to a redirected console: the report goes to a file.
& "$Work\connectstatehelper.exe" -o "$Work\result.txt,txt"
$rc = $LASTEXITCODE
Get-Content "$Work\result.txt"
exit $rc
