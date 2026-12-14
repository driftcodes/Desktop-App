# Builds and runs the ServerAPI tests (run #32, N1) on Windows with MSVC.
#
# Compiles wsnet's ServerAPI, ServerAPI_impl, FailoverProbeExecutor and BaseRequest from the wsnet
# source at the pinned commit (cmake/fetch_wsnet.cmake) with a fake HTTP layer; no network is used.
# Needs: Visual Studio 2022 (vcvars64.bat), the vcpkg tree the app is built with (boost, spdlog, fmt,
# rapidjson, skyr-url, OpenSSL, ADVobfuscator).
#
# Usage: tools\wsnet-serverapi-tests\run_tests.ps1 -WsnetSrc <wsnet source at the pinned commit>
#            [-Vcpkg <installed triplet dir>] [-Work <scratch dir>]
# Does not build anything in build/.
param(
    [Parameter(Mandatory = $true)][string]$WsnetSrc,
    [string]$Vcpkg = 'C:\vcpkg\installed-ws-x64-windows-static-release\ws-x64-windows-static-release',
    [string]$Work = (Join-Path $env:TEMP 'wsnet-serverapi-tests')
)
$ErrorActionPreference = 'Stop'
$WsnetSrc = (Resolve-Path $WsnetSrc).Path
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$repo = Resolve-Path (Join-Path $here '..\..')
$vcvars = Get-ChildItem 'C:\Program Files*\Microsoft Visual Studio\2022\*\VC\Auxiliary\Build\vcvars64.bat' | Select-Object -First 1
if (-not $vcvars) { throw 'vcvars64.bat (Visual Studio 2022) not found' }
New-Item -ItemType Directory -Force $Work | Out-Null

$w = Join-Path $WsnetSrc 'src'
$sources = @(
    "$here\session_retry_failover.test.cpp",
    "$w\api\serverapi\serverapi.cpp",
    "$w\api\serverapi\serverapi_impl.cpp",
    "$w\api\serverapi\failoverprobeexecutor.cpp",
    "$w\api\serverapi\serverapi_requestsfactory.cpp",
    "$w\api\serverapi\serverapi_utils.cpp",
    "$w\api\serverapi\serverlocations_request.cpp",
    "$w\api\serverapi\setrobertfilter_request.cpp",
    "$w\api\baserequest.cpp",
    "$w\httpnetworkmanager\httprequest.cpp",
    "$w\utils\persistentsettings.cpp",
    "$w\utils\urlquery_utils.cpp",
    "$w\utils\utils.cpp",
    "$w\utils\crypto_utils.cpp",
    "$w\utils\wsnet_logger.cpp"
) | ForEach-Object { '"' + $_ + '"' }
$includes = @($w, "$w\failover", "$w\api", "$WsnetSrc\include\wsnet", "$WsnetSrc\include", "$Vcpkg\include", "$repo\src\client\engine") |
    ForEach-Object { '/I"' + $_ + '"' }
$libs = @('skyr-url.lib', 'spdlog.lib', 'fmt.lib', 'libssl.lib', 'libcrypto.lib', 'ws2_32.lib', 'crypt32.lib', 'user32.lib', 'advapi32.lib', 'bcrypt.lib')

$cmd = "call `"$($vcvars.FullName)`" >nul && cd /d `"$Work`" && cl /nologo /std:c++17 /EHsc /utf-8 /permissive- /Zc:__cplusplus /MT /O1 /bigobj /W3 /wd4996 " +
       "/D_WIN32_WINNT=0x0A00 /DNOMINMAX /DWIN32_LEAN_AND_MEAN /DSPDLOG_COMPILED_LIB /DSPDLOG_FMT_EXTERNAL /DBOOST_ALL_NO_LIB " +
       ($includes -join ' ') + ' ' + ($sources -join ' ') + " /Fe:serverapi_tests.exe /link /LIBPATH:`"$Vcpkg\lib`" " + ($libs -join ' ')
cmd /c $cmd
if ($LASTEXITCODE -ne 0) { throw "build failed ($LASTEXITCODE)" }
& (Join-Path $Work 'serverapi_tests.exe')
exit $LASTEXITCODE
