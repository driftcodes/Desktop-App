# Builds and runs the ServerAPI tests (run #32, N1; certificate failures) on Windows with MSVC.
#
# Compiles wsnet's ServerAPI, ServerAPI_impl, FailoverProbeExecutor and BaseRequest from the wsnet
# source at the pinned commit (cmake/fetch_wsnet.cmake) with the patches in cmake/wsnet-patches applied:
#   serverapi_tests    with a fake HTTP layer; no network is used;
#   certificate_tests  with ApiResourcesManager and the real curl layer, against a TLS server of its own
#                      on 127.0.0.1;
#   login_tests        the whole of it with the real HTTP layer, through a proxy of its own on 127.0.0.1
#                      (HTTP CONNECT and SOCKS5): the first login and signup of a new installation;
#   dns_tests          the resolver and DNS over HTTPS, against servers of its own;
#   tunnel_tests       requests and lookups that may only use the VPN tunnel while a proxy is in use;
#   retirement_tests   direct connections end when a proxy comes into use;
#   ping_tests         and no ICMP ping is sent any more, waiting ones included.
# Needs: Visual Studio 2022 (vcvars64.bat), the vcpkg tree the app is built with (boost, spdlog, fmt,
# rapidjson, skyr-url, OpenSSL, libcurl, ADVobfuscator).
#
# Usage: tools\wsnet-serverapi-tests\run_tests.ps1 -WsnetSrc <patched wsnet source>
#            [-Vcpkg <installed triplet dir>] [-Work <scratch dir>] [-Only <test name>]
# Does not build anything in build/.
param(
    [Parameter(Mandatory = $true)][string]$WsnetSrc,
    [string]$Vcpkg = 'C:\vcpkg\installed-ws-x64-windows-static-release\ws-x64-windows-static-release',
    [string]$Work = (Join-Path $env:TEMP 'wsnet-serverapi-tests'),
    [string]$Only = ''    # one of the tests below, by name
)
$ErrorActionPreference = 'Stop'
$WsnetSrc = (Resolve-Path $WsnetSrc).Path
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$repo = Resolve-Path (Join-Path $here '..\..')
$vcvars = Get-ChildItem 'C:\Program Files*\Microsoft Visual Studio\2022\*\VC\Auxiliary\Build\vcvars64.bat' | Select-Object -First 1
if (-not $vcvars) { throw 'vcvars64.bat (Visual Studio 2022) not found' }
New-Item -ItemType Directory -Force $Work | Out-Null

$w = Join-Path $WsnetSrc 'src'
$common = @(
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
)
$certificate = @(
    "$w\apiresourcesmanager\apiresourcesmanager.cpp",
    "$w\apiresourcesmanager\inventoryparser.cpp",
    "$w\apiresourcesmanager\sessionstatus.cpp",
    "$w\httpnetworkmanager\curlnetworkmanager.cpp",
    "$w\utils\requesterror.cpp",
    "$w\utils\tunnelbinding.cpp"
)
$http = @(
    "$w\httpnetworkmanager\httpnetworkmanager.cpp",
    "$w\httpnetworkmanager\httpnetworkmanager_impl.cpp",
    "$w\httpnetworkmanager\dnscache.cpp",
    "$w\dnsresolver\dnsresolver_cares.cpp",
    "$w\dnsresolver\dnsservers.cpp",
    "$w\dnsresolver\areslibraryinit.cpp"
)
$dns = @(
    "$w\dnsresolver\dnsresolver.cpp",
    "$w\httpnetworkmanager\curlnetworkmanager.cpp",
    "$w\httpnetworkmanager\httprequest.cpp",
    "$w\utils\requesterror.cpp",
    "$w\utils\tunnelbinding.cpp",
    "$w\utils\utils.cpp",
    "$w\utils\crypto_utils.cpp",
    "$w\utils\wsnet_logger.cpp"
)
$tunnel = @(
    "$w\tunneltest\exitipprobe.cpp",
    "$w\decoytraffic\decoytraffic_impl.cpp",
    "$w\api\baserequest.cpp",
    "$w\api\bridgeapi\bridgeapi_impl.cpp",
    "$w\api\bridgeapi\bridgeapi_request.cpp",
    "$w\api\bridgeapi\bridgeapi_requestsfactory.cpp",
    "$w\api\bridgeapi\bridgeapi_utils.cpp",
    "$w\api\bridgeapi\bridgetokenrequest.cpp",
    "$w\utils\persistentsettings.cpp",
    "$w\utils\urlquery_utils.cpp"
)
$ping = @(
    "$w\pingmanager\pingmanager.cpp",
    "$w\pingmanager\pingmethod_http.cpp",
    "$w\pingmanager\eventcallbackmanager_win.cpp"
)
$includes = @("$here\stub", $w, "$w\failover", "$w\api", "$WsnetSrc\include\wsnet", "$WsnetSrc\include", "$Vcpkg\include", "$repo\src\client\engine",
              "$repo\src\client\client-common", "$repo\src\client\frontend\frontend-common\backend",
              "$Vcpkg\include\Qt6", "$Vcpkg\include\Qt6\QtCore") |
    ForEach-Object { '/I"' + $_ + '"' }
$libs = @('skyr-url.lib', 'spdlog.lib', 'fmt.lib', 'libssl.lib', 'libcrypto.lib', 'ws2_32.lib', 'crypt32.lib', 'user32.lib', 'advapi32.lib', 'bcrypt.lib')

$failed = 0
foreach ($test in @(
        @{ Name = 'serverapi_tests'; Sources = @("$here\session_retry_failover.test.cpp") + $common; Libs = @() },
        @{ Name = 'certificate_tests'; Sources = @("$here\certificate_failure.test.cpp") + $common + $certificate
           Libs = @('libcurl.lib', 'cares.lib', 'zs.lib', 'iphlpapi.lib', 'secur32.lib', 'normaliz.lib') },
        @{ Name = 'dns_tests'; Sources = @("$here\encrypted_dns.test.cpp") + $http + $dns
           Libs = @('libcurl.lib', 'cares.lib', 'zs.lib', 'iphlpapi.lib', 'secur32.lib', 'normaliz.lib') },
        @{ Name = 'tunnel_tests'; Sources = @("$here\tunnel_only.test.cpp") + $http + $dns + $tunnel
           Libs = @('libcurl.lib', 'cares.lib', 'zs.lib', 'iphlpapi.lib', 'secur32.lib', 'normaliz.lib') },
        @{ Name = 'retirement_tests'; Sources = @("$here\connection_retirement.test.cpp") + $http + $dns
           Libs = @('libcurl.lib', 'cares.lib', 'zs.lib', 'iphlpapi.lib', 'secur32.lib', 'normaliz.lib') },
        @{ Name = 'ping_tests'; Sources = @("$here\ping_policy.test.cpp") + $ping + $http + $dns
           Libs = @('libcurl.lib', 'cares.lib', 'zs.lib', 'iphlpapi.lib', 'secur32.lib', 'normaliz.lib') },
        @{ Name = 'login_tests'; Sources = @("$here\proxied_login.test.cpp") + $common + $certificate + $http
           Libs = @('libcurl.lib', 'cares.lib', 'zs.lib', 'iphlpapi.lib', 'secur32.lib', 'normaliz.lib') })) {
    if ($Only -and $Only -ne $test.Name) { continue }
    $dir = Join-Path $Work $test.Name
    New-Item -ItemType Directory -Force $dir | Out-Null
    $sources = $test.Sources | ForEach-Object { '"' + $_ + '"' }
    # The command line is long: passed to cl in a response file.
    $arguments = @('/nologo', '/MP', '/std:c++17', '/EHsc', '/utf-8', '/permissive-', '/Zc:__cplusplus', '/MT', '/O1', '/bigobj', '/W3', '/wd4996',
                   '/D_WIN32_WINNT=0x0A00', '/DNOMINMAX', '/DWIN32_LEAN_AND_MEAN', '/DSPDLOG_COMPILED_LIB', '/DSPDLOG_FMT_EXTERNAL', '/DBOOST_ALL_NO_LIB',
                   '/DCURL_STATICLIB', '/DCARES_STATICLIB', '/DWSNET_PATCH_TEST_HOOKS', ('/DWSNET_TEST_SOURCE_DIR="\"' + $WsnetSrc.Replace('\', '/') + '\""')) + $includes + $sources +
                 @("/Fe:$($test.Name).exe")
    [IO.File]::WriteAllLines((Join-Path $dir 'cl.rsp'), $arguments)
    cmd /c "call `"$($vcvars.FullName)`" >nul && cd /d `"$dir`" && cl @cl.rsp /link /LIBPATH:`"$Vcpkg\lib`" $(($test.Libs + $libs) -join ' ') >build.log 2>&1"
    if ($LASTEXITCODE -ne 0) {
        Get-Content (Join-Path $dir 'build.log') | Select-String ' error |fatal' | Select-Object -First 40 | ForEach-Object { $_.Line }
        throw "build of $($test.Name) failed ($LASTEXITCODE)"
    }
    $exe = Join-Path $dir "$($test.Name).exe"
    if ($test.Name -ne 'login_tests') {
        & $exe
        if ($LASTEXITCODE -ne 0) { $failed = 1 }
        continue
    }
    # Mostly waiting: its tests are divided among four processes.
    $parts = 0..3 | ForEach-Object {
        Start-Process $exe -ArgumentList $_, 4 -PassThru -NoNewWindow -RedirectStandardOutput (Join-Path $dir "part$_.txt")
    }
    $parts | ForEach-Object { $null = $_.Handle; $_.WaitForExit() }
    Get-Content (0..3 | ForEach-Object { Join-Path $dir "part$_.txt" })
    if ($parts | Where-Object { $_.ExitCode -ne 0 }) { $failed = 1 }
}
exit $failed
