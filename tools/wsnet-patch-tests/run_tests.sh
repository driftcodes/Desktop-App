#!/usr/bin/env bash
# Builds and runs the tests of the fork's wsnet patches (cmake/wsnet-patches) on Linux.
#
# wsnet's own test suite is not public, so this compiles the patched HTTP stack of the pinned wsnet
# commit (HttpNetworkManager_impl, CurlNetworkManager, DnsCache) with proxied_requests.test.cpp and
# runs it against a real libcurl and fake proxies on 127.0.0.1.
#
# Needs: git, g++ (C++17), cmake, Google Test, spdlog/fmt, Boost (asio), OpenSSL, libcurl >= 8.14 built
# with OpenSSL (wsnet uses CURLOPT_SSL_SIGNATURE_ALGORITHMS) and c-ares >= 1.34 (wsnet's resolver uses
# ares_process_fds). On Ubuntu 24.04:
#   apt-get install libgtest-dev libspdlog-dev libboost-dev libssl-dev
# and newer libcurl / c-ares given with CURL_PREFIX / CARES_PREFIX (see docs/fork-handoff.md, section 7).
#
# Usage: tools/wsnet-patch-tests/run_tests.sh [work-dir] [gtest args]
#        (env: CURL_PREFIX=<libcurl install prefix>, CARES_PREFIX=<c-ares install prefix>)
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
work="${1:-${TMPDIR:-/tmp}/wsnet-patch-tests}"
curl_prefix="${CURL_PREFIX:-/usr}"
cares_prefix="${CARES_PREFIX:-/usr}"
cares_lib="$cares_prefix/lib"
[ -d "$cares_lib" ] || cares_lib="$cares_prefix/lib64"

commit="$(sed -n 's/^ *GIT_TAG *\([0-9a-f]\{40\}\).*/\1/p' "$repo/cmake/fetch_wsnet.cmake")"
if [ -z "$commit" ]; then
    echo "Could not read the pinned wsnet commit from cmake/fetch_wsnet.cmake" >&2
    exit 1
fi

src="$work/wsnet-$commit"
if [ ! -d "$src/.git" ]; then
    mkdir -p "$work"
    git -c core.autocrlf=false -c core.eol=lf clone -q https://github.com/Windscribe/wsnet.git "$src"
fi
git -C "$src" checkout -q --force "$commit"
git -C "$src" clean -q -fd
(cd "$src" && cmake -DPATCH_DIR="$repo/cmake/wsnet-patches" -P "$repo/cmake/apply_wsnet_patches.cmake")

w="$src/src"
g++ -std=c++17 -g -Wall -Wextra -Wno-unused-parameter -Wno-sign-compare \
    -include "$here/stub/curl_fork_options.h" -I"$here/stub" -I"$w" -I"$src/include/wsnet" -I"$cares_prefix/include" -I"$curl_prefix/include" \
    -DWSNET_PATCH_TEST_HOOKS \
    "$here/proxied_requests.test.cpp" \
    "$here/dns_resolver.test.cpp" \
    "$w/dnsresolver/dnsresolver_cares.cpp" \
    "$w/dnsresolver/dnsservers.cpp" \
    "$w/dnsresolver/areslibraryinit.cpp" \
    "$w/httpnetworkmanager/httpnetworkmanager_impl.cpp" \
    "$w/httpnetworkmanager/curlnetworkmanager.cpp" \
    "$w/httpnetworkmanager/dnscache.cpp" \
    "$w/utils/requesterror.cpp" \
    "$w/utils/tunnelbinding.cpp" \
    "$w/utils/utils.cpp" \
    "$w/utils/crypto_utils.cpp" \
    -L"$curl_prefix/lib" -Wl,-rpath,"$curl_prefix/lib" -lcurl \
    -L"$cares_lib" -Wl,-rpath,"$cares_lib" -lcares \
    -lgtest -lgtest_main -lspdlog -lfmt -lssl -lcrypto -lpthread \
    -o "$work/wsnet_patch.test"

"$work/wsnet_patch.test" "${@:2}"
