#!/usr/bin/env bash
# Builds and runs the tests of the fork's wsnet patches (cmake/wsnet-patches) on Linux.
#
# wsnet's own test suite is not public, so this compiles the patched HTTP stack of the pinned wsnet
# commit (HttpNetworkManager_impl, CurlNetworkManager, DnsCache) with proxied_requests.test.cpp and
# runs it against a real libcurl and fake proxies on 127.0.0.1.
#
# Needs: git, g++ (C++17), cmake, Google Test, spdlog/fmt, Boost (asio), OpenSSL, c-ares headers, and
# libcurl >= 8.14 built with OpenSSL (wsnet uses CURLOPT_SSL_SIGNATURE_ALGORITHMS). On Ubuntu 24.04:
#   apt-get install libgtest-dev libspdlog-dev libboost-dev libssl-dev libc-ares-dev
# and a newer libcurl given with CURL_PREFIX (see docs/fork-handoff.md, section 7).
#
# Usage: tools/wsnet-patch-tests/run_tests.sh [work-dir]     (env: CURL_PREFIX=<libcurl install prefix>)
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
work="${1:-${TMPDIR:-/tmp}/wsnet-patch-tests}"
curl_prefix="${CURL_PREFIX:-/usr}"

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
    -include "$here/stub/curl_fork_options.h" -I"$here/stub" -I"$w" -I"$src/include/wsnet" -I"$curl_prefix/include" \
    "$here/proxied_requests.test.cpp" \
    "$w/httpnetworkmanager/httpnetworkmanager_impl.cpp" \
    "$w/httpnetworkmanager/curlnetworkmanager.cpp" \
    "$w/httpnetworkmanager/dnscache.cpp" \
    "$w/utils/requesterror.cpp" \
    "$w/utils/utils.cpp" \
    "$w/utils/crypto_utils.cpp" \
    -L"$curl_prefix/lib" -Wl,-rpath,"$curl_prefix/lib" -lcurl \
    -lgtest -lgtest_main -lspdlog -lfmt -lcares -lssl -lcrypto -lpthread \
    -o "$work/wsnet_patch.test"

"$work/wsnet_patch.test" "${@:2}"
