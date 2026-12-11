#!/usr/bin/env bash
# Builds and runs the fork's portable and Qt unit tests on Linux (see docs/fork-handoff.md, section 7).
# The Windows CI build runs them too; this is the quick local check. Windows-only code (WFP, IP Helper,
# engine.cpp, the GUI) is not built here.
#
# Needs: g++ (C++17), git, Qt 6 (Core, Network, Test; moc), spdlog/fmt, Boost (headers, serialization),
# OpenSSL. On Ubuntu 24.04:
#   apt-get install qt6-base-dev qt6-base-dev-tools libspdlog-dev libboost-dev libboost-serialization-dev libssl-dev
# wsnet's public headers come from a checkout of the pinned commit (cloned into the work dir).
#
# Usage: tools/fork-linux-tests/run_all.sh [work-dir]
#   CURL_PREFIX=<libcurl >= 8.14 prefix> also runs the wsnet patch tests (tools/wsnet-patch-tests).
set -uo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
work="${1:-${TMPDIR:-/tmp}/fork-linux-tests}"
mkdir -p "$work"
cd "$repo"

Q="${QT_INCLUDE:-/usr/include/x86_64-linux-gnu/qt6}"
MOC="${QT_MOC:-/usr/lib/qt6/libexec/moc}"
E=src/client/engine/engine
C=src/client/client-common
CT=$E/connectionmanager/tests
QTI="-I$Q -I$Q/QtCore -I$Q/QtNetwork -I$Q/QtTest"
QTL="-lQt6Test -lQt6Network -lQt6Core"
failures=0
summary=()

record() {   # name, output
    local name="$1" out="$2" line
    line=$(printf '%s\n' "$out" | grep -E "Totals:|tests passed|PASSED|FAILED TEST|check\(s\) failed" | tail -1)
    if printf '%s\n' "$out" | grep -qE "^FAIL|check\(s\) failed|FAILED TEST|[1-9][0-9]* failed," || [ -z "$line" ]; then
        failures=$((failures + 1))
        printf '%s\n' "$out" | grep -E "^FAIL|Loc:|error" | head -20
        summary+=("FAIL  $name: ${line:-did not build or crashed}")
    else
        summary+=("ok    $name: $line")
    fi
}

# wsnet public headers at the pinned commit
commit="$(sed -n 's/^ *GIT_TAG *\([0-9a-f]\{40\}\).*/\1/p' cmake/fetch_wsnet.cmake)"
W="$work/wsnet-$commit"
if [ ! -d "$W/.git" ]; then
    git -c core.autocrlf=false clone -q https://github.com/Windscribe/wsnet.git "$W" && git -C "$W" checkout -q "$commit"
fi

# generated headers the build system normally provides
G="$work/generated"
mkdir -p "$G/version"
sed -e '/cmakedefine/d' -e 's/@[A-Z_]*@/0/g' $C/version/ws_version.h.in > "$G/version/ws_version.h"
# (escaped for the eval in qt_suite)
DEFS='-DWINDSCRIBE_BUILD_TESTS -DWS_OPENVPN_VERSION=\"x\" -DWS_OVPN_MGMT_SOCKET=\"x\" -DWS_APP_IDENTIFIER=\"x\" -DWS_PRODUCT_NAME=\"x\" -DWS_PRODUCT_NAME_LOWER=\"x\"'

# Compiles sources (incrementally) into $1/o and links $1/test. moc runs on the given headers.
# Usage: qt_suite dir "headers" "sources" "extra flags" "extra libs"
qt_suite() {
    local dir="$1" headers="$2" sources="$3" flags="$4" libs="$5" h f o
    mkdir -p "$dir/o"
    for h in $headers; do
        o="$dir/moc_$(basename "$h" .h).cpp"
        [ -f "$o" ] && [ "$o" -nt "$h" ] || eval "$MOC $DEFS $flags $h -o $o" 2>/dev/null
    done
    for f in $sources "$dir"/moc_*.cpp; do
        o="$dir/o/$(echo "$f" | tr '/' '_').o"
        if [ ! -f "$o" ] || [ "$f" -nt "$o" ]; then
            eval "g++ -std=c++17 -fPIC -w -fno-access-control -c $DEFS $flags $f -o $o" || { echo "compile failed: $f" >&2; return 1; }
        fi
    done
    eval "g++ $dir/o/*.o $QTL $libs -o $dir/test"
}

ENGINE_INC="-I$here/stubs/qt -I$G -Isrc/client/engine -Isrc/client/engine/utils -I$E -I$CT -I$C -I$W/include $QTI"

# 1. Portable helper tests
out=$(g++ -std=c++17 -Wall -Wextra -Isrc/helper/windows -I$C src/helper/windows/tests/scopedpermits.test.cpp $C/types/ipaddress.cpp -o "$work/scopedpermits" 2>&1 && "$work/scopedpermits")
record scopedpermits "$out"
out=$(g++ -std=c++17 -Wall -Wextra src/helper/windows/tests/openvpnproxyargs.test.cpp -o "$work/openvpnproxyargs" 2>&1 && "$work/openvpnproxyargs")
record openvpnproxyargs "$out"

# 2. Engine proxy protocols (header-only, QtCore/QtNetwork)
out=$(g++ -std=c++17 -fPIC -Wall -Wextra -Isrc/client/engine -I$C $QTI $E/proxy/tests/proxyprotocols.test.cpp -lQt6Network -lQt6Core -o "$work/proxyprotocols" 2>&1 && "$work/proxyprotocols")
record proxyprotocols "$out"

# 3. Firewall policy (Qt Test)
d="$work/firewallpolicy"
qt_suite "$d" "$E/firewall/firewallcontroller.h $E/firewall/tests/firewallpolicy.test.h" \
    "$E/firewall/tests/firewallpolicy.test.cpp $here/stubs/fw_stubs.cpp $E/firewall/firewallcontroller.cpp $E/firewall/firewallexceptions.cpp $E/firewall/firewallpolicy.cpp $E/firewall/uniqueiplist.cpp $C/utils/hardcodedsettings.cpp $C/types/proxysettings.cpp $C/utils/networkingvalidation.cpp" \
    "-I$here/stubs/fw -I$E -Isrc/client/engine -I$C $QTI" "" >/dev/null 2>&1
out=$("$d/test" 2>&1); record firewallpolicy "$out"

# 4. Proxy settings (Qt Test), also with the Linux CLI's INI code (CLI_ONLY)
for variant in default cli; do
    d="$work/proxysettings-$variant"; extra=""; [ $variant = cli ] && extra="-DCLI_ONLY"
    qt_suite "$d" "$C/tests/proxysettings.test.h" \
        "$C/tests/proxysettings.test.cpp $here/stubs/ps_stubs.cpp $C/types/proxysettings.cpp $C/utils/networkingvalidation.cpp" \
        "$extra -I$C -I$C/tests $QTI" "" >/dev/null 2>&1
    out=$("$d/test" 2>&1); record "proxysettings ($variant)" "$out"
done

# 5. Connection manager (Qt Test; the tests that need the real connector factory are skipped)
d="$work/connectionmanager"
qt_suite "$d" "$CT/connectionmanager.test.h $CT/fakes.h $E/connectionmanager/connectionmanager.h $E/connectionmanager/attemptstrategy/iconnectionattemptstrategy.h $E/connectionmanager/connectors/iconnection.h $E/dns/dnsconfigurator.h $E/dns/idnsconfigurator.h $E/helper/ihelperbackend.h $E/sleepevents/isleepevents.h $E/networkdetectionmanager/inetworkdetectionmanager.h $E/dns/ctrldmanager/ictrldmanager.h $E/locationsmodel/baselocationinfo.h $C/utils/extraconfig.h" \
    "$CT/connectionmanager.test.cpp $E/connectionmanager/connectionmanager.cpp $E/connectionmanager/classifyconnecterror.cpp $CT/extraconfig_mock.cpp $E/dns/dnsconfigurator.cpp $here/stubs/cm_stubs.cpp $E/helper/helper_linux.cpp $E/helper/helper_posix.cpp $E/adaptergatewayinfo.cpp $C/utils/log/categories.cpp $C/utils/log/logger.cpp $C/types/proxysettings.cpp $C/types/protocol.cpp $C/types/connectionsettings.cpp $C/types/connecteddnsinfo.cpp $C/types/ipaddress.cpp $C/types/enums.cpp $C/utils/networkingvalidation.cpp $E/locationsmodel/baselocationinfo.cpp" \
    "$ENGINE_INC" "-lspdlog -lfmt -lboost_serialization" >/dev/null 2>&1
out=$(cd "$work" && "$d/test" $("$d/test" -functions 2>/dev/null | sed 's/()//' | grep -v ConnectionFactory) 2>&1)
record connectionmanager "$out"

# 6. Attempt strategies (Qt Test)
d="$work/connectionattemptstrategy"
qt_suite "$d" "$CT/connectionattemptstrategy.test.h $E/connectionmanager/attemptstrategy/iconnectionattemptstrategy.h $E/connectionmanager/attemptstrategy/autoconnectionattemptstrategy.h $E/connectionmanager/attemptstrategy/customconfigconnectionattemptstrategy.h $E/connectionmanager/attemptstrategy/manualconnectionattemptstrategy.h $E/locationsmodel/baselocationinfo.h $E/locationsmodel/mutablelocationinfo.h $E/locationsmodel/customconfiglocationinfo.h $C/utils/extraconfig.h" \
    "$CT/connectionattemptstrategy.test.cpp $CT/extraconfig_mock.cpp $(ls $E/connectionmanager/attemptstrategy/*.cpp | grep -v emergency | tr '\n' ' ') $E/locationsmodel/baselocationinfo.cpp $E/locationsmodel/mutablelocationinfo.cpp $E/locationsmodel/customconfiglocationinfo.cpp $E/locationsmodel/nodeselectionalgorithm.cpp $E/customconfigs/ovpncustomconfig.cpp $E/customconfigs/wireguardcustomconfig.cpp $E/customconfigs/parseovpnconfigline.cpp $E/customconfigs/ovpnroutingpolicy.cpp $E/customconfigs/ovpncredentialinliner.cpp $C/utils/log/categories.cpp $C/types/proxysettings.cpp $C/types/protocol.cpp $C/types/connectionsettings.cpp $C/types/enums.cpp $C/types/locationid.cpp $C/utils/networkingvalidation.cpp $C/api_responses/portmap.cpp $C/api_responses/node.cpp $C/api_responses/amneziawgunblockparams.cpp $E/wireguardconfig/wireguardconfig.cpp $C/utils/log/logger.cpp $C/utils/log/clean_sensitive_info.cpp $here/stubs/cas_stubs.cpp" \
    "$ENGINE_INC" "-lspdlog -lfmt -lcrypto" >/dev/null 2>&1
out=$(cd "$work" && "$d/test" 2>&1); record connectionattemptstrategy "$out"

# 7. OpenVPN connector (Qt Test; the SOCKS5 probe runs against fake proxies on 127.0.0.1)
d="$work/openvpnconnection"; O=$E/connectionmanager/connectors/openvpn
qt_suite "$d" "$CT/openvpnconnection.test.h $CT/fakes.h $O/openvpnconnection.h $O/stunnelmanager.h $O/wstunnelmanager.h $E/connectionmanager/connectors/iconnection.h $E/helper/ihelperbackend.h $C/utils/extraconfig.h $E/locationsmodel/baselocationinfo.h $E/connectionmanager/attemptstrategy/iconnectionattemptstrategy.h $E/sleepevents/isleepevents.h $E/networkdetectionmanager/inetworkdetectionmanager.h $E/dns/ctrldmanager/ictrldmanager.h" \
    "$CT/openvpnconnection.test.cpp $CT/extraconfig_mock.cpp $O/openvpnconnection.cpp $O/makeovpnfile.cpp $O/stunnelmanager.cpp $O/wstunnelmanager.cpp $O/availableport.cpp $E/helper/helper_linux.cpp $E/helper/helper_posix.cpp $E/adaptergatewayinfo.cpp $E/customconfigs/ovpnroutingpolicy.cpp $E/customconfigs/parseovpnconfigline.cpp $C/utils/log/categories.cpp $C/utils/log/logger.cpp $C/types/proxysettings.cpp $C/types/protocol.cpp $C/types/enums.cpp $C/types/ipaddress.cpp $C/utils/networkingvalidation.cpp $E/locationsmodel/baselocationinfo.cpp $C/api_responses/servercredentials.cpp $C/api_responses/amneziawgunblockparams.cpp $E/firewall/firewallpolicy.cpp $E/firewall/firewallexceptions.cpp $E/firewall/uniqueiplist.cpp $C/utils/hardcodedsettings.cpp $here/stubs/cm_stubs.cpp $here/stubs/ovc_stubs.cpp" \
    "$ENGINE_INC" "-lspdlog -lfmt -lboost_serialization -lcrypto" >/dev/null 2>"$d.log"
out=$(cd "$work" && "$d/test" 2>&1); record openvpnconnection "$out"

# 8. wsnet patch tests (need a libcurl >= 8.14)
if [ -n "${CURL_PREFIX:-}" ]; then
    out=$(CURL_PREFIX="$CURL_PREFIX" "$repo/tools/wsnet-patch-tests/run_tests.sh" "$work/wsnet-patch" 2>&1)
    record wsnet-patch "$out"
else
    summary+=("skip  wsnet-patch: set CURL_PREFIX to a libcurl >= 8.14 install")
fi

printf '\n'
printf '%s\n' "${summary[@]}"
exit $failures
