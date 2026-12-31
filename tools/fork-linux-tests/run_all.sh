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
# Usage: tools/fork-linux-tests/run_all.sh [--self-test] [work-dir]
#   CURL_PREFIX=<libcurl >= 8.14 prefix> CARES_PREFIX=<c-ares >= 1.34 prefix> also runs the wsnet patch
#   tests (tools/wsnet-patch-tests). --self-test checks only the runner's pass/fail logic.
set -uo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
selftest=0
if [ "${1:-}" = "--self-test" ]; then
    selftest=1
    shift
fi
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

# A suite passes only if its process exited with status 0 AND its output shows a pass and no failure.
# A non-zero exit or a signal fails it whatever it printed before.
record() {   # name, exit status, output
    local name="$1" status="$2" out="$3" line why=""
    line=$(printf '%s\n' "$out" | grep -E "Totals:|tests passed|PASSED|FAILED TEST|check\(s\) failed" | tail -1)
    if [ "$status" -gt 128 ]; then
        why="killed by signal $((status - 128))"
    elif [ "$status" -ne 0 ]; then
        why="exit status $status"
    elif printf '%s\n' "$out" | grep -qE "^FAIL|check\(s\) failed|FAILED TEST|[1-9][0-9]* failed,"; then
        why="failures in the output"
    elif [ -z "$line" ]; then
        why="no pass line in the output"
    fi
    if [ -n "$why" ]; then
        failures=$((failures + 1))
        printf '%s\n' "$out" | grep -E "^FAIL|Loc:|error" | head -20
        summary+=("FAIL  $name: $why${line:+ ($line)}")
    else
        summary+=("ok    $name: $line")
    fi
}

# --self-test: checks record() itself with fake test programs (passing output then a non-zero exit, a
# crash after passing output, a real pass, a build failure).
if [ "$selftest" -eq 1 ]; then
    st="$work/self-test"
    rm -rf "$st" && mkdir -p "$st"
    printf '#include <cstdio>\nint main(){std::puts("Totals: 7 passed, 0 failed, 0 skipped, 0 blacklisted, 3ms");return 1;}\n' > "$st/exit1.cpp"
    printf '#include <cstdio>\n#include <cstdlib>\nint main(){std::puts("All proxy protocol tests passed.");std::fflush(stdout);std::abort();}\n' > "$st/abort.cpp"
    printf '#include <cstdio>\nint main(){std::puts("[  PASSED  ] 3 tests.");return 0;}\n' > "$st/pass.cpp"
    for t in exit1 abort pass; do g++ -o "$st/$t" "$st/$t.cpp"; done
    out=$("$st/exit1" 2>&1); record "passing output, exit 1" $? "$out"
    out=$("$st/abort" 2>&1); record "passing output, then abort" $? "$out"
    out=$("$st/pass" 2>&1); record "real pass" $? "$out"
    out=$(echo 'int main(){ this does not compile }' | g++ -x c++ - -o "$st/broken" 2>&1 && "$st/broken"); record "build failure" $? "$out"
    printf '%s\n' "${summary[@]}"
    expected="FAIL FAIL ok FAIL"
    got=$(printf '%s\n' "${summary[@]}" | awk '{print $1}' | tr '\n' ' ' | sed 's/ $//')
    if [ "$got" = "$expected" ]; then
        echo "self-test passed"
        exit 0
    fi
    echo "self-test FAILED: expected '$expected', got '$got'"
    exit 1
fi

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

# Builds $1/test from scratch every time (moc, compile, link), so a header change can never leave a
# stale object or binary behind. Returns non-zero, with no test binary, if any step fails; the log is
# in $1.log.
# Usage: qt_suite dir "headers" "sources" "extra flags" "extra libs"
qt_suite() {
    local dir="$1" headers="$2" sources="$3" flags="$4" libs="$5" h f o
    rm -rf "$dir"
    mkdir -p "$dir/o"
    {
        for h in $headers; do
            o="$dir/moc_$(basename "$h" .h).cpp"
            eval "$MOC $DEFS $flags $h -o $o" || { echo "moc failed: $h"; return 1; }
            # a header without Q_OBJECT gives an empty file: nothing to compile
            [ -s "$o" ] || rm -f "$o"
        done
        for f in $sources "$dir"/moc_*.cpp; do
            [ -f "$f" ] || { echo "missing source: $f"; return 1; }
            o="$dir/o/$(echo "$f" | tr '/' '_').o"
            eval "g++ -std=c++17 -fPIC -w -fno-access-control -c $DEFS $flags $f -o $o" || { echo "compile failed: $f"; return 1; }
        done
        eval "g++ $dir/o/*.o $QTL $libs -o $dir/test" || { echo "link failed"; return 1; }
    } >"$dir.log" 2>&1
}

# Runs a suite built by qt_suite, or records why it could not be built.
# Usage: run_suite name dir build-status [test arguments...]
run_suite() {
    local name="$1" dir="$2" status="$3"
    shift 3
    if [ "$status" -ne 0 ] || [ ! -x "$dir/test" ]; then
        failures=$((failures + 1))
        tail -20 "$dir.log"
        summary+=("FAIL  $name: did not build (see $dir.log)")
        return
    fi
    local out st
    out=$(cd "$work" && "$dir/test" "$@" 2>&1)
    st=$?
    record "$name" "$st" "$out"
}

ENGINE_INC="-I$here/stubs/qt -I$G -Isrc/client/engine -Isrc/client/engine/utils -I$E -I$CT -I$C -I$W/include $QTI"

# 1. Portable helper tests (rebuilt every time; a failed build leaves no binary to run)
rm -f "$work/scopedpermits" "$work/openvpnproxyargs" "$work/proxyowner" "$work/shutdownawarewait" "$work/proxyprotocols"
out=$(g++ -std=c++17 -Wall -Wextra -Isrc/helper/windows -I$C src/helper/windows/tests/scopedpermits.test.cpp $C/types/ipaddress.cpp -o "$work/scopedpermits" 2>&1 && "$work/scopedpermits" 2>&1)
record scopedpermits $? "$out"
rm -f "$work/tcpconnections"
out=$(g++ -std=c++17 -Wall -Wextra -Isrc/helper/windows -I$C src/helper/windows/tests/tcpconnections.test.cpp $C/types/ipaddress.cpp -o "$work/tcpconnections" 2>&1 && "$work/tcpconnections" 2>&1)
record tcpconnections $? "$out"
# Helper_win's cleanup-then-launch sequence against real serialized replies (review of 2a44341b, finding 1)
rm -f "$work/openvpnlaunch"
out=$(g++ -std=c++17 -Wall -Wextra -I$C $E/helper/tests/openvpnlaunch.test.cpp $C/types/ipaddress.cpp \
      -lboost_serialization -lboost_wserialization -lspdlog -lfmt -o "$work/openvpnlaunch" 2>&1 && "$work/openvpnlaunch" 2>&1)
record openvpnlaunch $? "$out"
out=$(g++ -std=c++17 -Wall -Wextra src/helper/windows/tests/openvpnproxyargs.test.cpp -o "$work/openvpnproxyargs" 2>&1 && "$work/openvpnproxyargs" 2>&1)
record openvpnproxyargs $? "$out"
# Engine portable tests (standard library only): proxy-owner matching, and the cleanup hand-off
# (bounded itself; timeout is a backstop).
out=$(g++ -std=c++17 -Wall -Wextra -Werror -Isrc/client/engine $E/proxy/tests/proxyowner.test.cpp -o "$work/proxyowner" 2>&1 && "$work/proxyowner" 2>&1)
record proxyowner $? "$out"
out=$(g++ -std=c++17 -Wall -Wextra -Werror -pthread -Isrc/client/engine $E/tests/shutdownawarewait.test.cpp -o "$work/shutdownawarewait" 2>&1 && timeout 60 "$work/shutdownawarewait" 2>&1)
record shutdownawarewait $? "$out"

# 2. Engine proxy protocols (header-only, QtCore/QtNetwork)
out=$(g++ -std=c++17 -fPIC -Wall -Wextra -Isrc/client/engine -I$C $QTI $E/proxy/tests/proxyprotocols.test.cpp -lQt6Network -lQt6Core -o "$work/proxyprotocols" 2>&1 && "$work/proxyprotocols" 2>&1)
record proxyprotocols $? "$out"

# 3. Firewall policy (Qt Test)
d="$work/firewallpolicy"
qt_suite "$d" "$E/firewall/firewallcontroller.h $E/firewall/tests/firewallpolicy.test.h" \
    "$E/firewall/tests/firewallpolicy.test.cpp $here/stubs/fw_stubs.cpp $C/types/protocol.cpp $E/firewall/firewallcontroller.cpp $E/firewall/firewallexceptions.cpp $E/firewall/firewallpolicy.cpp $E/firewall/uniqueiplist.cpp $C/utils/hardcodedsettings.cpp $C/types/proxysettings.cpp $C/utils/networkingvalidation.cpp" \
    "-I$here/stubs/fw -I$E -Isrc/client/engine -I$C $QTI" ""
run_suite firewallpolicy "$d" $?

# 3b. The real Windows firewall controller (FirewallController_win) against a scripted helper
# (stubs/fwwin/engine/helper/helper.h, found before the real one): what it sends, and when.
d="$work/firewallcontrollerwin"
qt_suite "$d" "$E/firewall/firewallcontroller.h $E/firewall/firewallcontroller_win.h $E/firewall/tests/firewallcontrollerwin.test.h" \
    "$E/firewall/tests/firewallcontrollerwin.test.cpp $here/stubs/fw_stubs.cpp $here/stubs/fwwin_stubs.cpp $E/firewall/firewallcontroller.cpp $E/firewall/firewallcontroller_win.cpp $E/firewall/firewallexceptions.cpp $E/firewall/firewallpolicy.cpp $E/firewall/uniqueiplist.cpp $C/utils/hardcodedsettings.cpp $C/types/proxysettings.cpp $C/utils/networkingvalidation.cpp" \
    "-I$here/stubs/fwwin -I$here/stubs/fw -I$E -Isrc/client/engine -I$C $QTI" ""
run_suite firewallcontrollerwin "$d" $?

# 3c. Firewall requests from the CLI and the GUI against a delayed engine (run #32, N3)
d="$work/firewallrequests"
FB=src/client/frontend/frontend-common/backend
qt_suite "$d" "$FB/firewallstatehelper.h $FB/tests/firewallrequests.test.h" \
    "$FB/tests/firewallrequests.test.cpp $FB/firewallstatehelper.cpp" \
    "-I$C -Isrc $QTI" ""
run_suite firewallrequests "$d" $?

# 3d. The connection state as the window and the command line hear it (T0, ignored Disconnect)
d="$work/connectstatehelper"
qt_suite "$d" "$FB/connectstatehelper.h $FB/tests/connectstatehelper.test.h" \
    "$FB/tests/connectstatehelper.test.cpp $FB/connectstatehelper.cpp" \
    "-I$C -Isrc $QTI" ""
run_suite connectstatehelper "$d" $?

# 4. Proxy settings (Qt Test), also with the Linux CLI's INI code (CLI_ONLY)
for variant in default cli; do
    d="$work/proxysettings-$variant"; extra=""; [ $variant = cli ] && extra="-DCLI_ONLY"
    qt_suite "$d" "$C/tests/proxysettings.test.h" \
        "$C/tests/proxysettings.test.cpp $here/stubs/ps_stubs.cpp $C/types/proxysettings.cpp $C/utils/networkingvalidation.cpp" \
        "$extra -I$C -I$C/tests $QTI" ""
    run_suite "proxysettings ($variant)" "$d" $?
done

# 4b. Connectivity diagnostic (Qt Test): the real orchestrator and probes, with the network calls
# (diagnosticprobebackend.cpp) replaced by a recording fake: nothing is sent while a proxy is selected.
CD="$E/connectivitydiagnostic"
d="$work/connectivitydiagnostic"
qt_suite "$d" "$CD/connectivitydiagnostic.h $CD/dnsprobes.h $CD/httpprobes.h $CD/iconnectivitydiagnosticcollector.h $CD/tests/connectivitydiagnostic.test.h" \
    "$CD/tests/connectivitydiagnostic.test.cpp $CD/tests/fakeprobebackend.cpp $CD/connectivitydiagnostic.cpp $CD/dnsprobes.cpp $CD/httpprobes.cpp $here/stubs/fw_stubs.cpp $C/utils/hardcodedsettings.cpp $C/types/proxysettings.cpp $C/utils/networkingvalidation.cpp $C/version/appversion.cpp" \
    "-I$here/stubs/fw -I$E -Isrc/client/engine -I$C -I$G -I$W/include $QTI" "-pthread"
run_suite connectivitydiagnostic "$d" $?

# 5. Connection manager (Qt Test; the tests that need the real connector factory are skipped)
d="$work/connectionmanager"
qt_suite "$d" "$CT/connectionmanager.test.h $CT/fakes.h $E/connectionmanager/connectionmanager.h $E/connectionmanager/attemptstrategy/iconnectionattemptstrategy.h $E/connectionmanager/connectors/iconnection.h $E/dns/dnsconfigurator.h $E/dns/idnsconfigurator.h $E/helper/ihelperbackend.h $E/sleepevents/isleepevents.h $E/networkdetectionmanager/inetworkdetectionmanager.h $E/dns/ctrldmanager/ictrldmanager.h $E/locationsmodel/baselocationinfo.h $C/utils/extraconfig.h" \
    "$CT/connectionmanager.test.cpp $E/connectionmanager/connectionmanager.cpp $E/connectionmanager/classifyconnecterror.cpp $CT/extraconfig_mock.cpp $E/dns/dnsconfigurator.cpp $here/stubs/cm_stubs.cpp $E/helper/helper_linux.cpp $E/helper/helper_posix.cpp $E/adaptergatewayinfo.cpp $C/utils/log/categories.cpp $C/utils/log/logger.cpp $C/types/proxysettings.cpp $C/types/protocol.cpp $C/types/connectionsettings.cpp $C/types/connecteddnsinfo.cpp $C/types/ipaddress.cpp $C/types/enums.cpp $C/utils/networkingvalidation.cpp $E/locationsmodel/baselocationinfo.cpp" \
    "$ENGINE_INC" "-lspdlog -lfmt -lboost_serialization"
status=$?
functions=$([ "$status" -eq 0 ] && "$d/test" -functions 2>/dev/null | sed 's/()//' | grep -v ConnectionFactory)
run_suite connectionmanager "$d" "$status" $functions

# 6. Attempt strategies (Qt Test)
d="$work/connectionattemptstrategy"
qt_suite "$d" "$CT/connectionattemptstrategy.test.h $E/connectionmanager/attemptstrategy/iconnectionattemptstrategy.h $E/connectionmanager/attemptstrategy/autoconnectionattemptstrategy.h $E/connectionmanager/attemptstrategy/customconfigconnectionattemptstrategy.h $E/connectionmanager/attemptstrategy/manualconnectionattemptstrategy.h $E/locationsmodel/baselocationinfo.h $E/locationsmodel/mutablelocationinfo.h $E/locationsmodel/customconfiglocationinfo.h $C/utils/extraconfig.h" \
    "$CT/connectionattemptstrategy.test.cpp $CT/extraconfig_mock.cpp $(ls $E/connectionmanager/attemptstrategy/*.cpp | grep -v emergency | tr '\n' ' ') $E/locationsmodel/baselocationinfo.cpp $E/locationsmodel/mutablelocationinfo.cpp $E/locationsmodel/customconfiglocationinfo.cpp $E/locationsmodel/nodeselectionalgorithm.cpp $E/customconfigs/ovpncustomconfig.cpp $E/customconfigs/wireguardcustomconfig.cpp $E/customconfigs/parseovpnconfigline.cpp $E/customconfigs/ovpnroutingpolicy.cpp $E/customconfigs/ovpncredentialinliner.cpp $C/utils/log/categories.cpp $C/types/proxysettings.cpp $C/types/protocol.cpp $C/types/connectionsettings.cpp $C/types/enums.cpp $C/types/locationid.cpp $C/utils/networkingvalidation.cpp $C/api_responses/portmap.cpp $C/api_responses/node.cpp $C/api_responses/amneziawgunblockparams.cpp $E/wireguardconfig/wireguardconfig.cpp $C/utils/log/logger.cpp $C/utils/log/clean_sensitive_info.cpp $here/stubs/cas_stubs.cpp" \
    "$ENGINE_INC" "-lspdlog -lfmt -lcrypto"
run_suite connectionattemptstrategy "$d" $?

# 7. OpenVPN connector (Qt Test; the SOCKS5 probe runs against fake proxies on 127.0.0.1)
d="$work/openvpnconnection"; O=$E/connectionmanager/connectors/openvpn
qt_suite "$d" "$CT/openvpnconnection.test.h $CT/fakes.h $O/openvpnconnection.h $O/stunnelmanager.h $O/wstunnelmanager.h $E/connectionmanager/connectors/iconnection.h $E/helper/ihelperbackend.h $C/utils/extraconfig.h $E/locationsmodel/baselocationinfo.h $E/connectionmanager/attemptstrategy/iconnectionattemptstrategy.h $E/sleepevents/isleepevents.h $E/networkdetectionmanager/inetworkdetectionmanager.h $E/dns/ctrldmanager/ictrldmanager.h $E/firewall/firewallcontroller.h $E/connectionmanager/connectionmanager.h $E/dns/dnsconfigurator.h $E/dns/idnsconfigurator.h" \
    "$CT/openvpnconnection.test.cpp $CT/extraconfig_mock.cpp $O/openvpnconnection.cpp $O/makeovpnfile.cpp $O/stunnelmanager.cpp $O/wstunnelmanager.cpp $O/availableport.cpp $E/helper/helper_linux.cpp $E/helper/helper_posix.cpp $E/adaptergatewayinfo.cpp $E/customconfigs/ovpnroutingpolicy.cpp $E/customconfigs/parseovpnconfigline.cpp $C/utils/log/categories.cpp $C/utils/log/logger.cpp $C/types/proxysettings.cpp $C/types/protocol.cpp $C/types/enums.cpp $C/types/ipaddress.cpp $C/utils/networkingvalidation.cpp $E/locationsmodel/baselocationinfo.cpp $C/api_responses/servercredentials.cpp $C/api_responses/amneziawgunblockparams.cpp $E/firewall/firewallpolicy.cpp $E/firewall/firewallcontroller.cpp $E/firewall/firewallexceptions.cpp $E/firewall/uniqueiplist.cpp $C/utils/hardcodedsettings.cpp $here/stubs/cm_stubs.cpp $here/stubs/ovc_stubs.cpp $E/connectionmanager/connectionmanager.cpp $E/connectionmanager/classifyconnecterror.cpp $E/dns/dnsconfigurator.cpp $C/types/connectionsettings.cpp $C/types/connecteddnsinfo.cpp" \
    "$ENGINE_INC" "-lspdlog -lfmt -lboost_serialization -lcrypto"
run_suite openvpnconnection "$d" $?

# 8. wsnet patch tests (need libcurl >= 8.14 and c-ares >= 1.34)
if [ -n "${CURL_PREFIX:-}" ] && [ -n "${CARES_PREFIX:-}" ]; then
    out=$(CURL_PREFIX="$CURL_PREFIX" CARES_PREFIX="$CARES_PREFIX" "$repo/tools/wsnet-patch-tests/run_tests.sh" "$work/wsnet-patch" 2>&1)
    record wsnet-patch $? "$out"
else
    summary+=("skip  wsnet-patch: set CURL_PREFIX (libcurl >= 8.14) and CARES_PREFIX (c-ares >= 1.34)")
fi

printf '\n'
printf '%s\n' "${summary[@]}"
exit $failures
