# Hand-off: Windscribe Windows fork (proxy for OpenVPN TCP, DNS/IPv6 leak protection)

Paste this whole file into a new session as its first message. It describes the project, what is
built, how it is tested and built, the working rules agreed with the user, and what is still open.

---

## 1. Your role and the working rules

You continue an ongoing engineering task on a fork of the Windscribe desktop VPN client. The user is
not a C++ developer. They pass code reviews from other AI reviewers (ChatGPT, Gemini) to you, usually
with "read, verify and change the code if needed". For each review:

1. **Verify every finding against the code yourself.** Do not take a reviewer's claim as fact. Say
   which findings are real, which are not, and why.
2. **Fix the real ones.** Put decision logic in pure, portable headers so it can be unit-tested on
   Linux, and keep the Windows API calls thin around it.
3. **Add regression tests** for the exact sequences the reviewer describes.
4. **Mutation-check the new tests.** Break each new rule on purpose (temporary edit), confirm a test
   fails, then restore the file (compare with a backup copy). Report how many mutations were caught.
5. **Commit and push** to the development branch (below), with the commit trailers in section 3.
6. **Report briefly**, in plain language: what was real, what changed, what the tests cover, and what
   is compiled only by the Windows CI build (all WFP/routing/Win32 code, `engine.cpp`, the GUI).

**Hard rules from the user:**

- **Do not start a GitHub Actions build unless the user says so** (their phrase: "start the build").
  GitHub once disabled Actions on the fork because every push started a 45-minute build. The workflow
  is now manual-only.
- Develop only on branch `claude/adoring-fermi-qyxwb9`. Never push to another branch. Do not open a
  pull request unless asked.
- Never put a model identifier in commits, code comments or docs.
- Never weaken a test or skip one to get green.
- Keep replies concise. The user reads on a phone/app; give commands in their own `bash` code blocks.

---

## 2. The user's setup (what the fork must protect)

- **OS:** Windows 10/11, on Wi-Fi. PC address `192.168.31.155`, router/gateway and router DNS
  `192.168.31.1`.
- **Throne** (a proxy client) runs locally and exposes an **HTTP proxy at `127.0.0.1:2080`**. Throne's
  core (`sing-box.exe`, or whichever core Throne uses) reaches a **VLESS server at a fixed IPv4
  address**.
- **Windscribe (this fork)** is set to:
  - **Proxy:** Preferences > Connection > Proxy Settings: HTTP `127.0.0.1:2080`.
  - **Protocol:** OpenVPN TCP. This covers built-in Windscribe servers and **imported OpenVPN TCP
    profiles** (custom configs).
  - **Split tunneling:** **Exclusive** mode, excluding `throne.exe`, `sing-box.exe` and the **VLESS
    server's IP**. (`127.0.0.1` may also be in the exclusion list.)
  - **Firewall:** **Always On**, with **Allow LAN Traffic** on.
- **Goal:** VPN traffic goes OpenVPN TCP → Throne's HTTP proxy → VLESS. With a proxy set, nothing may
  connect directly; failures give clear errors instead of silent direct connections. Split tunneling,
  the firewall (Automatic/Before Connection and Always On) and IP/DNS leak protection must keep
  working.

**Leaks the user found earlier with Wireshark** (on an older build, before the DNS baseline work):
router DNS (`192.168.31.1:53`) queries left the PC on physical Wi-Fi:
1. after a manual **Disconnect** while Always On kept the firewall on;
2. after changing Wi-Fi DNS to Google (`8.8.8.8`/`8.8.4.4`) **while connected**, querying the old
   router address;
3. after a **reboot**, before opening Windscribe.

Also unresolved: the user saw intermittent `curl` successes (exit code 0) at 09:31:54 and 09:33:56
during an outage test. They were asked to report whether the returned IP was the **VPN exit**, the
**VLESS exit** or their **ISP IP**; that answer has not come back yet.

---

## 3. Repository, branch, commits

- **GitHub repo:** `driftcodes/Desktop-App` (a mirror/fork of Windscribe's desktop client).
- **Development branch:** `claude/adoring-fermi-qyxwb9`. Push with
  `git push -u origin claude/adoring-fermi-qyxwb9`, retrying network errors with backoff.
- **Base:** `9376c39` = upstream tag **v2.25.8** (stable).
- **Head at hand-off:** `c2d353c` ("Split tunneling routes: an unclassified adapter is no answer;
  loopback prefix"). 45 commits on top of the base; about 98 files changed, +10,100 / −635 lines.
- **Commit message trailers** (end every commit message with exactly these two lines):
  ```
  Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
  Claude-Session: https://claude.ai/code/session_01N2XJJFFK6x9wDQ3EKgD1Pi
  ```
  (If the new session's harness gives different attribution lines, follow the harness.)
- **User-facing guide:** `docs/fork-windows-build.md`. Keep it updated when behaviour changes. Sections:
  what changes when a proxy is set; still direct; reconnecting; firewall behaviour (DNS baseline, DNS
  leak filter, Always On at boot, split tunneling exclusions, IPv6 while connected, error cases);
  checking for DNS leaks; building with GitHub Actions (signed / dev-mode); installing.

---

## 4. Status at hand-off

- **Latest build: GitHub Actions run #27**, id `45967608005`, on commit `c2d353c`:
  **success** (finished 2026-11-27 09:09 UTC). App and installer built; packaged OpenVPN proxy smoke
  test passed; **13/13 ctest suites passed** on Windows (including `scopedpermits` and
  `firewallpolicy`).
  - Artifact: `windscribe-proxy-fork-dev-mode-c2d353cd53951299156efbaa48f6041d616bf68e`
    (about 41 MB, artifact id `15183764276`, expires 2026-12-27). Unsigned **dev-mode** build (no
    signing secret is set): signature and path checks are off; SmartScreen warns on install.
  - The run summary shows two **warnings**, not errors: the workflow's own "Building in dev-mode"
    notice, and GitHub's "Node.js 20 is deprecated" notice for `actions/checkout@v4`,
    `actions/setup-python@v5`, `actions/cache@v4`, `actions/upload-artifact@v4`. The user mistook them
    for an error; nothing failed. Bumping those action versions is optional housekeeping.
- **The last external review (of `c2d353c`) found nothing left to change.**
- **Next step is on the user's side:** uninstall the old build, reboot, check internet, install
  run #27's installer, re-check settings, toggle Always On off/on once (so the new helper writes the
  setting), connect once, then run the three Wireshark tests (section 11) and report.
- **Waiting for:** the Wireshark results, the `curl` IP classification, and logs if anything fails.

---

## 5. What the fork does (feature summary)

### 5.1 Proxy for OpenVPN TCP (the original feature)
- Imported OpenVPN profiles connect through the configured HTTP/SOCKS proxy. Only TCP `remote` lines
  are dialed; UDP lines are skipped; a profile with no TCP remote is refused with a message.
- Windscribe servers connect only with OpenVPN TCP when a proxy is set. In Automatic mode the other
  protocols are skipped; a manually chosen WireGuard/IKEv2/Stealth/WSTunnel is refused
  (`kProxyRequiresTcp`, enum 21).
- Proxy reachability check (3 s) before OpenVPN starts → `kProxyUnreachable` (enum 20), no endless retry.
- Loopback proxy route fix: the helper starts OpenVPN with `--redirect-private local` on the command
  line (Windscribe's patched OpenVPN refuses it in a config file), so OpenVPN skips the remote's
  gateway route, which Windows refuses for 127.0.0.1 (`CONNECTED,ROUTE_ERROR`). Profiles keep their own
  routing (full tunnel or partial). `CONNECTED,ROUTE_ERROR` now ends the attempt (`kRouteSetupFailure`,
  enum 22).
- Exact evaluation of push/pull-filter directives (`ovpnroutingpolicy`, `ovpn_directive_whitelist`)
  to decide whether the profile carries all traffic, for the automatic firewall.
- While a proxy is set: no DNS lookups of imported hostnames at folder load, no pings of imported
  servers, no firewall exceptions for them. Still direct: resolving an imported profile's TCP `remote`
  hostname right before connecting (use IP addresses in `remote` lines to avoid it).
- `RequestProxySettings` (`src/client/engine/engine/requestproxysettings.h`): the proxy settings are
  snapshotted when the user picks a location and used for the whole session (re-entry, redial,
  engine API traffic, the DNS filter hand-over), so turning the proxy off mid-switch cannot make a
  proxied pick connect directly. Cleared when the session ends.

### 5.2 Windows DNS leak filter (session filter, `DnsFirewall`)
- WFP sublayer `7e4a5678-...`, block weight 6, permit weight 7. Blocks port 53 to the physical
  adapters' DNS servers; while a proxied session is **not connected** it permits Windscribe's own
  programs and Exclusive-mode excluded apps (Throne); while **connected** it blocks every program
  from the adapters' resolvers. Custom connected DNS addresses are exempt only while connected.
- **One owner at a time** (`DnsLeakFilterOwnership` in `src/helper/common/dns_filter_ownership.h`):
  `kConnection` (connectors for non-proxied sessions), `kProxiedSession` (the engine for a whole
  proxied session, reconnects included), `kAny` (cleanup). The engine always may claim; a connector may
  not while the engine holds it. Disable releases ownership even on failure.
- Results: `DnsLeakFilterResult {kFailed=0, kIncomplete=1, kApplied=2, kIgnored=3}`;
  `isDnsLeakFilterInstalled()` = kApplied or kIncomplete. OpenVPN, WireGuard (also AmneziaWG) and IKEv2
  connectors do not start a tunnel unless it is installed → `kDnsLeakProtectionFailed` (enum 23).
- Monitor thread: registry watch on Tcpip/Tcpip6 Interfaces plus a 2 s poll; rebuilds on resolver
  changes (same Wi-Fi, new DNS), keeps the last working rules on failure, retries. Its `checkForChanges`
  also runs the **periodic task** (see 5.9).
- Engine side: `ProxiedDnsLeakFilter` controller (wanted / confirmed / heldRules_ / token retries /
  hand-over to connectors), `ConnectionManager` attempt gate.

### 5.3 DNS baseline (fixes the three observed leaks)
- Separate WFP sublayer v2 `9a3d5e71-2c4b-4f8e-b6a1-73d0c5e9f214` (legacy v1
  `c4b2f1d6-6a3e-4e8b-9d27-5f0a8e3b71c9` is migrated away in the same transaction).
- A **global port-53 block** (IPv4 and IPv6, every interface, persistent), with permits:
  Windscribe + excluded apps (weight 7, persistent); loopback 127/8 and ::1 (weight 8, persistent);
  Windscribe tunnel adapter LUIDs (weight 8, non-persistent); custom connected DNS addresses
  (weight 8, non-persistent, only while the session filter is in connected mode).
- Enabled together with the main firewall and installed **before** it. If the baseline cannot be put
  in place, the main firewall goes on **without its LAN permit** (`holdLanPermit`, plus a fe80::/10
  port-53 block at weight 9) until the baseline is in; the request is reported incomplete.
- At service start (Always On kept from before): `adoptBaselineAtStart()` verifies both global blocks
  among installed filters (not just the sublayer), removes leftover session-only permits, rebuilds if
  not verified, and holds the LAN permit if that fails (`startStartupLanHold`, retried).

### 5.4 Main firewall (`FirewallFilter`, `src/helper/windows/firewallfilter.{h,cpp}`)
- Weights: block-all 0; IP permits 2; LAN permits 4 (the only weight-4 PERMITs: private v4, multicast
  v4/v6, ULA v6); 10.255.255.0/24 block 5; DHCP 5; VPN carve-out blocks 6; localhost and fe80::/10
  permits 8; link-local DNS block 9 when the LAN permit is held.
- `on()` is one WFP transaction committed only when both default blocks were added
  (`planFirewallApply`); otherwise aborted, old rules stay, recorded filter ids rolled back
  (`FilterIdsSnapshot`). Removing the old rules first must fully succeed, or it aborts.
- `off()` returns bool; a partial removal is aborted (WFP would otherwise commit the deletions that did
  succeed). `Utils::deleteSublayerAndAllFilters` lists then deletes, via the pure
  `scoped_permits::removeSublayerAndFilters`.
- Three-way status `firewallStatus()`: kOn / kOff / kUnknown (a failed read is not "off").
- Adapters: `AdaptersInfo::isListed()` tells a failed enumeration from an empty list; an adapter whose
  LUID cannot be converted is skipped and the request reported incomplete.

### 5.5 Split-tunnel permits in the main firewall
- `scoped_permits::SplitTunnelFilterSync<SplitTunnelState>` keeps the **requested** mode/apps/IPs apart
  from what Windows **confirmed**. Every setter updates its part and syncs from the whole request in
  one transaction; a failure leaves the old permits and stays pending; `retryPendingSplitTunnelUpdate()`
  (periodic) retries the latest request; kUnknown status keeps it pending; firewall rebuilds/off update
  the confirmed state.

### 5.6 Always On at boot / firewall off (`process_command.cpp`, `helper.cpp`)
- `FirewallOnBootManager::setting()` is three-way: enabled / disabled (also never set) / unreadable
  (`bootSettingFromRegistry`). Unreadable → nothing touched, retried.
- `PendingFirewallWork`: service start decides only on readable setting **and** readable firewall
  status; otherwise keeps the saved firewall and DNS baseline and retries. `firewallOff` removes the
  DNS baseline only after the main firewall is confirmed off; a failed removal is retried; the client
  gets the result. A client `firewallOn` cancels pending work.
- `setFirewallOnBoot` returns whether the registry write succeeded; the latest value is retried
  (`BootSettingWrites`); the client logs a failure.
- Standalone removal tool (`Utils::disableFirewall`) removes the main firewall first, and the DNS
  rules only if that worked.

### 5.7 IPv6 block (`Ipv6Firewall`, blocks IPv6 outside the tunnel while connected)
- `scoped_permits::Ipv6BlockSync`: requested block/unblock apart from installed. A lift always goes to
  Windows unless this process confirmed it (fixes leftovers from an earlier process) and is confirmed
  by checking the sublayer is gone. A split-tunnel refresh rebuilds only while blocking is wanted (a
  pending lift stays a lift). Blocks vs permits tracked separately: a missing permit (e.g. Throne's
  IPv6) keeps the block and is retried; required blocks (default, inclusive-mode app/whitelist blocks)
  must be in for a commit.
- Engine: `Helper_win::setIPv6EnabledInFirewall` returns the result. The final Connected check
  **re-requests** the block after `sendConnectStatus(true, …)` (which can rebuild it) and goes by that
  answer (`firewall_policy::ensureStepApplied`: one retry, else disconnect with
  `kDnsLeakProtectionFailed`).

### 5.8 Proxied Exclusive split tunneling must be confirmed before Connected
- `sendConnectStatus` answer now also carries the helper's applied split-tunnel settings
  (`SplitTunneling::Confirmation`): enabled, exclusive, apps list, `areAppsResolved` (every excluded
  program that **exists on disk** was identified by Windows; a missing path is skipped), IP list and
  hostname list **as received**, and `areRoutesApplied` (manual IP exclusion routes in place, no stale
  route left).
- Engine (`engine.cpp`, `onConnectionManagerConnected`): for a Windows session **with a proxy and
  Exclusive split tunneling**, `firewall_policy::ensureSplitTunnelConfirmed` compares the report with
  what it asked for (`isSplitTunnelConfirmed`). On mismatch it resends the settings and status once;
  if still wrong → `kSplitTunnelingFailed` (enum 24), retryable, **without** emitting
  `splitTunnelingStartFailed` (so the GUI does not turn split tunneling off). Other sessions keep the
  upstream handling (`splitTunnelStartAction`: warn, GUI disables split tunneling).
- GUI (`mainwindow.cpp`) and CLI (`windscribe-cli/strings.cpp`) messages exist for enums 20–24.

### 5.9 Split-tunnel destination routes (`hostnames_manager/ip_routes.cpp`, `route_set.h`)
- Pure `route_set::RouteSet<Key, Row>`: a destination is in place when its route was created, the same
  route already exists (on `ERROR_OBJECT_ALREADY_EXISTS` the route is read back with
  `GetIpForwardEntry2` and must match prefix, interface **and** next hop; another program's route
  through a different gateway is left alone and does not count), or it needs no route.
- Needs no route: **loopback** (`isLoopbackRange`: inside 127.0.0.0/8 with prefix ≥ /8, or exactly
  ::1/128) always; a destination **directly attached** on a usable adapter (`directPath` +
  `classifyOnLinkRoute`: usable = the intended adapter or one known not to be the Windscribe tunnel;
  a tunnel on-link route does not count; unknown = interface state unreadable or adapter missing
  from the snapshot; an unreadable table or an unknown matching route gives no answer → not routed,
  not in place); an IPv6 destination on a network with an IPv4 gateway but no IPv6 gateway
  (`needsNoRouteForFamily`). **No IPv4 gateway → not in place.**
- A route that cannot be deleted stays tracked (stale) and is deleted again on the next update/clear;
  `HostnamesManager::disable()` keeps retrying while disabled (`shouldClearOnDisable`); the periodic
  task calls `SplitTunneling::retryPendingRouteCleanup()`.
- **Periodic task** (set in `helper.cpp`, run by the DnsFirewall monitor every ~2 s):
  `FirewallFilter::retryPendingSplitTunnelUpdate()`, `retryPendingFirewallWork()` (boot decision,
  firewall-off retry, boot-setting write), `Ipv6Firewall::retryPending()`,
  `SplitTunneling::retryPendingRouteCleanup()`.

### 5.10 Firewall readiness gates (engine)
- `firewallcontroller.h`: `isFirewallComplete()`, `isFirewallWanted()`, `isConnectedStateCommitted()`.
- `firewallpolicy.{h,cpp}`: `shouldApplyConnectedFirewall`, `ensureFirewallReady`,
  `ensureConnectedFirewallReady`, `ensureStepApplied`, split-tunnel confirmation helpers. The engine
  checks firewall completeness (DNS baseline included) before connecting, before each attempt and
  before reporting Connected; failures disconnect with `kDnsLeakProtectionFailed`.

macOS and Linux keep upstream behaviour for all of the Windows-specific protection.

---

## 6. Key files

| Area | Files |
|---|---|
| Pure, tested helper logic | `src/helper/windows/scoped_permit_plan.h` (DNS rules, baseline, firewall apply/on plans, split-tunnel sync, PendingFirewallWork, boot setting, BootSettingWrites, Ipv6BlockSync, removeSublayerAndFilters), `src/helper/windows/split_tunneling/hostnames_manager/route_set.h`, `src/helper/common/dns_filter_ownership.h` |
| Helper (Windows) | `dns_firewall.{h,cpp}`, `firewallfilter.{h,cpp}`, `ipv6_firewall.{h,cpp}`, `firewallonboot.{h,cpp}`, `process_command.{h,cpp}`, `helper.cpp`, `utils.{h,cpp}`, `adapters_info.{h,cpp}`, `apps_ids.{h,cpp}`, `split_tunneling/split_tunneling.{h,cpp}`, `split_tunneling/hostnames_manager/{hostnames_manager,ip_routes}.{h,cpp}`, `openvpn/openvpncontroller.cpp` |
| Helper common | `src/helper/common/helper_commands.h` (serialization), `ovpn_directive_whitelist.h` |
| Engine | `src/client/engine/engine/engine.{h,cpp}`, `requestproxysettings.h`, `firewall/firewallpolicy.{h,cpp}`, `firewall/firewallcontroller*.{h,cpp}`, `firewall/firewallexceptions.{h,cpp}`, `helper/helper_win.{h,cpp}` (note: includes `"../firewall/firewallpolicy.h"`), `connectionmanager/*` (attempt gate, `classifyconnecterror.cpp`, connectors), `customconfigs/ovpnroutingpolicy.*`, `locationsmodel/*`, `ping/pingmanager.*` |
| Enums / messages | `src/client/client-common/types/enums.h` (ConnectError 20–24), `src/client/frontend/gui/mainwindow.cpp`, `src/windscribe-cli/strings.cpp` |
| Tests | `src/helper/windows/tests/scopedpermits.test.cpp` (portable, VERIFY-style, ~43 tests), `src/client/engine/engine/firewall/tests/firewallpolicy.test.{h,cpp}` (Qt Test, 38 tests), `connectionmanager/tests/*`, `customconfigs/tests/*`, `locationsmodel/tests/*` |
| CI | `.github/workflows/windows-installer.yml` |
| Docs | `docs/fork-windows-build.md` (user guide), this file |

---

## 7. Running the tests on Linux

**Helper tests (portable, no Qt):** from the repo root:
```bash
g++ -std=c++17 -Wall -Wextra -Isrc/helper/windows -Isrc/client/client-common src/helper/windows/tests/scopedpermits.test.cpp src/client/client-common/types/ipaddress.cpp -o /tmp/scopedpermits.test && /tmp/scopedpermits.test
```
Expected output: `All scoped permit tests passed.` (Use the session's scratchpad directory instead of
`/tmp` if the harness gives one.)

**Engine firewall-policy tests (Qt 6 Test on Linux):** Qt 6 dev headers are at
`/usr/include/x86_64-linux-gnu/qt6`, moc at `/usr/lib/qt6/libexec/moc`. Build a harness in a scratch
directory `$F`:
1. `$F/main.cpp`:
   ```cpp
   #include "firewall/tests/firewallpolicy.test.cpp"
   #include "moc_test.cpp"
   ```
2. `$F/stubs.cpp`:
   ```cpp
   #include <QLoggingCategory>
   #include <QString>
   #include "types/enums.h"
   #include "api_responses/staticips.h"
   Q_LOGGING_CATEGORY(LOG_BASIC, "basic")
   template <> PROXY_OPTION enumFromInt<PROXY_OPTION>(int t) { return static_cast<PROXY_OPTION>(t); }
   template <> QString enumToString<PROXY_OPTION>(PROXY_OPTION v) { return QString::number(v); }
   namespace Utils { QString toBase64(const QString &s) { return s; } QString fromBase64(const QString &s) { return s; } }
   QString api_responses::StaticIpPortsVector::getAsStringWithDelimiters() const { return QString(); }
   void ws_assert_failed(const char *, const char *, int) {}
   ```
3. `$F/stub/utils/dns_utils/dnsutils.h`:
   ```cpp
   #pragma once
   #include <string>
   #include <vector>
   namespace DnsUtils { inline std::vector<std::wstring> getOSDefaultDnsServers() { return {}; } }
   ```
4. Generate moc files:
   ```bash
   E=src/client/engine/engine; /usr/lib/qt6/libexec/moc -I$E $E/firewall/firewallcontroller.h -o $F/moc_fc.cpp && /usr/lib/qt6/libexec/moc -I$E $E/firewall/tests/firewallpolicy.test.h -o $F/moc_test.cpp
   ```
5. Build and run:
   ```bash
   E=src/client/engine/engine; Q=/usr/include/x86_64-linux-gnu/qt6; g++ -std=c++17 -fPIC -w -I$F/stub -I$E -Isrc/client/client-common -Isrc/client/engine -I$Q -I$Q/QtCore -I$Q/QtTest -I$Q/QtNetwork $F/main.cpp $F/moc_fc.cpp $F/stubs.cpp $E/firewall/firewallcontroller.cpp $E/firewall/firewallexceptions.cpp $E/firewall/firewallpolicy.cpp $E/firewall/uniqueiplist.cpp src/client/client-common/utils/hardcodedsettings.cpp src/client/client-common/types/proxysettings.cpp src/client/client-common/utils/networkingvalidation.cpp -lQt6Test -lQt6Core -lQt6Network -o $F/fwt && $F/fwt | grep -E "FAIL|Totals"
   ```
   Expected at hand-off: `Totals: 38 passed, 0 failed`. Regenerate `moc_test.cpp` whenever
   `firewallpolicy.test.h` gets a new slot.

**Mutation checks:** copy the header to a backup, apply one edit with a small Python replace, rebuild
and count `FAIL` lines, then restore from the backup and `cmp` to confirm it is restored.

**Windows-only code cannot be compiled on Linux** (WFP, IP Helper, `engine.cpp`, GUI). The CI build is
its only compile check. Before asking for a build, check every newly added quoted `#include` resolves
against the including file's directory plus the target's include directories (the engine target only
adds `src/client/client-common`; upstream also uses `engine/...`-rooted includes, which work).

---

## 8. GitHub Actions build

- Workflow `.github/workflows/windows-installer.yml`, **`workflow_dispatch` only**, input
  `signing`: `auto` (default; signed if the `WINDOWS_SIGNING_PFX_BASE64` secret exists, otherwise
  dev-mode), `signed`, `dev-mode`. `windows-2022` runner; concurrency group per ref (one running, one
  pending). Steps: long paths; checkout; signing mode; Python 3.11; `tools/requirements.txt`; vcpkg from
  `Windscribe/ws-vcpkg-registry` at the baseline in `tools/vcpkg/vcpkg-configuration.json` into
  `C:\wsvcpkg`; vcpkg binary cache (`C:\vcpkg-bincache`, actions/cache); `tools/deps/install_openvpn_dco.py`,
  `install_wintun.py`, `install_wstunnel.py`; `python tools/build_all.py --build-app --build-installer
  --dev-mode` (or `--sign-app --sign-installer`); signature check (signed only); OpenVPN proxy smoke
  test; upload installer artifact; build and run unit tests via ctest (regex includes
  `firewallpolicy|scopedpermits` and the connection-manager suites).
- With the cache warm a full run takes about 28 minutes (build ~15 min, tests ~11 min).
- The "Run workflow" button does not appear because the workflow file is not on the default branch.
  **Start it through the API, and only when the user says "start the build":**
  ```bash
  gh api -X POST repos/driftcodes/Desktop-App/actions/workflows/windows-installer.yml/dispatches -f ref=claude/adoring-fermi-qyxwb9 -f 'inputs[signing]=auto'
  ```
  (The old `mcp__github__*` tools were retired in this environment; use `gh api` REST. Runs:
  `gh api repos/driftcodes/Desktop-App/actions/workflows/windows-installer.yml/runs`; jobs:
  `gh api repos/driftcodes/Desktop-App/actions/runs/<run_id>/jobs`; logs:
  `gh api repos/driftcodes/Desktop-App/actions/jobs/<job_id>/logs`; artifacts:
  `gh api repos/driftcodes/Desktop-App/actions/runs/<run_id>/artifacts`.)
- Run history: #24 success (`f84729a`); #25 and #26 cancelled by the user (code was still changing);
  **#27 success (`c2d353c`)**. Earlier runs were push-triggered and mostly superseded.
- After triggering, schedule a check of the run (e.g. a one-shot reminder in ~20 minutes) rather
  than polling; if it fails, read the failing job log, fix, commit, push, and tell the user before
  starting another build.

---

## 9. Review history (what has already been fixed; do not re-litigate)

Roughly in order, each review's findings were verified and fixed with tests:
1. Proxy for imported OpenVPN TCP profiles; CI workflow with optional self-signing.
2. Eight audits: keep profile routing; no direct probes under a proxy; route fix on the helper command
   line; exact push rules; firewall decision on what OpenVPN receives; route coverage and local-wrapper
   check; longest-prefix coverage; MSVC narrowing error; Windows `def1`; a local 10/8 route no longer
   drops the firewall; proxy and firewall on reconnect; route-error cleanup.
3. DNS leak filter series: Windscribe-only DNS exceptions while proxied; filter kept across proxied
   reconnects; cover new networks, keep old rules on failure; hold connect without a block; confirm
   exact rules; one owner at a time; ownership from the request; hand-over without a gap; request's
   proxy kept; engine traffic proxy; reclaim after lost replies; WireGuard/IKEv2 refuse to start
   without the filter.
4. DNS baseline (after the user's Wireshark leaks): block on every interface, install before the
   firewall, verify at start, hold LAN without it, gate connections on it.
5. Firewall robustness: commit only with both blocks; migrate in one step; check before Connected;
   retry connected rules; keep filter ids on failure; abort on a failed deletion; confirm the
   connected request.
6. Split-tunnel requested vs confirmed (the three sequences: mode refresh preserving a pending
   removal, withdrawing a failed addition, failed status query).
7. Three-way firewall status at start; complete removal only.
8. Always On setting unreadable vs disabled; write retried; removal tool order; IPv6 commits whole.
9. IPv6: gate Connected on it; requested vs installed; leftover block in a fresh process; pending
   unblock across refresh; missing permit retried; confirm for the final settings; skip unknown
   adapters.
10. Proxied Exclusive split tunneling: end the attempt if it fails (keep Preferences); adapter
    enumeration failure vs empty list; confirm the helper's applied settings (restarted helper,
    unresolved `sing-box.exe`); include IP/hostname lists; include path fix in `helper_win.h`.
11. Split-tunnel routes: confirm manual IP routes; retry failed deletions; no gateway is not success;
    "already exists" must match the next hop; cleanup while disabled; on-link only off the tunnel;
    unreadable table; loopback; unclassified adapter = no answer; loopback prefix length.

---

## 10. Deliberate decisions and known limits (tell the user before changing)

- **A missing excluded program is skipped**, not a failure (a stale path in Preferences would
  otherwise block every proxied connection, and a missing program cannot run). If Throne moves or
  updates `sing-box.exe`, its exclusion path must be updated. The user can ask to make a missing
  executable fail proxied Exclusive connections instead.
- **IP/hostname lists are reported as received**, not after validation; malformed entries are skipped
  as before. Correct addresses are never skipped. `areRoutesApplied` is what proves routes exist.
- **IPv6 VLESS endpoint:** an IPv6 exclusion counts as in place when there is an IPv4 gateway but no
  IPv6 gateway, without checking that no IPv6 route exists anywhere. Does not affect the user's IPv4
  VLESS endpoint; tighten only if they switch to IPv6.
- **Hostname exclusions** resolve asynchronously and are not waited for before Connected.
- **Imported profile `remote` hostnames** are still resolved with normal DNS right before connecting
  (documented under "Still direct"). Use IP addresses in `remote` lines.
- `kSplitTunnelingFailed` and the confirmation apply only to Windows sessions with a proxy and
  Exclusive split tunneling; everything else keeps upstream behaviour.
- The build is unsigned dev-mode unless the user adds a signing certificate secret
  (`WINDOWS_SIGNING_PFX_BASE64`, `WINDOWS_SIGNING_PFX_PASSWORD`, letters and digits only).

---

## 11. The user's test plan (what to ask for and how to read results)

Install procedure for a new build: Disconnect and quit; uninstall the old build; **reboot**; check
internet (if blocked by a leftover firewall: `windscribe-cli firewall off`, or reinstall and turn it
off); install (SmartScreen: More info → Run anyway); re-check proxy, split tunneling (Exclusive,
`throne.exe`, `sing-box.exe`, VLESS IP) and Always On + Allow LAN; toggle Always On off/on once;
connect once.

With **Always On** and **Allow LAN Traffic** on, capturing in Wireshark on the **physical Wi-Fi**
adapter:
1. **Manual Disconnect**, firewall still on:
   ```bash
   nslookup leaktest1.example.com 192.168.31.1
   ```
2. **While connected**, set Wi-Fi DNS to `8.8.8.8` / `8.8.4.4`, then:
   ```bash
   nslookup leaktest2.example.com 192.168.31.1
   ```
3. **Reboot**, before opening Windscribe:
   ```bash
   nslookup leaktest3.example.com 192.168.31.1
   ```

**Pass:** zero outbound `leaktest` DNS queries from `192.168.31.155` on physical Wi-Fi. Repeat 1 and 2
with a built-in server **and** an imported TCP profile. If `curl` succeeds during an outage, record
whether the IP is the VPN exit, the VLESS exit or the ISP IP.

If something fails, ask for: the Wireshark capture (or the packet lines), the client log
`C:\Users\<user>\AppData\Local\Windscribe\Windscribe2`, the service log
`C:\Program Files\Windscribe\windscribeservice.log`, and which case/server type it was.

---

## 12. Building locally on Windows (only if the user asks)

First build takes 2–4 hours and 30–50 GB (Qt, Boost, OpenSSL, curl from source); later rebuilds
10–20 minutes. Steps: Visual Studio 2022 with "Desktop development with C++", Git, Python 3.11, Go
1.23+; `git config --system core.longpaths true`; clone the branch; clone
`https://github.com/Windscribe/ws-vcpkg-registry.git` and run
`install-vcpkg\vcpkg_install.bat C:\wsvcpkg`; `setx VCPKG_ROOT C:\wsvcpkg` (new terminal);
`python -m pip install -r tools/requirements.txt`; `python tools/deps/install_openvpn_dco.py`,
`install_wintun.py`, `install_wstunnel.py`; `python tools/build_all.py --build-app --build-installer
--dev-mode`. The installer lands in `build-exe\`. Pin the registry to the baseline in
`tools/vcpkg/vcpkg-configuration.json` if library errors appear.

---

## 13. First steps for the new session

1. Check out `claude/adoring-fermi-qyxwb9`, confirm the head is `c2d353c` (or later), and run the helper
   tests (section 7) to confirm a clean state.
2. Read `docs/fork-windows-build.md` and skim `scoped_permit_plan.h` and `route_set.h`.
3. Wait for the user's Wireshark results or next review. Do not start a build until they say so.
