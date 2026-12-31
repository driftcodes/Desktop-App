# Hand-off: Windscribe Windows fork (HTTP/SOCKS5 proxy for OpenVPN, DNS/IPv6 leak protection)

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
- **Throne** (a proxy client) runs locally and exposes a mixed **HTTP/SOCKS5 proxy at
  `127.0.0.1:2080`** (no login). Throne's core (`sing-box.exe`, or whichever core Throne uses) reaches
  a **VLESS server at a fixed IPv4 address**. Its SOCKS5 port answers UDP ASSOCIATE with a relay on the
  PC's own NIC address (`192.168.31.155`), not 127.0.0.1.
- **Windscribe (this fork)** is set to:
  - **Proxy:** Preferences > Connection > Proxy Settings: HTTP `127.0.0.1:2080` (SOCKS5 is offered since
    the phase 2 commit; the user may switch to it after the VM test).
  - **Protocol:** OpenVPN TCP. This covers built-in Windscribe servers and **imported OpenVPN TCP
    profiles** (custom configs).
  - **Split tunneling:** **Exclusive** mode, excluding `throne.exe`, `sing-box.exe` and the **VLESS
    server's IP**. (`127.0.0.1` may also be in the exclusion list.) Newer Throne versions run their core
    as `ThroneCore.exe`. Caution (Phase 1 review): an IP or hostname exclusion applies to **every**
    program, so excluding a shared CDN address (the ws-tls profile's server is one) lets unrelated
    programs reach that address outside the VPN. With the core excluded as an app, Throne's own TCP
    needs no IP exclusion; the next Windows round tests exactly that (core only, no CDN IP or hostname
    exclusions). Since the exemption of section
    5.14 the same setup is meant to work for OpenVPN UDP through SOCKS5 as well (not tested live yet).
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
- **Head at hand-off:** the docs commit after `4240a5b`. This session (2026-12-11) added, on top of
  `244496d`: `9aa1c5e` (phase 1, API DNS through the proxy), `ae7f864` (phase 2, SOCKS5 with OpenVPN
  TCP), `4240a5b` (phase 3, OpenVPN UDP through SOCKS5, off by default), then docs and the Linux test
  runner. The last build-tested and VM-tested commit is still `c2d353c`.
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

**Latest (2026-12-31, build #43 built, not installed)** (sections 11.29 to 11.31). On the reviewer's package for build #43: first login
and signup, no direct lookup of a VPN server reached through a proxy, encrypted App Internal DNS, no official updater on Windows. The
final review approved it with one correction (no old address in a route, end of 11.31), and the user authorized the push of
`build43/first-login-dns-updates` and build #43 (dev-mode). Automated tests pass on Windows; nothing was run live. The build is
GitHub's run #44 (52996781601, `622715db`, green; run #43 failed, end of 11.31). **Next, only on the user's word: its installation and the live tests on a new disposable VPS. The Linux suite (paused by
the user) is still required before a merge.** The second VPS no longer exists.

**Earlier (2026-12-29, build #42 live)** (section 11.28). Build #42 (`f9278b37`) passed the reviewer's seven targeted tests on
the main VPS; no leak. OpenVPN TCP now also comes back by itself after a proxy that stays silent. **The Windows part of Phase 3
is complete and the product code is frozen. Next: the review of `f9278b37` and of these results, then the Linux test suite,
both before a merge.** The main VPS has build #42, build #41's installer is kept there; the second VPS has build #40.

**Earlier (2026-12-29, silent timeouts corrected)** (section 11.28). The reviewer approved the correction: OpenVPN TCP now
also keeps trying when the proxy accepts connections and nothing answers. **Next: build #42 and seven targeted tests
(authorized). If they pass, the Windows part of Phase 3 is complete and the product code is frozen; then the review and the
Linux test suite, both before a merge.**

**Earlier (2026-12-29, silent proxy test)** (section 11.27, at the end). The reviewer approved build #41 (`533675a9`) and put
the missed stop command off (low priority). The last targeted test shows a gap: when the proxy accepts connections but nothing
answers, OpenVPN TCP gives up after two attempts of 30 s and does not come back by itself. No leak; Connect by hand works.
**Next: the decision on the small correction described there (not written, no build #42 yet), then the Linux test suite before
a merge.**

**Earlier (2026-12-29, build #41 live)** (section 11.27). Build #41 (`533675a9`) passed the reviewer's seven targeted
tests on the main VPS; no leak. OpenVPN TCP now comes back by itself after Throne's server was gone. It is installed there;
the second VPS has build #40, whose installer is kept to go back to. **Next: the review of `533675a9` and of these results,
then the Linux test suite, both before a merge.** Two open questions for the reviewer are at the end of section 11.27.

**Earlier (2026-12-29, OpenVPN TCP recovery)** (section 11.27). The reviewer accepted build #40's results. Its one failure,
OpenVPN TCP staying off after Throne's server was gone for a minute, is corrected. **Next: build #41 and seven targeted
tests (authorized); then the review and the Linux test suite, both before a merge.**

**Earlier (2026-12-29, live tests of build #40)** (section 11.26). Build #40 (`e267b3db`) passed its tests on the second
VPS and all 26 tests planned for the main VPS, six restarts among them; no leak. It is installed on both. **Next, on
the user's word: the review of `e267b3db`, which the reviewer has not seen, and the Linux test suite. Both before a
merge.**

**Earlier (2026-12-28, live tests of build #39)** (section 11.26). Build #39 (`d15d0c02`) passed everything on the second
VPS. On the main VPS the update from build #35 with Always On and a restart passed too, except that Windows answered two
strangers' UDP packets with "port unreachable" in the first 31 s. Corrected, not built. **Next, on the user's word:
build #40, the restart on the main VPS again, then its remaining tests** (the user at its console, a new snapshot). The
main VPS has build #39. The Linux test suite is still required before a merge.

**Earlier (2026-12-28, live tests of build #38)** (section 11.25). Build #38 (`71729eae`) passed on the second VPS except
one leak without a proxy, stopped there: Always On let every program reach 1.1.1.1:443. Corrected, with the
reviewer's three changes. **Next, approved by the reviewer and the user: build #39, its tests on the second VPS, then
the main VPS** (it stays on build #35 until the user is at its console). The Linux test suite is still required before a merge.

**Earlier (2026-12-28, live tests of build #37 and the first seconds of Windows)** (section 11.23). Build #37
(`3b94d90a`) was tested on the second VPS only: Always On survives the update from build #35 and two restarts. Both
restarts still let a few packets out at 3.4 to 4.3 s, before Windows applied the firewall's rules; build #35 did the
same. The tests were stopped there (B5 to B10 not run). Corrected with boot-time rules; the review of that correction
(section 11.24) found that they could be lost or incomplete without notice, too wide, and hard to remove; corrected
too. **Next: build #38 (authorized), then the second VPS again: recovery, the start of Windows, B5 to B10.** The main VPS stays on build #35 until the user is
at its console. The Linux test suite is still required before a merge.

**Earlier (2026-12-27, the review of `c1c32a43`): its four findings are corrected on `phase3/throne-udp`** (section
11.22): a saved Always On is enforced when its blocks are missing, a known "on" is never lost in an update, only a
refused certificate leads to the certificate prompt, and addresses in the local network are opened for their own
purpose only. UDP through SOCKS5 on by default was approved. The follow-up review of `8643cf94` found one more P1, a
failed client firewall request that ended a pending Always On restore; corrected in `0089dc1e`. **Build #36
(`8643cf94`) was cancelled by the user while it was compiling, has no artifact and is not to be restarted. Next: the
final independent code review, then the user's word for build #37.** No build, installation, deployment, live test, PR
or merge before that. The Linux test suite is still required before a merge.

**Earlier (2026-12-27, corrections after Stage 4, T0 and the IPv6 tests)** (section 11.21). The tests of build #35
showed traffic outside the VPN during a restart with Always On, over IPv4, IPv6 and DNS. That and eight further
findings are corrected in seven commits (`9ed8a24f` to `d11471e3`).

**Earlier (2026-12-26, Stage 3): build #35 (`778ce0f9`) passed the live tests of the restart protection on the VPS**
(section 11.20). No attempt to reach a VPN server outside the proxy in any run; build #34 made 2 per restart. One
case failed, a TorGuard server without traffic, which fails with build #34 too. Build #35 is installed on the VPS.
**Next: the independent review of the results.** Then, on the user's word: the WireGuard build cache correction
(before the next build) and the Linux test suite (before a merge). No build, PR or merge before that.

**Earlier (2026-12-25, corrections after the review of Stage 2): two defects the review of `ce863246` found are
fixed and pushed, not built** (section 11.19): a connector whose kill was not confirmed waited for OpenVPN without a
limit, and a truncated kill reply counted as a confirmed kill. The POSIX connector tests no longer touch the
installed app's management socket. The reviewer accepted these, including the four additional lifecycle fixes, and
found P4 (no kill when a stop came before the management socket was reached), then P5 (a stop during the kill after a
failure ended as an error, and ConnectionManager stayed in kStopping); both are fixed and pushed, not built.
(P5 was accepted and build #35 made on 2026-12-26.)

**Earlier (2026-12-25, Stage 2): the restart protection for OpenVPN UDP over SOCKS5 is written and pushed on
`phase3/throne-udp`, not built** (section 11.18). It closes the fault of 11.17 item 2, which was reproduced on
loopback with the packaged OpenVPN. **Next: the independent review of these commits.** No build #35, deployment,
live VPN test, PR or merge before the user's word; the Stage 3 infrastructure is decided separately. No
other part of 11.17 is changed: detection after a proxy restart, waiting for the proxy and DNS are as before.

**Earlier (2026-12-25, after the live tests): build #34 is accepted by the reviewer as the Phase 3 VPS baseline
for the tested IPv4 configuration** (section 11.16). It was built from exactly **`adc34884`**: keep that commit
in the history. OpenVPN UDP works through Throne with ThroneCore excluded and without excluding the shared CDN
address. Build #34 stays installed on the VPS; the UDP option is off again. The follow-up investigation
(section 11.17) found **a possible direct connection after OpenVPN's own restart** (imported UDP profiles
without `persist-tun`; from the source, not tested): fix it before such profiles are used with UDP over
SOCKS5. **Next: the reviewer's decision on the proposals in 11.17.** No build #35, product code, live test,
PR, merge or upstream sync before the user's word.

**Earlier (2026-12-25): Phase 3 is written on branch `phase3/throne-udp`** (four commits from `9ffdf698`,
then the corrections after the review of `d6be7580`; section 5.14); built, at that time not tested live. The user
allowed this one extra branch; `claude/adoring-fermi-qyxwb9` stays at the build #33 baseline. The second
review accepted `adc34884`, and build #34 of exactly that commit succeeded (dev-mode; smoke test and 18/18
unit tests passed; section 8). **Next: the user's approval for the Windows tests of section 5.14.** No
build, install, PR, merge or further VPS test before the user's word.

**Earlier (2026-12-14, late evening): two more VPS rounds on build #33 passed** (sections 11.14 and
11.15): the remaining N1 paths (R11 recovery, proxy changed while connected, proxy changed during the
login's proxy check) all log in after one retry, so N1 is closed; and imported OpenVPN profiles
(TorGuard TCP, mixed, UDP) pass ten regression tests through HTTP and SOCKS5, including helper
restarts. Build #33 is fit for everyday imported OpenVPN TCP use. No new regression. **Next: Phase 3,
on the user's word.** No PR or merge.

**Earlier (2026-12-14, evening): build #33 (`92007504`, dev-mode) succeeded, and the VPS retest of
N1, N2 and N3 passed** (section 11.13): the saved-session retry logs in, a helper restart in the
OpenVPN launch or adapter-creation window is held and resumed, and rapid CLI firewall commands end in
the requested state with honest messages. **Next: Phase 3, on the user's word.** No PR or merge.

**Earlier (2026-12-14, after the review of `59c7e723`): the duplicate-process finding and the original
cancellation cases were accepted (540 Linux Qt checks and six portable suites passed); the narrower
cancellation gap at the backend's dispatch is fixed in `f84ae167` and pushed; not built** (section
11.12). **Next: the reviewer's review of it.** No Windows build yet; no PR, merge, Phase 3 or F2.

**Earlier (2026-12-14, after the review of `d0b6d0ab`): the reviewer ran 540 Linux Qt checks and six
portable suites, all passing, and found two launch gaps; both are fixed, one commit each, and pushed; not
built** (section 11.11): post-spawn launch failures `a41f4e1f`, launches after a stop `84d2c0b2`.
**Next: the reviewer's review of these commits.** No Windows build yet; no PR, merge, Phase 3 or F2.

**Earlier (2026-12-14, after the review of `2a44341b`): N1, N3 and O-b were accepted for Windows
retesting; the reviewer's four remaining findings (three N2 gaps and the Linux runner) are fixed, one
commit each, and pushed; not built** (section 11.10): runner `4a37f0a7`, launch cleanup `1eb52ac8`,
unanswered-attempt reason `2173adcb`, adapter creation `4489fb80`. Local suites pass; the
connection-manager suite (Linux) was syntax-checked only. **Next: the reviewer's review of these
commits.** No build, PR, merge, Phase 3 or F2 without the user's word.

**Earlier (2026-12-14, after the reviewer's decision on N1-N3): the three findings are fixed, one commit
each, and pushed; not built** (section 11.9). N1 `f1224e72`: the saved-session retry resets wsnet's
failover state before it is sent. N2 `35744809`: an OpenVPN launch the restarting helper did not
answer ends as a tunnel loss and is held by F1's mechanism. N3 `80d0466d`: a firewall request is
tracked from the moment the frontend accepts it, and the latest one wins. The local suites pass
(section 11.9); the Linux suites (`run_all.sh`) were not run. **Next: the reviewer's review of these
commits.** No build, PR, merge, Phase 3 or F2 without the user's word.

**Earlier (2026-12-14, morning): the Windows test round with run #32 is done** (section 11.8; full
report `udp-socks-test/RUN32-RESULTS.md`, local). Items 1, 3, 6 and 8 pass; F6, F4's pending-on case,
F5, the pinned proxy and the restart holds of R1a/R1b/R6a/R6b/R2 behave as designed. Three findings
need the reviewer's decision:
- **N1 (high):** the saved-session retry fails 1 ms after it starts, inside wsnet, without a request
  (wsnet stays at "all failovers failed, API not ready"; the SSL prompt follows). F3's recovery never
  logs in; an app restart does.
- **N2 (medium):** a helper restart during the held attempt's OpenVPN launch is not held: "A required
  VPN process could not be started", firewall on (R3).
- **N3 (medium):** for about 50 ms after `firewall off` the CLI reports "on"; a `firewall on` in that
  window is answered "already on" and dropped.
No code changed during the round. **Next: the reviewer's decision on N1-N3.** No fix, build, PR,
merge, Phase 3 or F2 without the user's word.

**Earlier (2026-12-14): the reviewed code is built. Run #32 succeeded on the approved commit `839b583c`
(dev-mode). Next: the Windows test round with the user, section 11.7.** The independent reviewer
approved `839b583c` for this build after the review rounds below. Run #32:
<https://github.com/driftcodes/Desktop-App/actions/runs/49282258538>, SHA
`839b583c3db75ac5213c705cb9a5384b2819d62d`, 38 minutes.
- The packaged OpenVPN proxy smoke test passed: HTTP over TCP; SOCKS5 over TCP and UDP, each with and
  without `stdin`.
- Unit tests (ctest): 18/18 passed, 0 failed, none skipped.
- The CI test list does not include `connectivitydiagnostic`, `firewallcontrollerwin` or the CLI
  proxy-settings build. Those pass locally (30/30, 6/6, 53/53); the Linux suites passed in the
  reviewer's runs.
- Installer artifact: `windscribe-proxy-fork-dev-mode-839b583c3db75ac5213c705cb9a5384b2819d62d`
  (id 16749244569, 41.5 MB), expires 2027-01-13.
- Warnings: the dev-mode notice; GitHub's Node.js 20 deprecation notice for the actions; MSVC C4319
  twice in `customconfigs/ovpnroutingpolicy.cpp:306` (unchanged since 2026-11-24); C4244 inside MSVC's
  `xutility`. None is new in this round.
- Commits after `839b583c` are docs only (this hand-off); the build is the code that was reviewed.
- Still not allowed without the user's word: a PR, a merge, Phase 3, F2. Install only where and when
  the user says.

**Earlier (2026-12-14, late night): the review of `d12099f7` is answered** (section 11.6, "Corrections
after the review of d12099f7"): no saved-session retry or proxy check after cleanup has started, and
the diagnostic tests wait for every detached system-DNS worker. Pushed, not built; F2 stays deferred.
**Next: the reviewer's review.** No GitHub build, no VPS test, no PR, merge or Phase 3 until the user
says so.

**Earlier (2026-12-14, night): the review of `cfbcb240` is answered** (section 11.6, "Correction after
the review of cfbcb240"): the saved-session retry now follows the effective proxy, not the preference,
so a request's pinned proxy no longer uses it up. Pushed, not built; F2 stays deferred. **Next: the
reviewer's review.** No GitHub build, no VPS test, no PR, merge or Phase 3 until the user says so.

**Earlier (2026-12-14, evening): the review of `65da80a1` is answered** (section 11.6, "Corrections
after the review of 65da80a1"): F4 pending on, F6 cancellation order, running count and cancelled-run
report, F6 refresh order, F3 initial check bound to the login and the proxy settings revision. One
commit each, pushed, not built. F2 stays deferred. **Next: the reviewer's review of these commits.**
No GitHub build, no VPS test, no PR, merge or Phase 3 until the user says so.

**Earlier (2026-12-14, later): the review of `a6ffaec0` is answered** (section 11.6, "Corrections
after the review of a6ffaec0"): F5, F6 (two findings), F3 (two), F4 corrected; F2's adapter deletion
reverted and F2 deferred (no safe ownership proof yet); the Linux runner's connector link fixed and the
F1 connection-manager tests added. Pushed, not built. **Next: the reviewer's review of these
commits.** No GitHub build, no live VPS test, no PR, merge or Phase 3 until the user says so.

**Earlier (2026-12-14): the Phase 2.1 VPS test is done (report: `udp-socks-test/PHASE2.1-RESULTS.md`,
outside the repo) and the fixes the reviewer decided after it are committed and pushed, not built.**
F6 (diagnostic DNS bypassing the proxy), F4, F5, F3 (plus the unreachable-proxy label), F1 and F2,
one commit each; O6 and O7 investigated, D1 accepted. Details, test results, limits and the proposed
retests: section 11.6. **Next: the reviewer's review of these commits.** No GitHub build, no further
disruptive VPS test, no PR, merge or Phase 3 until the user says so.

**Latest (2026-12-13, night): Phase 2.1 is built: run #31 succeeded. Next: the VPS test, only when the
user says so.** The seventh independent review (of `31ec4f13`) passed. Run #30 of it failed at moc
(`mainwindow.h`: the data member `isProtectionWarningShown_` sat under `private slots:`, from
`37f68b72`); with the user's go-ahead it moved to the `private:` data section (`cb890419`, the only
code change since the review; moc on all 17 Qt headers changed since run #29 clean, `mainwindow.cpp`
`/Zs` clean). **Run #31** (run id 49165619935, `cb8904192ce29fabf14f13a680e61973669b453e`, dev-mode,
39 min): build ~20 min; OpenVPN proxy smoke test passed (HTTP; SOCKS; SOCKS + `stdin`; UDP profile with
SOCKS and SOCKS + `stdin`); ctest **18/18 passed** (scopedpermits, openvpnproxyargs,
ovpndirectivewhitelist, shutdownawarewait, connectionattemptstrategy, connectionmanager,
emergencyconnectionattemptstrategy, ikev2connection, openvpnconnection, wireguardconnection,
ovpncredentialinliner, parseovpnconfigline, wireguardcustomconfig, firewallpolicy,
customconfiglocationinfo, proxyprotocols, proxyowner, proxysettings). `firewallcontrollerwin` is not a
CMake target, so CI does not run it (run locally, 6/6). **Installer artifact:**
`windscribe-proxy-fork-dev-mode-cb8904192ce29fabf14f13a680e61973669b453e` (id 16698678312, 41.5 MB zip,
sha256 `13a58227dd8145e8841085d050ce1a5352ae7948c66133b4ba04172b8f71c7aa`, expires 2027-01-12). Dev-mode:
unsigned, checks off, testing only. **Not done, waiting for the user:** VPS install and the Phase 2.1
test (helper restart, firewall pending states, invalid-proxy login, CLI), PR, Phase 3.

**Phase 2.1 (2026-12-13):** helper restart recovery, invalid-proxy login and CLI disconnect are
implemented and pushed (section 5.6a; plan revision 3 in `udp-socks-test/PHASE2.1-PLAN.md`), **not
built**. The first independent review of it (seven findings, `2678cc6`) is answered by the
corrections listed in section 9, item 16; the second (R1-R7, of `576f525`) by item 17 (5.6a,
"Corrections after the second review"); the third (A-D, of `4fbc1fb`) by item 18 (5.6a,
"Corrections after the third review"); the fourth (A1, A2, D of `ecb5900`; B and C passed) by
item 19 (5.6a, "Corrections after the fourth review"); the fifth (findings 1-4 of `6397b1f`) by
item 20 (5.6a, "Corrections after the fifth review"); the sixth (one finding, of `64419ef`) by item 21
(5.6a, "Correction after the sixth review"). **Next: another independent review** of those
corrections;
no Windows build ("start the build"), PR, VPS test or Phase 3 before it.

**Current (2026-12-12):** phases 1-3 of the proxy plan (rev. 2) are implemented and pushed, **not built
yet**. After five external audits (section 9, items 13-15 and the two before them), the reviewed and
approved revision is **`a442e46`** (the docs commit after `f9cd4bc`); the reviewer's own 72-case
regression run found no obsolete direct dispatch and no direct connection on it. All portable and Qt
tests pass on Linux (`tools/fork-linux-tests/run_all.sh`, section 7), including the connection-manager
(202), attempt-strategy (49) and OpenVPN connector (55) suites (Qt Test totals), which before only the
Windows CI ran, and the wsnet patch tests (57; the IPv6 one skips without IPv6 loopback).

**Built:** GitHub Actions run #28 (id `48968228227`) on `1fdc35f` (code identical to the reviewed
`a442e46`; only docs differ): **success**, finished 2026-12-12 12:46 UTC, all steps green (signing
skipped: dev-mode). Artifact `windscribe-proxy-fork-dev-mode-1fdc35f2e860e2cafd35fe5129b7ba2e7d69589d`
(id `16617325903`, ~41 MB). The user installed it and logged in without problems.

**VM test round done (2026-12-12, section 11.3):** on a Windows Server 2022 VPS (public address, no
LAN, RDP-only access) with run #28's build, Throne SOCKS5 `127.0.0.1:2080`, Exclusive split tunneling.
21 tests; every one that could run there passed, apart from the findings below. Main results:
- **OpenVPN UDP through SOCKS5 fails while Throne's core is an excluded app**, also with the firewall
  off: the split-tunnel bind-redirect callout (`callout_filter.cpp` ~662-696, upstream) rebinds every
  non-TCP socket of an excluded app to the physical adapter, so Throne's relay is on the adapter's
  address (dropped by the firewall's block-all when that is not a LAN address) and Throne's internal
  UDP hop to its Xray core at 127.0.0.1 fails (`WSAEADDRNOTAVAIL`). Fallback to TCP worked (error 28).
- **Setup that made UDP work, no code change:** `ThroneCore.exe` off in Apps, VLESS server IP in IPs &
  Hostnames. Relay on 127.0.0.1 (covered by the existing 127/8 permit), UDP connects with the firewall on
  and with Always On. So the planned relay permit (5.13) is **not needed** for this setup. **Not a
  general recommendation:** an IP/hostname exclusion applies to every program; with a shared CDN address
  it lets unrelated traffic bypass the VPN. Only for a dedicated server address (user guide).
- REALITY profile: OpenVPN UDP:443 got no answer (observed silence) while other UDP through the same
  profile worked; Automatic mode lost 30 s and all UDP (question 4 behaviour); manual UDP:1194 works.
  The profile uses flow `xtls-rprx-vision` (no mux); Xray's Vision flow refuses UDP/443 unless the flow
  is `xtls-rprx-vision-udp443`, the likely cause. Not confirmed (nothing in Xray's log at its level);
  not a proven server policy.
- Phase 1 (API via proxy, `NO_PROXY`, disconnect transitions), phase 2 errors, HTTP round, DNS leak
  checks: pass. Follow-up 1's race was not provoked (no API request in the disconnect windows).
- Not run: reboot/Always On at boot, helper restart, router-DNS outage, Allow LAN, network pull.

*(Kept for reference, done:)* the Windows build of exactly `a442e46`, with the same configuration as the last good
run #27 (`inputs[signing]=auto`, which builds dev-mode because no signing secret is set; section 8),
**only once the user says "start the build"** (a pasted review asking for it does not count). No code
changes before that build, and no SOCKS5 UDP firewall permit. Then monitor the run, report the run
URL, commit, results and artifact, and give the VM checklist (section 11.1). The VM finding that
started this work (after a disconnect with a proxy set, wsnet resolved `api.windscribe.com` in
plaintext via 1.1.1.1) is what phase 1 fixes.

**Follow-ups recorded after the fifth audit (do not do them before the build):**
1. *Curl transfers registered before the proxy change.* The documented limit (5.11, step 4) was
   reproduced by the reviewer: a direct request already handed to curl, but not yet connected, can open
   its direct TCP connection after `setProxySettings()` returned, if curl's worker runs before the event
   loop cancels it (no DNS involved). To be judged from the VM packet capture (11.1). If needed, a
   contained fix: when a proxy or refusal comes into force, mark the direct transfers in
   `CurlNetworkManager` for removal synchronously (under curl's mutex) instead of waiting for the loop.
2. *Possible shutdown deadlock (pre-existing, upstream code from `b90fe8f`, not reproduced).* The
   engine's whitelist-IPs callback (`engine.cpp` ~684) blocks the wsnet event loop on
   `waitConditionForOnHostIPsChanged_` until the engine thread runs a queued lambda. If
   `Engine::cleanupImpl()` (~940, engine thread) starts after the callback passed its `isCleanup_` check,
   it calls `WSNet::cleanup()`, which joins the event-loop thread, while that thread waits for the
   engine thread: a circular wait (symptom: the app hangs on exit). `isCleanup_` is a plain `bool` read
   from the wsnet thread. Fix idea: make it atomic, and wake/abandon the waiting callback (and clear the
   callback) before `WSNet::cleanup()`. The fork does not make it more likely (one extra whitelist
   update only when an obsolete request is moved to the proxy).
3. *Test-only data race.* Several wsnet patch tests assign `CurlNetworkManager::testHookBeforePerform_`
   (and similar hooks) while the worker may already be reading the `std::function` (e.g.
   `EngineProxyWaitsForAHandoffToCurlUnderWay`, `ResolverRestartBetweenRequestsDoesNotResendTheOtherApiLookup`,
   `QueuedApiLookupsAreNotSubmittedToTheNewServer`). Install the hook before starting the request and
   arm it through the synchronised `Rendezvous` state. Test build only; the app build has no hooks.

Earlier status (kept for history):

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

### 5.6a Helper restart inside a client's session (phase 2.1, run #29 finding 7.1)
- Stop (`helper.cpp`): unless Windows is shutting down or no client runs (`Utils::clientPresence`:
  `Windscribe.exe` from the helper's install directory; unreadable counts as running), every
  protection stays for the next instance: the main firewall **with** its split-tunnel permits (no
  all-zero connect status), the DNS baseline, the session DNS filter, the IPv6 block. The callout and
  driver stop, the helper's own routes are deleted, OpenVPN ends.
- Start (`applyFirewallStateAtStart`): Always On off and a client running (or unknown) → **keep for
  client**: nothing removed, mutating commands refused (`isAllowedWhileKeeping`), presence re-checked
  every 5 s; only a client found absent ends it (firewall off, then the session DNS filter and IPv6
  block: "session clean-up"). No client → as before, plus that clean-up.
- New commands (appended): `getHelperInstanceId`, `getProtectionReport` (`helper/common/protection_report.h`),
  `restoreClientState` (the client's last commands replayed in a fixed order through their own
  handlers; the firewall step must commit with every permit or it aborts and the kept rules stay).
- Client: `Helper_win` records the last parameters of each restorable command (connect status always
  without closing TCP sockets); the engine checks the report every 5 s and on reconnect
  (`protection_report::HealthCheck`), restores at once for a new instance or a keep, after two checks
  for missing protection in the same instance (BFE restart); rounds 0/2/5/10 s, then "not confirmed"
  (GUI notice; the kept rules stay). A lost pipe is retried for 30 s before the old exit dialog.
  `HelperBackend_win`: signals emitted outside its lock and connected queued; a watchdog cancels pipe
  I/O past 5 s (probe), 60 s (restore), 120 s (others) and the handle is discarded.
- Routes (`ip_routes.cpp`): each created route is recorded in a volatile HKLM key
  (`...\HelperOwnedRoutes`) and adopted again after a restart if still exactly in place; a route that
  could not be recorded is deleted again. `kAlreadyThere` routes are never recorded or deleted.
- `executeTaskKill` fallback ends only `windscribeopenvpn.exe` from the install directory;
  `-firewall_off` exits 1 unless every rule was removed.

Corrections after the first review (section 9, item 16):
- **Always On before any removal without a client.** The watcher and the retry decide with
  `effectiveBootSetting` (the registry value, "unreadable" while a write the client asked for is
  pending), read under `g_firewallOnMutex`. Absent + enabled: nothing removed, the keep ends; absent +
  unreadable: nothing changes, the keep goes on; only absent + disabled turns the firewall off. A
  removal decided without a client is re-checked at every retry (`isAbsenceTurnOff_`).
- **Presence is owner-bound.** `Helper::processClientRequests` records the pipe client's pid and
  creation time (`HKLM\...\HelperClientOwner\Owner`, volatile). With a record, the owner decides
  (gone, exited, or the pid reused: absent; a failed check: unknown); without one, the install-dir scan
  as before. A process walk that stops on an error (not `ERROR_NO_MORE_FILES`) is unknown.
- **Restore steps are checked.** Every handler reports whether it applied (split tunneling returns
  `setSettings`' result now). `RestoreProgress`: the firewall step runs only if connect status and split
  tunneling applied, and must commit with every permit (`requireComplete`); otherwise the rules in place
  stay and so does the keep. Split-tunnel filter syncs are held while keeping or restoring
  (`FirewallFilter::setSplitSyncHeld`), so nothing changes the kept rules piecemeal. The answer carries
  `isComplete`, the report after every step, `endsKeep` and the split confirmation taken after every
  step (not the connect status answer, which came before the split step). No firewall step is sent if
  the client never sent one: the firewall in place stays (an empty history is not a request to remove).
- **The report is checked against WFP.** `firewallRules` (every recorded filter id via
  `FwpmFilterGetById0`, both default blocks required; rules kept from a previous instance are
  `kUnknownSet`), `dnsBaselineRules`, `sessionDnsRules`, `ipv6Rules` (blocks enumerated in their
  sublayers), plus `appliedDigests`: per restorable command, an FNV-1a digest of the parameters the
  helper last applied completely. The client compares them with what it last sent; a mismatch, a
  missing check or an unreadable one is never healthy.
- **Health check.** Only a complete, current report of the same instance confirms (and resets the
  budget). Missing, malformed and unknown reports count as unconfirmed: "not confirmed" after 3 checks
  (15 s), never restored over. After the four rounds, a late restore every 12 checks (60 s). State
  `confirmed / restoring / not confirmed` reaches the GUI (dialog, and a "Protection confirmed" one when
  it clears), the tray tooltip (prefixed) and the CLI status (`Protection` line; Connection and
  Firewall marked "not confirmed"; IP hidden). The dialog no longer says the rules stay active nor
  suggests toggling the firewall.
- **Stale work after a restart.** `HelperBackend_win` probes the instance (`getHelperInstanceId`) on a
  reopened pipe before any other command, under its lock (`protection_report::InstanceGate`). Another
  instance, or one keeping rules, gets only queries and the restore until the engine reports it restored
  (`onInstanceRestored`); refused commands get an empty answer (logged). The restore carries their
  latest parameters (recorded before sending). Restore timers carry a generation: another instance, or
  another schedule, voids the older timers. The firewall controller's committed state is invalidated
  on a new instance. A tunnel recorded as connected whose adapter is gone (OpenVPN ended with the old
  helper) is replayed as "not connected" and the engine reconnects.
- **Process kill:** one handle for the path check and the termination, the wait result checked.
- **`-firewall_off`:** success only with the firewall, IPv6 block, session DNS, baseline and callout
  objects all removed (`isFirewallOffComplete`); the callout removal is one transaction.
- **Routes:** a recorded route whose lookup fails transiently is kept and retried
  (`planRecordedRoute`); ledger reads stop after 8 consecutive errors and are retried.

Corrections after the second review (section 9, item 17; R1-R7):
- **R1, a delayed clean-up belongs to its session.** `PendingFirewallWork`: `onFirewallOn`, `onRestored`
  and the user's `requestTurnOff` clear a pending session clean-up; `onRestored` also cancels a pending
  absence turn-off. Every retry re-checks the boot setting **and** presence (the retry reads presence
  only while Always On is disabled; otherwise unknown): Always On or a client present cancels the
  clean-up or adopts the firewall (no turn-off); unknown presence or an unreadable/pending setting
  defers; only disabled + absent removes.
- **R2, an ignored DNS disable is never replayed.** The helper answers `kIgnored` (not `kApplied`) to a
  non-owner's disable and records nothing. `Helper_win` records a DNS enable/disable for the restore only
  if `protection_report::SessionDnsIntent` (the same `DnsLeakFilterOwnership` rules, kept across helper
  restarts) accepts it, whatever the helper answered (ignored, refused by the gate, lost): a connector's
  late release while the engine owns the filter never becomes a disable in a fresh helper.
- **R3, filter-by-filter verification.** The session DNS filter and the IPv6 block record the ids of
  every filter their last committed rebuild added (each block rule: the outbound and the inbound filter),
  and the report looks each one up (`Utils::lookupFilterIds`, `protection_report::checkRecordedRuleSet`):
  any id gone, a block rule recorded with fewer than two filters, or fewer block rules than the plan has
  → missing; a failed lookup → unreadable; a known empty plan → verified; a set this instance did not
  build (kept from a previous one) → unknown until rebuilt. `checkInstalledBlocks` (a count) no longer
  verifies anything.
- **R4, exclusions and reconnect.** An excluded program that exists but could not be identified fails
  the split step (`isSplitStepApplied`), so the restore does not run the firewall step and the kept rules
  stay. The engine no longer reconnects a tunnel lost with the restart when the restore is taken: it
  waits for a confirmed report (`ReconnectAfterRestore`, once; cancelled by a disconnect or a new connect).
- **R5, first handshake and lost pipe.** The first pipe of the client is probed like a reopened one
  (`InstanceGate::onFirstConnection`): nothing but queries and the restore goes before the instance is
  known, and the instance found is this client's. A reconnect before any instance was known needs a
  restore. The engine adopts a first report only if it is from that same instance. On a lost pipe the
  engine marks the protection "restoring" at once and voids a planned restore; the frontend escalates to
  "not confirmed" 15 s later on its own timer (`ProtectionDisplay`), whatever the engine thread is doing.
  While not confirmed, the main window's connection badge shows the state instead of ON and the protocol,
  the tray tooltip is replaced (not prefixed), and the CLI's Connection line shows it instead of
  "Connected". Disconnect stays available.
- **R6, login.** A blocked session login is retried also when its result arrives (the proxy may have
  been fixed before), once (`takeRetry` consumes it). An ambiguous blocked result no longer drops held
  credentials (`shouldDropCredentialsOnBlocked`); a token result with no credentials held is discarded
  (`hasCredentialsForToken`) instead of asserting and dereferencing null.
- **R7, recovery results.** The baseline is removed only with both its sublayers gone (the first
  version's included, `isBaselineRemovalComplete`); a sublayer delete that fails (other than "not found")
  aborts and reports failure in the session-DNS and baseline paths. `-firewall_off` prints what was
  removed and also confirms that the main firewall, IPv6, session DNS, baseline and legacy sublayers are
  gone from Windows before reporting success.

What the tests guarantee (portable, run without Windows) and what still needs Windows:
- Tested: the policy decisions above (`scopedpermits.test.cpp`: R1 retry/supersede cases, R2 intent and
  replay, R3 every reviewer case, R4 split step and reconnect wait, R5 gate and display deadline, R7
  results; `proxysettings.test.cpp`: R6 early correction, overlapping attempts, abandoned captcha, late
  token, logout), and the reviewer's own four assertions.
- Not yet checked on Windows (no build until "start the build"): the WFP ids recorded and looked up in
  `dns_firewall.cpp` / `ipv6_firewall.cpp` against a real BFE (delete one filter by id, expect
  `sessionDnsRules`/`ipv6Rules` missing); a real unresolvable excluded program; the reconnect after a
  service restart waiting for confirmation (and not stalling: the replayed "not connected" status must
  still confirm); the badge, tray and CLI texts; `-firewall_off` with a client running.

Corrections after the third review (section 9, item 18; A-D):
- **A, a user's firewall off is never trapped.** The direct off is still refused before the restore
  (a stale off or a reset cache must not remove what a new instance kept), but it is recorded and the
  engine starts the restore at once; in `restoreClientState` a `firewallOff` step runs whatever the
  connect-status and split steps returned (`RestoreProgress::shouldRunFirewall(isRemoval)`; a
  `firewallOn` still needs them), and its removal ends the keep. The restore carries only the client's
  latest firewall request to the instance it was built for. `Helper_win::firewallOff` returns removed /
  pending / not sent (an empty or malformed answer is "not sent", no longer success);
  `FirewallController_win` commits "off" only when removed, otherwise invalidates its committed state so
  the next on/off is sent. The engine (`turnFirewallOff`, every user and Automatic path) reports the
  firewall **on** until removed, and claims off only from a confirmed report of the current instance
  that finds the firewall absent while off is still wanted (`FirewallOffConfirmation`, checked at every
  5 s poll and restore result).
- **B, automatic attempts wait for the recovery.** `ConnectionManager::startAttempt` holds an attempt
  it starts on its own (state Reconnecting: a redial after the connector exited, a retry, a failover)
  while the helper is unreachable, a restore is required or the protection is not confirmed
  (`shouldDeferAutomaticAttempt`), before the attempt gate and before anything reaches the network
  (no DNS error is raised for it). The engine resumes it once on a confirmed check
  (`resumeDeferredAttempt`); otherwise the explicit reconnect runs (`reconnect()` now says whether a
  dialed connector existed). A disconnect, a new connect request or the end of the session cancels it.
  A user's connect request is not held.
- **C, a second restart retargets at once.** A restore answered by another instance
  (`isRestoreAnsweredByAnotherInstance`) is not counted as a failed round of the old one: the next check
  runs at once against the instance that answers. `InstanceGate::onRestored` (under the backend lock)
  refuses an acknowledgement for any instance but the one the pipe was last probed on, or while a probe
  is due; the engine publishes success (known instance, gate, reconnect) only when it is accepted.
- **D, logout ends login work.** `Engine::cancelLoginWork` (logout): `LoginWork::cancel` (a new
  generation, the session retry and attempts in flight forgotten), both credential objects dropped, the
  connectivity wait retired. Its completion checks the generation; a captcha answer or token result
  with no credentials held is ignored (no assert). wsnet drops results of requests made before a logout
  (its session epoch). The once-only session retry is unchanged.
- Also: `helper_win.cpp` includes `netioapi.h` (`MIB_IF_ROW2`/`GetIfEntry2`, used since round 1, did
  not compile with this build's flags; found by a syntax-only check against the configured build).
- Tested: `scopedpermits.test.cpp` (A: refused off, replay with unresolved app, removal ends the keep,
  empty reply and pending removal not claimed, claim only from a confirmed absent report; B: connector
  loss before and after a partial restore, resume once, disconnect cancels, user request not held;
  C: A -> B -> C retarget and a late B acknowledgement), `proxysettings.test.cpp` (D: logout through
  `LoginWork::cancel`, stale connectivity/token/captcha, a new attempt before the old completion, the
  retry still once). Not on Windows yet: the off path through a real refused pipe and restore, the
  held redial through a real service restart, the reconnection time cap while held (it can end the
  session with "reconnection timeout", which stays fail-closed).

Corrections after the fourth review (section 9, item 19; A1, A2, D; B and C passed and are unchanged):
- **A1, off is confirmed from the report's own firewall fields.** The engine compared the report's
  `firewall` (a `FirewallStatus`: 1 when off) with `Check::kAbsent` (4, the value of `firewallRules`),
  so a real off report never matched; and it waited for the overall protection to be confirmed, which
  an unidentifiable excluded program prevents. Now `isFirewallRemovalVerified` (protection_report.h)
  checks, on the report of the current instance (`knownInstanceId`, keep ended): status off (read from
  Windows: the sublayer not found), rules absent, the DNS baseline gone (`dnsBaselineRules` absent),
  nothing pending, and the firewall command this instance last applied completely being the off this
  client last sent (the same digest). `onFirewallOffReport` is what the engine calls at every poll and
  restore result; the overall "not confirmed" warning stays separate. The report's wire order is one
  list now (`protection_report_io.h`, used by the helper's writer and the client's reader), as is the
  status-to-rules conversion (`firewallRulesCheckForStatus`).
- **A1, no optimistic UI.** A GUI click no longer sets the firewall state (`FirewallStateHelper`); only
  the engine does. The engine reports an off waiting for confirmation (`firewallOffPendingChanged`;
  the firewall stays reported on meanwhile); the IPC server and windscribe-cli decide from the
  established state and that flag (`types/firewallrequest.h`): an on request is never taken for
  "already on" while an off waits, and is forwarded; an off already waiting is not resent. The CLI's
  status shows "On (off requested, not confirmed yet)"; its acknowledgement says "requested", not "is
  on/off". (A 30 s wait for a "blocking" `firewall off` was added here too, but the parser makes both
  firewall commands non-blocking and rejects `--blocking`: it was unreachable, and the fifth review's
  correction removed it. Exit 0 means the request was received, nothing more.) The DNS filter kept after a proxied session goes when
  off is confirmed (the existing `firewallStateChanged(false)` handler), not before.
- **A2, a pending off survives refreshes.** `FirewallController` records an off asked for since the last
  on (`isFirewallOffRequested`); `isOnForRefresh()` is false then, so a location or whitelist update
  (`firewall_policy::shouldSendFirewallOn`), leaving a connection (`leaveConnection`) and the connected
  rules no longer resend `firewallOn` (which `Helper_win` would record over the off for the replay).
  Actual on requests supersede it: the user's, and Automatic mode's own before/after connection.
  Always On never asks for off, so nothing changes there. A fresh off that was not sent goes ahead of
  the restore rounds' delays and the late-restore spacing, once per request
  (`HealthCheck::onRemovalRequested`; a restore already scheduled is replaced by one now); a lost or
  unreadable helper keeps its own bounded recovery.
- **D, a captcha answer is bound to its challenge.** The token result that asks for a captcha opens a
  challenge for the current attempt (`LoginWork::onChallengeShown`); its id goes with
  `captchaRequired` to the GUI and, through the IPC state, to the CLI, and comes back with the answer
  (`continueWithCaptcha(challengeId, ...)`, now queued onto the engine's thread). `answerCaptcha` sends
  only for the challenge still open, once: not after a logout, not for an attempt that replaced it (one
  waiting for its token included), not after a newer challenge. Token requests go one at a time
  (`requestToken` / `onTokenResult`; wsnet's results carry no attempt and it takes one at a time): an
  earlier attempt's result is ignored and the waiting request is sent then; a logged-in logout, whose
  wsnet logout drops what was in flight, frees the slot. The connectivity callbacks retire only their
  own wait; logout also clears a session login deferred until online.
- Tested: `scopedpermits.test.cpp` (a report built as the helper builds it, written and read through the
  shared field order: one off transition with the exclusion unresolved then resolved, the overall
  verdict still incomplete; stale instance, no current instance, pending removal, unreadable status,
  baseline in place, another command, superseded off, lost and cut-short replies all rejected; the
  removal restore ahead of exhausted rounds and round delays, once), `firewallpolicy.test.cpp` (a
  refused off through refreshes, teardown and exhausted retries, then the replay; an explicit on before
  the replay wins; Always On unchanged; the kept DNS filter goes exactly at confirmation; the CLI and
  IPC decisions), `proxysettings.test.cpp` (late answers after logout and with a newer login waiting
  send nothing and keep its credentials; the current answer sends once; a newer challenge replaces the
  old; token results one at a time; the once-only session retry). The Qt suites were also built and
  run on Windows (MSVC, the static Qt) this time: firewallpolicy 45, proxysettings 32 and 39 (CLI).
  Not checked: the IPC's real binary archive of the report (the test uses a tagged stream with the same
  order contract), the GUI toggle while an off waits (it shows the firewall on; a click asks for off
  again, and an on request while it waits comes from the CLI), and everything that needs Windows
  running (section 10).

Corrections after the fifth review (section 9, item 20; findings 1-3 fixed, 4 corrected in the docs and
the dead code; the accepted restore, DNS ownership, challenge id and deferred reconnect behaviour
unchanged):
- **1, an on that the helper did not confirm is not shown on.** `Engine::firewallOnImpl` and both
  Automatic paths (before and after connecting) emitted `firewallStateChanged(true)` whatever the
  helper answered; `Helper_win::firewallOn` returns false for an absent firewall, a partial one and a
  lost (empty) reply alike. Now they all go through `reportFirewallOnRequested`: on is claimed only when
  `firewall_policy::isOnApplied` (the controller committed this on: answered true, no off since).
  Otherwise nothing is claimed (not on, and not guessed off): what was established stays shown, and the
  on is reported pending (`firewallPendingChanged(isOffPending, isOnPending)`, the state's
  `isFirewallOnPending_`, the CLI's "... (on requested, not confirmed yet)"). A check runs at once. It is
  confirmed, once, by an update the helper applies completely (`confirmFirewallOnIfApplied` after
  `updateFirewallSettings` and the connected rules) or by a report of the current instance
  (`isFirewallOnVerified`: status on, every recorded filter, the DNS baseline in place and verified,
  nothing pending, and this client's last `firewallOn` the command applied: a reply lost after the
  helper applied it is confirmed this way). An off supersedes a pending on, an on a pending off. The
  CLI and the IPC server never answer "already on" while an on waits: another on is a real retry, and
  an off goes through (the firewall may be partly in). In the off path the engine no longer claims on
  either (it kept what was established).
- **2, a failed DNS baseline removal is not reported as done.** `runFirewallAction` ignored
  `setBaselineEnabled(false)`, and `verifyBaseline` returned absent as soon as the baseline was disabled.
  Now the result goes to `PendingFirewallWork::onBaselineRemoved`: until both sublayers (the current and
  the first version's) are gone, the work is pending (`isPending`, the report's
  `isFirewallWorkPending`), `firewallOff` answers not off and records no applied digest, and the
  periodic retry removes it again (`kRetryBaselineRemoval`, the baseline only; the session clean-up
  keeps its own revalidation). A disabled baseline is read back from Windows: `removedRuleSetCheck`
  gives absent only when no removal failed since and both sublayers read as gone; otherwise
  `Check::kNotRemoved` (new value 5) or unreadable. When a retry completes an off that was answered not
  off, `PendingOffRecord` records it as applied then, once (before, an off whose removal failed at
  first was never recorded); a `firewallOn` supersedes it and stops the retry. The session DNS filter's
  lifetime is unchanged.
- **3, one kind of credentials per attempt.** A login whose token failed kept its credentials; a signup
  after it (back to Welcome without a logout) then had its token and captcha sent with the login's,
  because both the token handler and `answerCaptcha` preferred the login's. Now `LoginWork::begin(kind)`
  records the attempt's kind, `loginImpl` drops a signup's credentials and `signupImpl` a login's, a
  final token failure (no connectivity, no API, a malformed or invalid answer, rate limited) retires the
  attempt's credentials (`retireLoginCredentials`), and `tokenContinuation` / `answerCaptcha` continue
  only the attempt's own kind. A token result that is discarded retires its attempt from the session
  queue (`LoginWork::onTokenSent`, `SessionLoginRecovery::retire`), so it is not taken for a later
  login's result. Also fixed: a signup without a captcha went out with an empty token
  (`signupCredentials_->authToken` was never set on that path); it uses the token just received.
- **4, the CLI firewall commands do not wait.** See the A1 note above: the unreachable wait is removed;
  an off already waiting is reported and left. For the VPS, check removal separately (the status line
  over several polls, and Windows' own filters), not from the exit code.
- Also: `initHelperInstanceId` assigned a wide string to a narrow one (warning C4244, an error under the
  helper's warnings-as-errors build, from phase 2.1); it narrows each (ASCII) character explicitly. Every
  changed source in the branch was compiled with the configured build's flags (`/Zs`): clean.
- Tested: `scopedpermits.test.cpp` (firewallOff, its retry and the report as process_command runs them,
  each baseline sublayer failing in turn: not off, pending, not shown absent, no digest, not verified;
  the retry completes it and publishes it once; a superseding on stops it; a main firewall removal
  completed by a retry is recorded then; `removedRuleSetCheck`), `firewallpolicy.test.cpp` (absent,
  partial and lost-reply ons: not shown on, pending, retried, confirmed once by an update or a verified
  report of the current instance only; on and off superseding each other; the CLI and IPC decisions),
  `proxysettings.test.cpp` (login failed then signup and the reverse, with and without a captcha, and
  a replacement before the first token returned: only the attempt's own kind is sent, with its own
  token; a discarded token result leaves the queue so the session retry stays unambiguous). Windows
  (MSVC, static Qt): firewallpolicy 46, proxysettings 34 and 41 (CLI). The reviewer's diagnostic, built
  here before and after (adapted to the new signatures): the failed on is no longer reported on, the
  failed baseline removal is not verified until its retry, the signup after a failed login sends the
  signup. Not checked: the GUI toggle while an on waits (it shows what was established, without a
  pending look), and everything that needs Windows running (section 10).

Correction after the sixth review (section 9, item 21; the fifth review's fixes passed and are unchanged):
- **An off after an unconfirmed on is sent.** A confirmed off, then an on the helper did not confirm
  (partly installed, absent, or applied with the reply lost: `Helper_win::firewallOn` false), then off
  again on the same instance: `FirewallController_win::firewallOn` did not commit the failed on, so the
  committed state was still the first off, and the second off compared equal and answered "removed"
  without calling the helper. The rules stayed, `Helper_win` never recorded the off (a restore would
  replay the on), and the app showed off. Also after a verified report had shown the on (the engine's
  display, not the controller's cache). Now a firewallOn the helper did not apply completely
  invalidates the committed state (`invalidateCommittedState`, as an unconfirmed off already did): the
  next firewallOn or firewallOff is sent whatever it is. A second off that is itself refused or pending
  stays pending through `FirewallOffConfirmation` (not cleared by the first one). A genuinely redundant
  off (confirmed off, then off) still skips the helper. The base class's static-IP port cache has its
  own flag now (`isPortsInitialized_`): it used to set `bInitialized_`, which would have revalidated an
  invalidated firewall state (every platform overrides `whitelistPorts`, so only a direct call reached
  it).
- Tested: `firewallcontrollerwin.test.cpp`, a new Qt suite that compiles the real
  `firewallcontroller_win.cpp` against a scripted helper (`tools/fork-linux-tests/stubs/fwwin`, found
  before the real `engine/helper/helper.h`; it records the replay intent before answering, as
  `Helper_win` does): the second off reaches the helper and the replay's intent ends off (partial,
  lost reply, absent, and after a verified on report); a second off refused or pending stays pending
  and a third is sent; the redundant off skips the helper; the port cache does not revalidate. Against
  the unfixed controller three of its four tests fail, and the port test fails with only the controller
  fixed. It runs in `run_all.sh` (3b) and was built here with MSVC and the static Qt (6 passed); it is
  not a CMake target (it replaces the helper, which the engine library links). The reviewer's
  reproducer, built here: before `secondOffCalls=0 claimedRemoved=1 installed=1 replayOn=1`, after
  `secondOffCalls=1 claimedRemoved=1 installed=0 replayOn=0`. Rerun unchanged: helper suite,
  firewallpolicy 46, proxysettings 34 and 41 (CLI), the round-2, round-3 and round-5 diagnostics.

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

### 5.11 API requests through the proxy without local DNS (phase 1)
- wsnet is fetched at the exact 1.5.43 commit (`544a5365…`) and patched at configure time:
  `cmake/fetch_wsnet.cmake` (`GIT_CONFIG core.autocrlf=false core.eol=lf`, `UPDATE_DISCONNECTED`,
  `PATCH_COMMAND` → `cmake/apply_wsnet_patches.cmake`, idempotent: an applied patch is skipped, one that
  neither applies nor is applied stops the build). Patches: `cmake/wsnet-patches/0001-proxied-requests-no-local-dns.patch`
  `0002-certificate-refusal-is-reported.patch` (11.22), `0003-new-login-attempts-and-proxy-changes.patch` and
  `0004-encrypted-dns.patch` (11.29), `0005` and `0006` (11.30), in this order (details in `cmake/wsnet-patches/README.md`).
- In wsnet: one proxy decision per request (`RequestData::proxy`, snapshot at `executeRequest()`), which
  only gets stricter: when a proxy or refusal comes into force (tunnel down → the engine sets the proxy
  again), DNS-pending unproxied requests go through the proxy at once and unproxied requests already in
  curl are stopped with an error (`moveUnproxiedRequestsToProxy`); proxied requests are never moved off
  their proxy. The transition is complete when `setProxySettings()` returns on the wsnet event loop: the
  curl worker holds its mutex across the whole transfer step, so a cancelled direct handle takes no
  further step (no new connection, no more data); a request curl had already finished keeps its real
  result (copied from curl's message before the handle is removed). A cancelled DNS lookup sends nothing
  more once `cancel()` has returned: every c-ares step that can send runs under a gate that `cancel()`
  also takes (so it waits for a step in progress), and the worker checks for cancellations after each
  `poll()` before processing timeouts/events. Queued: never submitted; submitted: `ares_cancel` + the
  other lookups resubmitted to the DNS servers configured now (checked every 100 ms while queries are
  outstanding). `DnsCache` cancels its lookups outside its mutex (cancelling under it deadlocked against
  a delivering resolver during `WSNet_impl` destruction). Shutdown hangs in
  `~CurlNetworkManager`/`~DnsResolver_cares` fixed.
- Proxy transition order (fourth audit): the public `setProxySettings()` now does its DNS part on the
  engine's thread before returning: the new decision applies to new requests, and every pending lookup
  of a request waiting to go direct is cancelled as one group (`DnsResolver_cares::cancelTogether`: the
  resolver's gate is held from the first to the last cancellation). The engine calls it before
  `setDnsServers()` on disconnect, reconnect and emergency disconnect, so no API lookup is pending or
  resent when the disconnected state's DNS servers take effect. Moving the requests (proxy, refusal,
  stopping direct transfers) stays on the event loop and is complete when that posted step has run;
  until then a direct transfer already in curl can advance (no DNS). Before: lookups were cancelled
  one by one on the event loop after the new servers were already installed, so a resolver restart
  could resend a second API lookup to them (reproduced with real c-ares).
- Final hand-off to curl (fifth audit): transitions are numbered; a direct request is handed to curl
  only after its decision is checked again, under the same lock `setProxySettings()` takes, after the
  whitelist-IPs callback (which blocks the event loop until the engine thread has updated the
  firewall). So no direct request decided before the call is handed to curl after it returns, also
  after "proxy, then none" quickly, for fresh and cached DNS answers and pinned IPs. An obsolete one goes
  through its transition (proxy or refusal) and removes the whitelist entries it alone had added. A
  posted transition moves only requests decided before it. Proxied requests
  skip `DnsCache::resolve`, no `CURLOPT_RESOLVE` with an empty list, `CURLOPT_NOPROXY ""`,
  socks5→socks5h / socks4→socks4a, connect timeout 5 s capped by the request's; a set but malformed
  proxy address refuses the request (`CURLE_COULDNT_RESOLVE_PROXY`). Pure rules in the patch's
  `src/httpnetworkmanager/proxypolicy.h`. Fronting (`sniUrl()` + `Host:`) and ECH unchanged.
- Engine: `ProxySettings::curlAddress()` gives `socks5h://` for SOCKS, brackets IPv6 literals
  (`http://[::1]:2080`) and gives `blocked:invalid-proxy-settings` for an enabled but invalid proxy.
- `overrideIp` callers: wsnet `pingmethod_http.cpp` (HTTP ping) and engine `httpprobes.cpp` (diagnostic
  probes); through a proxy both go by host name. Neither relies on the pinned IP for security (TLS
  verifies the name). Unchanged.
- Tests: `tools/wsnet-patch-tests/` (57 Google Test tests: proxied requests, proxy transitions, curl
  cancellation windows and completion results via test-only hooks, real-c-ares resolver submission
  counts against fake DNS servers on 127.0.0.77/78/79:53 (needs root): late and paused cancellations at
  the retry deadline, `cancel()` waiting for a step in progress, repeated cancellations, restart to the
  current servers, `DnsCache` destroyed during a delivery, group cancellation, proxy transitions with
  two API lookups (held between requests, refusal with a slow caller, queued lookups, requests queued
  before the engine's call, close-together calls, destruction), the final hand-off with a blocking
  whitelist callback (proxy, refusal, proxy-then-none, cached answer, pinned IP, whitelist clean-up,
  lock held across the hand-off, older transitions vs newer requests), shutdown stress; the IPv6 one skips without IPv6 loopback: real libcurl, fake resolver, fake HTTP/SOCKS5
  proxies on 127.0.0.1). wsnet's own suite is not public (its `src/private` is missing from the public
  repo), so the plan's "wsnet tests" live here. Not run by the Windows CI (POSIX sockets); the CI build
  compiles the patched wsnet with MSVC.

### 5.12 SOCKS5 with OpenVPN TCP; an invalid proxy is never "no proxy" (phase 2)
- GUI offers "SOCKS5" (stored name stays "SOCKS"); Auto-detect hidden. Proxy Settings shows a warning
  while the selected proxy is invalid.
- `ProxySettings::validity()` (`kInvalidAddress/Port/Credentials`); `validate()` keeps an invalid HTTP/SOCKS
  proxy (resets only Auto-detect and unknown enum values; clears a disabled proxy's fields).
  `ProxyServerController` keeps it too. `ConnectionManager::startAttempt` fails with
  `kProxySettingsInvalid` (25) before anything runs; API requests are refused by wsnet (marker above).
  INI (Linux CLI, `fromIni`): `ProxyMode` accepts None/Auto-detect/HTTP/SOCKS/SOCKS5 in any case; an
  invalid or unknown proxy selection keeps a valid proxy already in place, otherwise (first start, or
  previously none) it is kept and blocked, never "no proxy". SOCKS credentials: at most 255 UTF-8 bytes
  each (HTTP: 255 characters, as upstream). The GUI stores the proxy address trimmed.
  `FirewallExceptions`: `isProxySet()` now means "a proxy is selected" (`isProxySelected_`), so an invalid
  proxy keeps the proxied (narrower) not-connected exceptions; its non-IP address is not permitted.
- Credentials: `executeOpenVPN` IPC gets `bool socksAuth` after `socksPort` (all three helpers; macOS
  helper `CFBundleVersion` 179). The helper passes `--socks-proxy addr port stdin` only with a username
  (`src/helper/common/openvpn_proxy_args.h`); the engine answers `'SOCKS Proxy'` prompts like HTTP ones
  (`connectors/openvpn/proxycredentialprompt.h`; password never logged).
- Probe (`OpenVPNConnection::finishPrepare`): for SOCKS the pure `engine/proxy/socks5handshake.h` runs the
  one method OpenVPN will use (`05 01 00`, or `05 01 02` + RFC 1929 with a username); refusal →
  `kProxyHandshakeFailed` (26), hard stop; closed before OpenVPN starts.
- Helpers refuse to start OpenVPN for an invalid proxy (was: dropped it silently → direct), and the
  Windows helper refuses DCO with a proxy (`openvpn_proxy_args::check`). Stale "wintun" comments fixed.
- CI: the OpenVPN smoke test also starts the packaged OpenVPN with `--socks-proxy … [stdin]`.

### 5.13 OpenVPN UDP through SOCKS5 (phase 3; on by default since the T0 corrections, at the owner's request)
- Off switch: line `ws-no-openvpn-udp-over-socks` in Advanced Parameters (`windscribe_extra.conf`), read by
  `ExtraConfig::isOpenVpnUdpOverSocksEnabled()` (Windows only, false elsewhere), once per connect request
  into `OpenVpnSessionParams::isSocksUdpEnabled`. Off: identical to phase 2. (Up to build #35 it was off, and the
  line `ws-openvpn-udp-over-socks` turned it on; that line is not read any more.)
- Pure policy `engine/proxy/proxycarriage.h`: `canCarry` (HTTP → TCP; SOCKS5 → TCP, + UDP with the flag
  and an IPv4 proxy address), `keepsInWalk`, `hasTcpAfter`, `positionBeforeNextTcp`. Used by the auto
  walk (new ctor arg `proxyCarriesUdp`), the custom-config walk (`isProxied`, `proxyCarriesUdp`,
  `isUdpDropped_`), the factory (new trailing `isSocksUdpEnabled = false` on the interface), the CM gate
  and `OpenVPNConnection::isProxyForwarded`. HTTP + UDP stays `kProxyRequiresTcp`.
- UDP probe: after the handshake `05 03 00 01 00 00 00 00 00 00`; reply must be REP 0 with an IPv4 relay,
  not 0.0.0.0, port ≠ 0 → else `kSocksUdpUnavailable` (27). No reply (probe timeout) or the connection
  closed while the UDP reply is awaited is `kSocksUdpUnavailable` too (`socks5::silentEnd`); silence
  during the greeting or login stays `kProxyHandshakeFailed`.
- No answer through the relay: OpenVPN's "TLS key negotiation failed to occur" line only (not the
  generic "TLS handshake failed", which also follows certificate errors), or the connect timeout of a
  SOCKS UDP attempt → `kSocksUdpNoResponse` (28). Further UDP failures while the attempt is already
  being retired are ignored (OpenVPN logs one timeout as two lines; the second must not turn the
  pending TCP fallback into an error).
- Fallback (`ConnectionManager::handleSocksUdpFailure`, `classifyPrepareError(err, auto, hasTcpFallback)`):
  drop the remaining UDP attempts (`IConnectionAttemptStrategy::dropRemainingUdpAttempts`) and move on to
  OpenVPN TCP through the same proxy (auto walk; imported profile: next TCP remote in file order);
  manual UDP or a UDP-only profile → the error; dead proxy / wrong method / bad login → hard stop.
- **Not implemented: the firewall permit** for OpenVPN's UDP to the relay (plan 5.3.6). TODO in
  `OpenVPNConnection::onSocksProbeData`. Planned shape: only the `windscribeopenvpn.exe` app id, outbound
  UDP IPv4, `FWP_CONDITION_FLAG_IS_LOOPBACK`, `ALE_AUTH_CONNECT_V4`, only during a SOCKS UDP session, with
  lifecycle tracking. Do not copy the connecting-IP permit (`firewallfilter.cpp` permits `svchost.exe` and
  `System` too). **VM result (11.3):** the relay sits on a non-loopback address only when Throne's core is
  an excluded app, and then Throne's UDP is broken anyway (bind redirect), so the permit alone fixes
  nothing. With the core not excluded the relay is on 127.0.0.1 and the existing localhost permit covers
  it. Traffic to the PC's own adapter address is local traffic (dropped at ALE connect with source =
  destination = the adapter address), so the planned loopback-flag shape should match if ever needed.
- Refusal text (Phase 1, C2): the engine picks the refusal from the request's carriage policy
  (`proxy_carriage::refusalFor`): `kProxyRequiresOpenVpn` ("only OpenVPN (UDP or TCP)") when the proxy is
  SOCKS5 on an IPv4 address with the flag on, else `kProxyRequiresTcp`. Which attempts are refused is
  unchanged. Tests: `proxyprotocols` (refusalFor), `connectionmanager`
  (`testProxyRefusalWordingFollowsCarriage`, data-driven: HTTP, flag off/on, IPv6 proxy, WireGuard,
  IKEv2, imported profiles; `testEmptyWalkUnderUdpCapableSocksSaysOpenVpn`).
- Proxy-owner warning (Phase 1, C1, Windows): on an OpenVPN UDP attempt through a loopback IPv4 SOCKS5
  proxy with Exclusive split tunneling active, `Engine::findExcludedProxyApps` looks up the process
  listening on the proxy port (`proxy/proxyowner_win.cpp`: exact or wildcard listener, table read
  twice; 8.3 names expanded only for paths with '~' on a local fixed disk, so a stale network share
  never blocks the engine thread) and compares it with the enabled excluded programs
  (`proxy/proxyowner.h`, pure). Only when every owner is excluded and the exemption (5.14) is not in
  place: a log warning and one GUI notice per distinct finding (`OnceGate`). Lookup failure, ambiguity, no listener: logged only. The attempt and
  the exclusions never change. A non-loopback relay from a loopback proxy is logged as a clue (the
  probe's association is not OpenVPN's). Tests: `proxyowner` (portable), `connectionmanager`
  (`testAttemptSignal*`). Checked live on the VPS against Throne's listener (core excluded,
  8.3 spelling: excluded; only the GUI excluded: not excluded).

- **Restart protection (11.18):** OpenVPN's soft restart (SIGUSR1) can open the SOCKS control connection to the
  VPN server's address (OpenVPN issue 379). Two independent layers, for UDP over SOCKS only:
  - helper: `--remap-usr1 SIGHUP` on the command line (`openvpn_proxy_args::args`), so a restart forgets the
    remembered addresses and can only start at the proxy;
  - client: one `hold release` per process (`OpenVPNConnection::sendHoldRelease`); the pause of a restart is
    answered with `signal SIGTERM` (`stopAtRestartPause`), and ConnectionManager (unchanged) reconnects with a new
    process. The kill timer (10 s) runs from `RECONNECTING` on, also after a wake.
  - Launched by its own helper command, `executeOpenVPNSocksUdp`. An older helper does not know it and launches
    nothing; a UDP config with a SOCKS proxy through `executeOpenVPN` (an older app) is refused.

### 5.14 The local proxy's UDP redirect exemption, "Rule S" (phase 3)
- Why: the split tunnel driver rebinds every UDP socket of an excluded program to the physical adapter when
  it is opened (`ALE_BIND_REDIRECT`), loopback ones too. TCP is redirected at connect and skips local
  destinations, so OpenVPN TCP through an excluded Throne works and OpenVPN UDP did not.
- What: a PERMIT for app id + UDP at the same layer and sublayer, weight above the callout's
  (`callout_filter.cpp`). IPv6 too when that redirect is installed: both or neither. Nothing is permitted
  that the firewall or the anti-leak blocks stop: their filters are at other layers and unchanged.
- Helper command `setUdpRedirectExemption(apps)`; empty removes. Accepted only for excluded programs in
  Exclusive mode during a VPN session (`scoped_permit::mayExemptFromUdpRedirect`), all of the list or none.
  Answer (`common/udp_redirect_exemption.h`): what Windows has, read back. It is also the last field of the
  connect status answer. It is not part of `isSplitTunnelConfirmed`: it never ends a session.
- Transactions (`split_tunneling/filter_transaction.h`, pure): begin, every remove and add, commit and
  rollback are checked, and the result is read back. A commit that cannot be confirmed is *unknown*:
  everything is removed and built again, and nothing is assumed installed. A failed step never makes the
  next request look "unchanged". A leftover transaction on the engine handle is ended first
  (`FwpmWrapper::beginTransaction`). A build that is not done is made once more, without the exemption if
  only that prevented it.
- If the filters could not be replaced and Windows confirmed that nothing changed, the previous ones stay
  and the request still counts as failed (the next one, or the client's restore, tries again). Not when
  they are stale (`scoped_permits::mayKeepSplitTunnelFilters`): another mode, another redirect target (the
  physical adapter's addresses in Exclusive mode, the tunnel's in Inclusive), or a program no longer
  excluded. Then, and when the outcome stays unknown, everything is removed.
- The periodic retry removes filters nobody wants and settles unknown outcomes; it never removes filters
  that are wanted, also after an earlier removal failed.
- **Follow-up (second review, accepted for build #34 as it is):** if deleting only the exemption fails
  again and again and Windows confirms each time that nothing changed, the periodic retry
  (`FilterKeeper::retryPendingRemoval`) does not try it again: it looks at unknown outcomes only. The
  exemption then stays until the next event that asks (a settings change, an attempt, a connect status),
  which does clear it. To do: also retry when what is in place is not what is wanted
  (`installed_.exemption` against `exemptionFor(installed_.request)`), with a test. Seen live in R1 (11.16):
  the periodic check did not remove the leftover rule during the attempt; the connect status did. Maintenance.
- Lifetime (`engine/proxy/proxyudpexemption.h`, pure; the engine only wires it): decided at every attempt
  (`ConnectionManager::attemptStarting`, before the proxy probe), again when the split tunneling settings
  change, removed for any other attempt (the TCP fallback) and at the end of the session. The helper keeps
  a request it could not apply yet and installs it with a later redirect, so the engine takes back every
  request it made, whatever the answer was; only "cleared" ends it. The helper also drops it when a connect
  status says there is no session.
- Helper restart: never recorded or replayed. Tunnel survived: sent again once the new helper took the
  restore. Tunnel gone: only the new attempt decides.
- Not in place after a second try: the attempt goes on, with the warning and the notice of 5.13.
- Tests: `scopedpermits` (portable, scripted failures at every step; the engine's lifetime and the helper's
  filters together in `testNoExemptionAfterLeavingUdp`), `proxyowner` (portable, the lifetime),
  `connectionmanager` (`testAttemptSignal*`).
- **Windows test list** (results of build #34 in 11.16; Throne's core excluded, no server IP in the list):
  1. filter list during rebuilds, read by a second process: the redirect and the exemption never apart;
  2. TCP fallback: gone before TCP dials;
  3. cancel, disconnect, app ended by force and restarted: gone, and absent in the next TCP session;
  4. the core removed from and returned to the Apps list during a session: it follows;
  5. another excluded program's UDP still leaves outside the VPN;
  6. the management exclusions' routes are not touched;
  7. Throne restarted while connected; helper restart with a surviving and with an ended tunnel; Always On;
  8. option off, OpenVPN TCP, HTTP proxy: as build #33;
  9. partial IPv4/IPv6 failure, forced with real WFP: no half rule, the exclusions stay, the retry works
     (needs a PC with IPv6);
  10. CDN rotation with a copy of the ws-tls profile; 30 minutes on ws-tls with traffic;
  11. capture of all UDP on the adapter during connect, reconnect, fallback, cancel and disconnect: nothing
      to the VPN server, every other packet explained;
  12. recovery: deleting only the exemption fails repeatedly (forced), nothing changed, then a TCP
      session: note how long the rule stays, that a settings change clears it, and that the exclusions
      stay throughout (the follow-up above).
- Separate, not part of this: one plain DNS query for `api.windscribe.com` was seen on the adapter after a
  disconnect, in the only capture made **without a proxy** (API traffic is direct then). None in the 12
  captures with the SOCKS5 proxy. UDP port 443 through a REALITY/Vision profile still gets no answer.

macOS and Linux keep upstream behaviour for all of the Windows-specific protection (the SOCKS
credentials, helper refusals and the INI rule apply to them too).

---

## 6. Key files

| Area | Files |
|---|---|
| Pure, tested helper logic | `src/helper/windows/scoped_permit_plan.h` (DNS rules, baseline, firewall apply/on plans, split-tunnel sync, PendingFirewallWork, boot setting, BootSettingWrites, Ipv6BlockSync, removeSublayerAndFilters), `src/helper/windows/split_tunneling/hostnames_manager/route_set.h`, `src/helper/common/dns_filter_ownership.h` |
| Helper (Windows) | `dns_firewall.{h,cpp}`, `firewallfilter.{h,cpp}`, `ipv6_firewall.{h,cpp}`, `firewallonboot.{h,cpp}`, `process_command.{h,cpp}`, `helper.cpp`, `utils.{h,cpp}`, `adapters_info.{h,cpp}`, `apps_ids.{h,cpp}`, `split_tunneling/split_tunneling.{h,cpp}`, `split_tunneling/hostnames_manager/{hostnames_manager,ip_routes}.{h,cpp}`, `openvpn/openvpncontroller.cpp` |
| Helper common | `src/helper/common/helper_commands.h` (serialization), `ovpn_directive_whitelist.h` |
| Engine | `src/client/engine/engine/engine.{h,cpp}`, `requestproxysettings.h`, `firewall/firewallpolicy.{h,cpp}`, `firewall/firewallcontroller*.{h,cpp}`, `firewall/firewallexceptions.{h,cpp}`, `helper/helper_win.{h,cpp}` (note: includes `"../firewall/firewallpolicy.h"`), `connectionmanager/*` (attempt gate, `classifyconnecterror.cpp`, connectors), `customconfigs/ovpnroutingpolicy.*`, `locationsmodel/*`, `ping/pingmanager.*` |
| Enums / messages | `src/client/client-common/types/enums.h` (ConnectError 20–24), `src/client/frontend/gui/mainwindow.cpp`, `src/windscribe-cli/strings.cpp` |
| Proxy (phases 1-3) | `cmake/fetch_wsnet.cmake`, `cmake/apply_wsnet_patches.cmake`, `cmake/wsnet-patches/*`, `src/client/client-common/types/proxysettings.{h,cpp}`, `src/client/engine/engine/proxy/{socks5handshake,proxycarriage}.h`, `connectors/openvpn/proxycredentialprompt.h`, `connectors/openvpn/openvpnconnection.cpp` (probe, gate), `connectionmanager.cpp` (`handleSocksUdpFailure`), `attemptstrategy/*`, `src/helper/common/openvpn_proxy_args.h`, `utils/extraconfig.{h,cpp}` |
| Tests | `src/helper/windows/tests/scopedpermits.test.cpp` (portable, VERIFY-style, ~43 tests), `src/helper/windows/tests/openvpnproxyargs.test.cpp` (portable), `src/client/engine/engine/proxy/tests/proxyprotocols.test.cpp` (portable + QtCore/Network), `src/client/engine/engine/proxy/tests/proxyowner.test.cpp` (portable), `src/client/engine/engine/tests/shutdownawarewait.test.cpp` (portable, bounded, CTest timeout 60 s), `src/client/client-common/tests/proxysettings.test.{h,cpp}` (Qt Test, 18; 21 with `CLI_ONLY`), `src/client/engine/engine/firewall/tests/firewallpolicy.test.{h,cpp}` (Qt Test, 40 tests), `connectionmanager/tests/*`, `customconfigs/tests/*`, `locationsmodel/tests/*`, `tools/wsnet-patch-tests/` (Google Test, Linux only) |
| CI | `.github/workflows/windows-installer.yml` |
| Docs | `docs/fork-windows-build.md` (user guide), this file |

---

## 7. Running the tests on Linux

**Before any Windows build: run moc on every changed Qt header** (run #30 failed on one). On this
Windows machine: `moc.exe` from `C:\vcpkg\installed-ws-x64-windows-static-release\ws-x64-windows-static-release\tools\Qt6\bin`
with `-I` that tree's `include`, `include/Qt6`, `include/Qt6/QtCore`, `src/client/engine` and
`src/client/client-common`, over each header from `git diff --name-only <last built sha>..HEAD -- '*.h'`
that contains `Q_OBJECT`; any output is an error. The `/Zs` syntax checks and the Linux suites do not
moc the GUI.

**Everything at once (preferred):** `tools/fork-linux-tests/run_all.sh [work-dir]` builds and runs the
portable tests, firewallpolicy, the Windows firewall controller (`firewallcontrollerwin`, against a
scripted helper), proxysettings (also with `CLI_ONLY`), and the connection-manager,
attempt-strategy and OpenVPN connector suites (stubs in `tools/fork-linux-tests/stubs/` stand in for
what they reference but never use on Linux; the CM tests that need the real connector factory are
skipped). It clones wsnet's headers at the pinned commit. Packages (Ubuntu 24.04): `qt6-base-dev
qt6-base-dev-tools libspdlog-dev libboost-dev libboost-serialization-dev libssl-dev`. Expected at
hand-off: every line "ok" (proxysettings 20 / 27 with CLI_ONLY, connectionmanager 202,
connectionattemptstrategy 49, openvpnconnection 55; wsnet-patch 28 + 1 skipped without IPv6). Each run
builds every suite from scratch; a suite that does not build, exits non-zero or dies from a signal is
FAIL whatever it printed; `run_all.sh --self-test` checks that logic.
With `CURL_PREFIX=<libcurl >= 8.14>` and `CARES_PREFIX=<c-ares >= 1.34>` it also runs
`tools/wsnet-patch-tests/run_tests.sh` (57 tests; also needs `libgtest-dev`). Ubuntu 24.04's libcurl
8.5 lacks `CURLOPT_SSL_SIGNATURE_ALGORITHMS` and its c-ares 1.27 lacks `ares_process_fds`; build both
from source once (curl tag `curl-8_17_0` with `-DCURL_USE_OPENSSL=ON -DUSE_ECH=OFF`; c-ares tag
`v1.34.5`; a few minutes). In that harness curl's TLS setup fails at once (stock OpenSSL 3.0 does not
know wsnet's post-quantum group), so tests that need a direct request to stay open use `http://`.

The manual steps below still work for single suites.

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
   Expected at hand-off: `Totals: 40 passed, 0 failed`. Regenerate `moc_test.cpp` whenever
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
  test (HTTP, SOCKS, SOCKS + `stdin`); upload installer artifact; build and run unit tests via ctest
  (regex includes `firewallpolicy|scopedpermits|openvpnproxyargs|proxyprotocols|proxyowner|
  shutdownawarewait|proxysettings` and the connection-manager suites). The wsnet patch is applied during configure (a patch that does not apply
  fails the build early).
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
  **#27 success (`c2d353c`)**; **#28 success (`1fdc35f`, the proxy phases 1-3 after five audits)**;
  **#29 success (`0c26ef13`, Phase 1 stabilisation and its review fixes; 28 min)**; **#30 failure**
  (`31ec4f13`, Phase 2.1 after seven reviews, dev-mode, 2026-12-13 19:13 UTC; moc error in
  `mainwindow.h`, see section 4; no artifact); **#31 success** (`cb890419`, the moc fix, dev-mode,
  39 min; smoke test and 18/18 unit tests passed; artifact id 16698678312); **#32 success**
  (`839b583c`, after the review rounds of 2026-12-14, dev-mode, 38 min; smoke test and 18/18 unit
  tests passed; artifact id 16749244569, expires 2027-01-13); **#33 success** (`92007504`, after the
  N1-N3 fixes and three review rounds, dev-mode, 36 min; smoke test and 18/18 unit tests passed;
  artifact `windscribe-proxy-fork-dev-mode-9200750437a461db4476bdb14b5faf27bfd4add1`, id 16802355457,
  41.5 MB, expires 2027-01-13; warnings as in #32); **#34 success on attempt 2** (`adc34884`, Phase 3, on
  `phase3/throne-udp`, dev-mode, 25 min; smoke test and 18/18 unit tests passed; artifact
  `windscribe-proxy-fork-dev-mode-adc34884414658f117f75d46ff2140ca98280bf8`, id 17858554919, 41.5 MB,
  expires 2027-01-24). Its first dispatch was refused (HTTP 422, "Actions has been disabled for this
  repository") until the user looked at the Actions page; attempt 1 failed after 55 min because
  `git.zx2c4.com` answered 502 for `wireguard-windows-1.1.zip`. A new branch cannot read another branch's
  cache, so its first run compiles every library. **#35 success on attempt 2** (`778ce0f9`, run
  51912461542). **#36 cancelled by the user** (`8643cf94`, run 52238979993, 2026-12-28 06:23 UTC on GitHub's clock, during
  the compile at step 279 of 646 after about 9 minutes; no compile error until then, no smoke test, no unit tests, no
  artifact). It is not to be restarted.
- **Without `gh` (this Windows machine):** `gh` is not installed. Run #30 was listed, dispatched and
  read with `curl` against the same REST paths, authenticated by the token Git's credential manager
  already holds for github.com (`printf 'protocol=https\nhost=github.com\n\n' | git credential fill`,
  the `password=` line; never print it). The auto-mode permission check blocks that until the user
  approves it in the prompt. Dispatch body: `{"ref":"claude/adoring-fermi-qyxwb9","inputs":{"signing":"dev-mode"}}`
  (answer HTTP 204); the job log is `GET .../actions/jobs/<job_id>/logs` (follow the redirect, `-L`).
  The repository's Actions pages are public and readable in the in-app browser without signing in.
  Earlier runs were push-triggered and mostly superseded.
- The vcpkg binary cache is evicted by GitHub after 7 days without use; the next run then compiles all
  dependencies from source (run #28: the build step took ~80 minutes instead of ~15). Tell the user to
  expect that when more than a week has passed since the last run.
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
12. Proxy plan rev. 2 (audited by ChatGPT, every audit point verified): phase 1 (API DNS through the
    proxy, wsnet patch), phase 2 (SOCKS5 with OpenVPN TCP, invalid proxy never "no proxy"), phase 3
    (OpenVPN UDP through SOCKS5 behind a flag, without the firewall permit). Plan claims checked against
    the code: all correct; one adaptation: wsnet's test suite is not public (see 5.11). Found on the
    way: the helpers silently dropped an invalid proxy address (OpenVPN then dialed directly): now a
    refusal.
13. Three audits of the phase 1-3 code. The third (of `0051732`): a DNS retry could still be sent after
    `cancel()` (cancellation during `poll()` near the 2 s retry; fixed with the resolver gate and a check
    after `poll()`); `~DnsCache` deadlock against a delivering resolver (cancel outside the mutex);
    `curlMsg->data.result` read after `curl_multi_remove_handle` (copied first; with libcurl 8.17 the
    old order happened to work, so no test can fail on it). Restarted lookups now go to the current DNS
    servers. Limits re-reviewed (section 10).
14. Fourth audit (of `31c589e`): with two pending API lookups, the per-request cancellation on the event
    loop let the resolver restart between them and resend the second to the disconnected state's DNS
    server; the engine also installed the new DNS servers before the posted transition ran. Fixed with
    group cancellation and the DNS part of `setProxySettings()` done before it returns (5.11).
15. Fifth audit (of `d26df10`): a request whose DNS answer was in, waiting in the engine's blocking
    whitelist callback while the engine set the proxy, was handed to curl directly after
    `setProxySettings()` had returned (direct TCP connections reproduced; the tests' fake request had
    whitelisting off, so they missed the path). Fixed with numbered transitions and the final check and
    hand-off under one lock (5.11).
16. Phase 2.1 review (of `2678cc6`, seven findings, several reproduced): Always On could be cleared
    after a failed restore; a committed firewall step counted as a successful restore and unknown
    reports never warned; a restore could replace the kept rules with an incomplete set (split result
    discarded, disabled split filter counted as success, stale split confirmation, rule failures only
    logged); the report trusted the sublayer and cached state; stale commands reached a new instance
    before the reconnect check; `-firewall_off` ignored the baseline and callout results; overlapping
    logins shared one generation. All fixed (5.6a, "Corrections after the first review"; 10, login
    attribution). Also: transient route lookups no longer forget records; ledger enumeration is bounded.
17. Phase 2.1 second review (of `576f525`, R1-R7; the reviewer's four extra assertions reproduced):
    a failed session clean-up or absence turn-off could run under a new session; an ignored DNS disable
    was recorded and replayed; one surviving block verified a whole rule set; unresolved exclusions and
    the reconnect were checked after the fact; the first contact and a lost pipe left windows open and
    the GUI/tray kept "Connected"; an early proxy fix missed the login retry and a late token could hit
    null credentials; legacy-baseline and sublayer-delete failures were only logged. All fixed (5.6a,
    "Corrections after the second review"); the gate is still released when the restore is taken (10).
18. Phase 2.1 third review (of `4fbc1fb`, A-D; A-C reproduced with the reviewer's diagnostic): a user's
    firewall off could be trapped by an unresolvable exclusion and was claimed without an answer;
    automatic redials ignored the recovery state; a second restart charged the old instance and a late
    acknowledgement reopened commands; logout kept credentials and the connectivity wait. All fixed
    (5.6a, "Corrections after the third review"); the direct off stays gated (10).
19. Phase 2.1 fourth review (of `ecb5900`; B and C passed; A1, A2 and D reproduced with the reviewer's
    diagnostic, built here with MSVC and the static Qt): off confirmation read the wrong report field
    and waited for unrelated protection, and the UI and CLI took requests and acknowledgements for
    state; a background refresh could replace a pending off in the replayed request; a late captcha
    answer could consume a newer login. All fixed (5.6a, "Corrections after the fourth review").
20. Phase 2.1 fifth review (of `6397b1f`; the earlier reproductions passed): an on the helper did not
    confirm was shown on (also from both Automatic paths); a failed DNS baseline removal was answered,
    reported and verified as done; a signup after a failed login sent the login's credentials (and a
    signup without a captcha an empty token); the CLI's blocking firewall wait was unreachable. Fixed
    (5.6a, "Corrections after the fifth review"); the CLI stays non-blocking, the docs corrected.
21. Phase 2.1 sixth review (of `64419ef`; the earlier findings passed): after an on the helper did not
    confirm, a second off was answered from the stale committed off without reaching the helper
    (rules kept, the replay still on, the app showing off). Fixed (5.6a, "Correction after the sixth
    review"), with a suite that runs the real Windows controller.
22. Phase 2.1 VPS test of run #31 (2026-12-13) and the reviewer's decisions on it (2026-12-14): F6,
    F4, F5 (option B only), F3 with the unreachable-proxy label, F1 and F2 fixed; O6 investigated (not
    a defect), O7 analysed (kept, upstream), D1 accepted. Section 11.6.
23. Review of `a6ffaec0` (the reviewer ran 495 Qt checks and the Linux suites; F1 accepted for Windows
    verification): F6 queued DNS workers and deferred cancellation, F6 stale custom-remote exception,
    F5 requested mode lost by reference, F3 retry identity lost offline, F3 stale proxy poll, F2
    ownership not proven (reverted, deferred), F4 protection claim, Linux runner link. Section 11.6,
    "Corrections after the review of a6ffaec0".
24. Review of `65da80a1` (the reviewer ran all 13 Linux suites, CM 221/221, and 497 Qt checks; F1, F5,
    the runner, the offline retry identity, the poll and the F2 revert accepted): F6 cancellation after
    logging, F6 refresh with the obsolete remote, F3 initial check reported before its validity, F4
    pending on after an established on. Section 11.6, "Corrections after the review of 65da80a1".
25. Review of `cfbcb240` (the four findings above accepted; 13 Linux suites, 505 Qt checks; the DNS
    cancellation reproduction 50/50): the saved-session retry was used up through a request's pinned
    proxy. Section 11.6, "Correction after the review of cfbcb240".
26. Review of `d12099f7` (the pinned-proxy fix accepted; the reviewer ran the production engine methods
    with a real event loop, 61 checks, and the Linux suites: CM 221/221, attemptstrategy 49/49,
    openvpnconnection 55/55): a queued session retry could reach WSNet after cleanup destroyed it;
    connectivitydiagnostic tests leaked detached workers into the next test. Section 11.6,
    "Corrections after the review of d12099f7".

---

## 10. Deliberate decisions and known limits (tell the user before changing)

Proxy plan (this session):
- **Proxy decision fixed at request start, and only ever stricter** (open question 1, revised after the
  second audit): a proxied request keeps its proxy; an unproxied one is moved to a proxy that comes into
  force (DNS still pending) or stopped (connection under way), because a request started through the
  VPN tunnel must not continue directly once the tunnel is gone. Stopped requests are not resent by
  wsnet (no duplicate POSTs); their callers retry.
- **`overrideIp` callers unchanged** (question 2): HTTP pings and diagnostic probes; nothing relies on
  the pinned IP for security.
- **Logout while the proxy is invalid** (question 3): allowed; it is local. The server-side session
  delete is refused like every API request, so the session expires on the server instead.
- **"SOCKS UDP unavailable" skips both queued UDP attempts** (question 4), no retry: the relay (the
  proxy's property) failed, not the node. The same for "no response through the relay".
- **Invalid proxy = blocked, not reset**, also for HTTP (was reset to none, i.e. direct). The GUI's
  address/port boxes still refuse invalid input; a warning shows for invalid saved settings.
- **UDP through SOCKS5 needs an IPv4 proxy address** (OpenVPN uses only IPv4 relays) and is Windows
  only (the flag reads false elsewhere).
- **No firewall permit for a UDP relay on this computer's adapter address or at a public address.** (A SOCKS5 proxy in
  the local network has one for the port it negotiated, 11.22.) It is not needed: with the core not
  excluded (11.3), or excluded and exempted from the UDP redirect (5.14), the relay is on 127.0.0.1.
- **Automatic mode drops all UDP after one silent UDP attempt** (question 4). On the VM a profile on
  which UDP/443 got no answer (likely Xray Vision's UDP/443 refusal) cost 30 s and lost UDP although
  UDP:1194 worked. Deferred in Phase 1 (C3). Revisit only if the user
  wants it (e.g. try the next UDP port before giving up on UDP).
- **Cancelling a submitted DNS lookup restarts the other outstanding lookups** (c-ares has no per-query
  cancel): each is sent once more per restart, to the DNS servers configured now; its caller sees one
  normal completion. Repeated cancellations do not delay or fail them. After a disconnect those are the
  disconnected state's servers, which Windscribe's own programs may reach: a surviving non-API lookup
  (keep-alive's Windscribe website name, a diagnostic probe, a proxy-share destination) can go there in
  plaintext. API lookups are never survivors (cancelled as one group before the engine installs the
  new servers).
- **`setProxySettings()` can wait for a direct request's hand-off to curl under way** (at most one curl
  transfer step) and **for one resolver step** (the group cancellation
  takes the resolver's gate; normally far below a millisecond). It never waits for the event loop: that
  could deadlock, because the whitelist-IPs callback blocks the event loop on the engine thread.
- **Lookups that are not cancelled keep upstream retry behaviour**, and a DNS server change waits for
  outstanding queries: one outstanding when the tunnel goes down can be retried once per server at the
  old tunnel DNS. API requests are not among them (`DnsCache` lookups are cancelled when the proxy
  comes into force; proxied requests do no lookup). The ones that are: keep-alive (the Windscribe
  website's host name, while connected with keep-alive on), diagnostic DNS probes, the proxy-share
  filter, imported-profile `remote` names (resolved before connecting), firewall-exception host names,
  emergency connect, tunnel test. With the firewall on, such a retry is blocked for Windscribe
  locations (reserved 10.255.255.0/24 is blocked off the tunnel for every program); for an imported
  profile whose DNS is another private address (e.g. 10.8.0.1) it can leave on the physical interface,
  because the DNS baseline permits Windscribe's own programs and **Allow LAN** permits private
  destinations; a public profile DNS is blocked by the main firewall. Closing this would need either a
  per-address DNS block (a firewall change, not made) or applying server changes mid-flight in wsnet
  (a further resolver change; not done without a need shown on the VM).
- **A proxy transition may wait for one curl transfer step** (the worker's mutex is held across
  `curl_multi_perform`): non-blocking, normally far below a millisecond.
- **wsnet unproxied requests still honour `HTTPS_PROXY`/`ALL_PROXY` from the environment** (upstream
  curl behaviour, untouched; only proxied requests set `CURLOPT_NOPROXY ""`).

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
- **Login results are attributed FIFO** (phase 2.1 review, finding 7): wsnet's login callbacks carry no
  request identity and cannot be cancelled except by logout. Each attempt (session, credentials,
  signup) records its kind and whether the proxy was invalid when it started; a result goes to the
  oldest attempt in flight, and only an unambiguous one (a single attempt in flight) arms the one
  session-login retry, also when the proxy was fixed before the result arrived. Ambiguity can only miss
  a retry, never send credentials or a signup again; an ambiguous blocked result keeps held credentials
  (they may be a newer attempt's) and a token result with none held is dropped. An abandoned captcha
  leaves its attempt in flight until logout (later results are then ambiguous).
- **The gate opens when the restore is taken, not when it is confirmed** (second review, R4): the
  instance then holds this client's state, and disconnect and other commands must reach it; what waits
  for confirmation is every automatic dial (third review, B) and every "protected" claim. The third
  review showed that with an unresolvable excluded program the restore was never taken, so the firewall
  off could not get through either: a removal now runs in the restore whatever the split step returned
  (A), which ends the keep and opens the gate.
- **A direct firewall off is refused before the restore** (third review, A): it goes to the new
  instance only inside the restore, built for that instance and carrying the latest firewall request.
  A direct one could be a stale off, or follow a cache reset, and remove rules the new instance kept.
  Until removal is confirmed the client reports the firewall on (fourth review: with "off requested,
  not confirmed" in the CLI), and nothing but an actual on request replaces the recorded off.
- **The GUI toggle shows what is in place** (fourth review, A1; fifth review, 1): while an off waits it
  shows what was established (on), and a click asks for off again (re-triggering the immediate restore,
  once per click); while an on waits it shows what was established (usually off), and a click asks for
  on again. It has no separate "pending" look; the CLI's status has. A user who wants the firewall kept on while an off waits uses
  the CLI's `firewall on` (forwarded, never "already on") or turns it on once the off is confirmed.
- **Automatic attempts wait for the recovery; a user's connect does not** (third review, B). While
  held, the reconnection time cap still runs and may end the session (fail-closed). That cap is one
  hour (ConnectionManager); the lost-helper grace is 30 s (protection_report.h): test them apart on
  Windows (fourth review).
- **A captcha answer names its challenge** (fourth review, D): the GUI, the IPC state and the CLI's
  login command carry the challenge id (both IPC messages gained a field: the CLI and the app must be
  the same build, as before for `helperProtectionState_`; the fifth review added `isFirewallOnPending_`
  to the state too). The helper, the client and the CLI must come from one build.
- **windscribe-cli firewall on/off do not wait** (fifth review, 4): exit 0 means the app received the
  request. What is confirmed is in `windscribe-cli status`; on the VPS check removal independently.
- **A login or signup that failed is entered again** (fifth review, 3): its credentials are retired with
  the failure (no connectivity, no API, a malformed or invalid token answer, rate limited).
- **Rules kept from a previous helper instance are "unknown"** (R3) until this instance rebuilds them:
  only their filter ids recorded at commit can verify them. The restore rebuilds them.
- **GUI "not confirmed":** a dialog, the connection badge (instead of ON and the protocol, while
  connected), the tray tooltip (replaced) and the CLI (Protection line; Connection replaced while
  connected). "Not confirmed" comes 15 s after protection stopped being confirmed, on the frontend's own
  timer.
- The build is unsigned dev-mode unless the user adds a signing certificate secret
  (`WINDOWS_SIGNING_PFX_BASE64`, `WINDOWS_SIGNING_PFX_PASSWORD`, letters and digits only).

---

## 11. The user's test plan (what to ask for and how to read results)

### 11.1 Next: the build with phases 1-3 (after "start the build")

Keep the proxy on **HTTP** for the first round, then repeat with **SOCKS5** (same `127.0.0.1:2080`).

Proxy transition (follow-up 1 in section 4): while connected, start something that talks to the API
(refresh the server list), then disconnect (and separately: let it reconnect, e.g. by pulling the
network for a few seconds) while capturing on Wi-Fi with a filter for the API's addresses on TCP 443
(Wireshark `tcp.port == 443 && !(ip.addr == 127.0.0.1)`; note the VLESS server's address, which is
expected). Any TCP SYN to a Windscribe API address from the Windscribe process right after the
disconnect, not via Throne, is the limit in follow-up 1; record time and address.

Phase 1 (API DNS):
1. HTTP/TCP still connects: a built-in server and an imported TCP profile.
2. Disconnected with the proxy set: make the app contact its servers (log out and in, or refresh the
   server list) while capturing DNS on Wi-Fi (Wireshark `udp.port == 53 || tcp.port == 53`, or
   `pktmon filter add -p 53`, `pktmon start --capture --comp nics`, …, `pktmon stop`,
   `pktmon etl2txt PktMon.etl`). No Windscribe-domain query may appear. Also with the router's DNS
   unavailable (block it or set a dead DNS server on Wi-Fi): the API requests must still succeed.
3. With a `NO_PROXY=*` user environment variable (`setx NO_PROXY *`, then quit and start Windscribe
   again so the app inherits it): the same. Remove it afterwards
   (`reg delete HKCU\Environment /v NO_PROXY /f`).
4. Repeat 2 across a reconnect and after restarting the Windscribe service with Always On.
4a. The tunnel-down transition: connected with the proxy set, start the capture, then Disconnect (and
   separately: turn Wi-Fi off/on so it reconnects). No Windscribe-domain DNS and no TCP to API
   addresses may leave the Wi-Fi adapter directly in the seconds after; API traffic goes to
   `127.0.0.1:2080`.

Phase 2 (SOCKS5 + TCP):
5. Proxy Settings → SOCKS5 `127.0.0.1:2080`, no login: built-in server (OpenVPN TCP) and an imported
   TCP profile connect; Wireshark shows only `127.0.0.1:2080` dialed by OpenVPN (TCP), the DNS leak
   checks of section 11 still pass; Always On disconnect/reconnect.
6. Wrong port (nothing listening) → "could not reach the proxy". A port that is HTTP-only (if Throne
   can expose one) or a login set while Throne wants none → "refused the SOCKS5 handshake".
7. Invalid settings: in Proxy Settings switch to None, then to SOCKS5, and leave Address empty. The
   warning must show, Connect must say "The proxy settings are not valid", the app must not contact
   its servers, and nothing may go direct (Wireshark). The same after quitting and restarting
   Windscribe with those settings. Then enter `127.0.0.1` and `2080` again.

Phase 3 (only for the trace; UDP stays off for daily use):
8. Add `ws-openvpn-udp-over-socks` to Advanced Parameters, SOCKS5 proxy, Automatic mode, **firewall
   Always On**. Connect and collect: the OpenVPN log line `SOCKS proxy wants us to send UDP to <addr>`
   (in `C:\Users\<user>\AppData\Local\Windscribe\Windscribe2\openvpn.log`), the client log line
   "The SOCKS5 proxy offers a UDP relay at …", a `pktmon` capture of all traffic (`pktmon start
   --capture --comp all`) during the attempt, and WFP drops (`netsh wfp capture start` … `netsh wfp
   capture stop`, or Security event 5152 with "Filtering Platform Packet Drop" auditing:
   `auditpol /set /subcategory:"Filtering Platform Packet Drop" /failure:enable`). Expected now: UDP
   times out ("no answer … over UDP") and the attempt moves on to OpenVPN TCP. These logs define the
   firewall permit (5.13).
9. Optional, firewall off: whether UDP through Throne works at all (needs a VLESS setup that carries UDP).
10. Remove the line again afterwards.

### 11.2 Earlier rounds (Wireshark DNS leak tests)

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
`C:\Program Files\Windscribe\windscribe_service.log` (the logs are held open; a plain size check shows
0 bytes, read them with share flags), and which case/server type it was.

### 11.4 Phase 1 (stabilisation, 2026-12-12) and the next Windows regression checklist

Commits after `6e3031ee`, up to `0c26ef13` (CI run #29 dispatched on it by the user's "start the
build"): docs (shared CDN exclusions, T20 as observed silence), C2 refusal wording, wsnet patch tests'
hook race (test-only), C1 proxy-owner warning, engine cleanup deadlock; then the independent review's
fixes: test callback lifetimes and a fully bounded shutdown test (test-only, `a6e09799`), and a
conditional TCP-fallback wording plus a lookup that never waits on a network path (`0c26ef13`).

- **Test hooks (test-only):** `proxied_requests.test.cpp` assigned curl/resolver hooks (plain
  `std::function`) after `init()` started the worker threads, which iterate even when idle: a data race.
  Two hooks also captured stack locals although the harness (and its worker) outlives the test.
  Hooks are now installed before `init()` (`Harness::create(beforeInit)`, `RealDnsRig::beforeCurlInit`)
  and armed through the `Rendezvous` mutex. `SocketLog` (whose callback curl's worker calls on late
  socket-close notifications, after the test returned) and the completion callback of
  `DirectRequestFinishedJustBeforeTheProxyKeepsItsResult` now share their state with the callback
  instead of capturing the stack. Not run (Linux-only suite).
- **Cleanup deadlock (upstream pattern, fixed):** wsnet's event-loop thread waited in the whitelist
  callback, with no timeout, for work queued to the engine thread while `cleanupImpl()` on the engine
  thread joined that event-loop thread (`WSNet::cleanup` → `~WSNet_impl` → `thread_.join`). Fixed with
  `ShutdownAwareWait` (released in `cleanupImpl()` before `WSNet::cleanup()`); `isCleanup_` is now
  engine-thread only. Regression test `shutdownawarewait` (every wait bounded, whole run 30 s,
  CTest timeout 60 s; in `tools/fork-linux-tests/run_all.sh` with `proxyowner`). A
  scratch model of the old pattern hung in the join (3 s bound), as predicted.
- **API transition race (follow-up 1): untested.** No isolated machine: the VPS is the session's own
  RDP-only machine, and the CLI's API-generating commands are account actions.

Checklist for the next Windows round (disruptive items only on a machine with console/recovery access):
1. TCP baseline: Throne's core excluded as an app, **no** CDN IP or hostname exclusions, flag off;
   Automatic and manual OpenVPN TCP connect; API by name through Throne; no Windscribe DNS or direct
   sockets on the adapter.
2. Same with the flag on: UDP attempt, the new proxy-owner notice shown once (not again on retry or
   reconnect), log warning plus the relay clue; Automatic goes on to TCP, manual OpenVPN UDP and a
   UDP-only import stop with the UDP error (the notice must not promise a fallback); then the core
   GUI-only excluded: no notice. Also an excluded program on a disconnected network share: connecting
   is not delayed.
3. C2: manual WireGuard / IKEv2 / an imported WireGuard profile with SOCKS5 + flag (message names
   OpenVPN UDP or TCP), with flag off, with an IPv6 SOCKS address and with HTTP (TCP-only message).
4. Mixed imports (UDP-only, TCP, multi-remote) under SOCKS5 and HTTP.
5. Invalid saved proxy settings (edit the settings file, restart): refused, nothing direct.
6. Always On: connect, disconnect, DNS leak checks; then Always On at boot (reboot).
7. LAN DNS (a router resolver, Allow LAN on and off) and IPv6 on the adapter.
8. Reconnect: pull the network, sleep/wake, server drop.
9. Helper service restart while connected and disconnected.
10. API transition (follow-up 1): generate API traffic (e.g. a server-list refresh) at Disconnect and at
    a forced tunnel loss; capture the physical adapter (DNS and first SYNs separately), loopback and the
    TAP adapter with process events and Throne's log; tell requests already handed to curl from newly
    dispatched ones.
11. App exit while API requests are in flight (exercises the cleanup fix): exit repeatedly; no hang.

### 11.5 VPS results, run #29 build (2026-12-13)

Run #29 (`0c26ef13`) succeeded on CI (job including ctest). Installed on the VPS; Throne SOCKS5 at
127.0.0.1:2080, flag on, Exclusive split tunneling with only programs and the operator's own addresses
excluded (no CDN or VLESS-server exclusions). All twelve checks passed:
- C2: SOCKS5 + flag on refuses WireGuard / IKEv2 / Stealth with the "OpenVPN (UDP or TCP)" text;
  flag off, HTTP and a SOCKS5 proxy on `::1` give the TCP-only text (CLI and GUI); nothing dialed.
- C1: with only Throne.exe excluded the owner (ThroneCore.exe) is "not excluded", no notice. With
  ThroneCore.exe excluded: one notice per app run with the conditional wording, log warning, relay
  clue (relay offered on the physical address); manual OpenVPN UDP and the UDP-only import stop
  with the UDP error; Automatic moves on to OpenVPN TCP and connects (49 s); the TCP import connects
  through the proxy (6 s). Egress is the VPN address; OpenVPN's only socket is to the proxy.
- Exit 10 times 0.5–8 s after start: clean each time (< 1 s). With a proxy set, wsnet resolves no API
  names locally, so the deadlock's whitelist path was most likely not exercised there.
Not run (console access or a LAN needed): invalid saved settings across a restart, Always On and boot,
LAN DNS, adapter IPv6, network pull, sleep/wake, helper restart, follow-up 1. No multi-remote import.
Note: `client.log` is overwritten at every app start (one `client.1.log` kept); copy it first.

### 11.6 Phase 2.1 VPS results (run #31) and the fixes after them (2026-12-14)

The test report is `udp-socks-test/PHASE2.1-RESULTS.md` (findings F1-F6, observations O1-O8,
deviation D1). The reviewer's decisions were verified against the code (no disagreement) and carried
out in these commits on `claude/adoring-fermi-qyxwb9` (after `2a775bd9`):

| Commit | Finding | Change |
|---|---|---|
| `5278e70f` | F6 (highest) | The connectivity diagnostic sends nothing while a proxy is selected |
| `a6cdc95d` | F4 | CLI "disconnect" says the firewall is still on and how to restore connectivity |
| `a7fcd180` | F5 (option B) | Turning an Always On mode on asks first (loss of remote access) |
| `472f5392` | F3 + unreachable proxy | Saved-session retry once; a confirmed unreachable proxy is reported as such |
| `5d82c160` | F1 | The session is held through a helper restart and resumed once |
| `9e923d77` | F2 | (reverted in `0216b16b`, F2 deferred: see below) |

**F6, `5278e70f`.** `ConnectivityDiagnostic` (on `kNoApiConnectivity`, from both the login-failed
and the auth-token paths) resolved Windscribe hosts with wsnet's resolver and `getaddrinfo` and
fetched them with wsnet HTTP, bypassing any proxy. Now:
- `connectivitydiagnostic/diagnosticprobepolicy.h`: a gate, closed until the engine reports the proxy
  state and while any proxy (preference, the request's, or the effective one; Auto-detect included)
  is selected. HTTP and SOCKS5, valid, invalid or unreachable, are all "selected".
- Gate closed: only the local snapshot is collected and logged (the system-proxy query, which can
  involve WPAD, is skipped as well), every probe is marked skipped, and a hint says why. Such a run
  does not start the probe cooldown.
- A proxy selected during a run ends it: wsnet lookups and requests are cancelled, a running
  `getaddrinfo` (not cancellable) has its late result dropped, and no HTTP probe starts.
- The network calls moved to `diagnosticprobebackend.cpp`, so a test can replace them.
- The engine reports the state at start, on every proxy change and before each run.
- Audit of other direct DNS paths:
  - `addCustomRemoteIpToFirewallIfNeed` (the extra-config `remote` hostname) no longer resolves it
    directly while a proxy is selected.
  - Imported OpenVPN profiles: see "Design: imported profiles" below (not changed).
  - Folder-load lookups for imported profiles: already gated (`setCustomConfigDirectProbesAllowed`).
  - `KeepAliveManager`: connected only.
  - `vpnshare/proxydestinationfilter`: the proxy-sharing feature, out of scope.
  - `DnsChecker`: the local Connected-DNS type only.
- Tests: new Qt suite `connectivitydiagnostic` (24 cases: HTTP and SOCKS5, valid, invalid and
  unreachable, Auto-detect, unknown state, the no-proxy control, both DNS paths, mid-run changes with
  queued results and in-flight requests, late `getaddrinfo`). It builds the real orchestrator and
  probes against a recording fake backend and is added to `run_all.sh`. Mutation check: every rule
  caught. The two `mayLaunch` lambdas in the orchestrator are a second layer behind checks that are
  tested, so breaking one alone changes nothing; the probes' own checks are tested directly.

**Design: imported profiles (report only then; implemented for build #43, section 11.29).**
- Today `CustomConfigLocationInfo::resolveHostnames*` resolves an imported profile's `remote`
  hostnames directly right before connecting, also with a proxy selected.
- Proposal for TCP through a proxy (HTTP CONNECT, SOCKS5 TCP): skip the local lookup and give OpenVPN
  the hostname. OpenVPN then sends the name to the proxy (`CONNECT host:port`; SOCKS5 address type 3,
  domain), so the proxy resolves it. Only the proxy's address needs a firewall exception.
- To check before implementing:
  - the code that needs the remote's IP: the connecting-IP permit, `getLastConnectedIp`, the attempt
    strategy's endpoint list and multi-remote handling;
  - that OpenVPN 2.7 really does not resolve a proxied remote locally (verify with a capture).
- Limitation: UDP through SOCKS5 (phase 3) needs an IP address for the UDP ASSOCIATE datagrams, so
  OpenVPN resolves the name locally. Options:
  - require IP-address remotes for that mode;
  - resolve through the proxy with DNS over HTTPS (wsnet already reaches its API through the proxy);
    this sends the hostname to a DoH provider instead of the local resolver;
  - keep the current local lookup and document it.
- This changes connection behaviour for imported profiles, so it needs the user's decision.

**F4, `a6cdc95d`.** After a connection error the app is already disconnected and the firewall stays on
by design. `windscribe-cli disconnect` said only "Already disconnected". It now says the firewall is
still on, that traffic outside the VPN stays blocked, and how to restore direct connectivity:
`windscribe-cli firewall off`, or, in Always On, the app's preferences. Nothing is released
automatically, and a normal disconnect is unchanged (`cli_disconnect::alreadyDisconnectedMessage`;
test in `firewallpolicy`).

**F5, `a7fcd180` (option B only).**
- Switching into Always On or Always On+ from another mode now asks first ("Turn On" / "Cancel").
  Always On blocks everything outside the VPN while disconnected, before the app runs and after a
  restart, and split tunneling exclusions do not apply then, so a remotely reached computer can
  become unreachable (seen in AO-boot).
- The mode is saved only on "Turn On". The control shows the saved mode meanwhile, so a dialog closed
  without an answer changes nothing.
- Moving between the two Always On modes asks nothing new; Always On+ keeps its existing caution.
- No exclusion becomes persistent and no firewall exception is added.
- Decision: `FirewallSettings::needsAlwaysOnConfirmation`, tested in `firewallpolicy`.

**F3 and the unreachable proxy, `472f5392`.**
- Cause: `loginImpl(true)` shows the saved session (`isLoggedIn_ = true`) before the server answers,
  so the one retry after an invalid proxy was fixed was refused (R11).
- The retry is now refused only once the server confirmed the session in this run
  (`login_proxy::SessionConfirmation`: set on `kLoginOk`, cleared on logout). When the saved session
  is already shown, the retry sends only the session request.
- Unreachable proxy (Throne stopped at boot): it was reported as "SSL error".
  - Before a `kNoApiConnectivity` result through a valid proxy given by IP address (or `localhost`) is
    reported, the engine tries one TCP connection to the proxy: 3 s, no data, no DNS.
  - Only a confirmed failure is reported as the proxy's ("cannot reach the proxy server"). A proxy that
    answers, or one given by host name (not checked: that would need a direct lookup), keeps the
    result as before. So certificate errors still reach the SSL prompt and certificate validation is
    unchanged.
- A session login that failed this way is made again once, either when the proxy answers (checked
  every 5 s, TCP only, no API request) or when the proxy settings change.
- Never replayed automatically: credentials, 2FA and signup.
- Never retried: ambiguous results, a retry that fails again, after a logout, after a newer login, or
  on a stale check result.
- Tests: four cases in `proxysettings` (default and CLI builds).
- Mutation check: every rule caught except one equivalent mutation (the "waiting" flag's reset on
  logout, which is only read together with the pending flag that logout clears).

**F1, `5d82c160`.**
- Cause: the helper's graceful stop closes the client pipe first and ends OpenVPN last. The engine
  noticed the broken pipe only at its next command, so the immediate redial failed at the DNS-leak
  step and ended the session. A connect or a server switch in progress was dropped
  (R1a, R1b, R3, R6a, R6b).
- Fix, at a tunnel loss no stop was requested for (connected, connecting or reconnecting):
  - The connection manager asks the engine (`setTunnelLossCheck`), which probes the helper at once
    (the probe fails immediately while the service is down) and starts its recovery if the helper
    does not answer.
  - While the helper restarts, the session is held in reconnecting. Its attempt is deferred before
    anything reaches the network, then resumed once, with the same request and proxy, when the
    restore is confirmed (restore or health check).
  - The other order: an automatic attempt the DNS-leak gate refuses because the helper is gone is
    held the same way instead of ending the session.
  - A disconnect, a new request or the shutdown cancels the hold. The firewall and leak rules are
    untouched, and the reconnection cap still bounds the hold.
- The leak-protection error dialog no longer promises a background retry.
- Tests: decision helpers in `protection_report.h`, with both orders tested in `scopedpermits`.
- Not tested locally: the connection manager change itself (its Qt suite is Linux-only; see "Limits").

**F2, `9e923d77` (reverted by `0216b16b`; deferred, see "Corrections after the review of a6ffaec0").**
- Cause: after the helper is killed, the client adopts the running tunnel. When that tunnel is
  disconnected, OpenVPN cannot delete its routes (its message channel goes to the dead instance),
  and the new instance did not remove the adapter because it had not created it. 0.0.0.0/1,
  128.0.0.0/1 and the tunnel network stayed on the disconnected adapter.
- `removeAdapter` now also deletes such a leftover adapter, and the routes bound to it, only with
  ownership verified:
  - it is Windscribe's OpenVPN adapter, identified by name (as `createAdapter` already replaces it);
  - this instance did not create one since (a newer connection would have);
  - no Windscribe OpenVPN process runs, with the process list read completely.
- Otherwise the adapter is kept and the reason logged. No route of another interface is touched.
- Tests: `scopedpermits`.

**O6 (investigated: not a defect, a sampling artefact).** In FP-pending2, "Off" appeared in the
sample stamped 20:35:36.326 together with 11 + 9 filters. However:
- `rules.ps1` takes the WFP dump (`netsh wfp show filters`, slow), then the service status, then
  `windscribe-cli status`, and stamps the line only after all three.
- The helper logged "all filters deleted" at 35.779 and "firewallOff: off = true" at 35.951. The client
  confirmed "off" at 35.992, from `isFirewallRemovalVerified`, which reads the sublayer and rules back
  from Windows.
- So the filter dump in that line was taken before 35.78, while removal was in progress.
- Proposed tool fix (no code change): stamp the rule capture itself, or take the CLI status first.

**O7 (analysed, kept: upstream behaviour, low).**
- `FirewallFilter::addPermitFilterForVpnAndSystemServices` permits the last connecting IP (the VPN
  node) for svchost.exe, System and Windscribe's VPN programs. The permit stays after the attempt
  ends, until the next firewall change.
- Exposure: those processes can reach that one address outside the tunnel while disconnected.
  - Every other destination stays blocked, including DNS to resolvers.
  - The address is a Windscribe node, or the user's own server for an imported profile, whose
    connection the network has already seen.
  - A local program can use it only by running code inside svchost or System, which needs
    administrator rights.
- Possible change, if wanted: clear the connecting IP when an attempt ends in disconnected or error
  (`Engine`, `firewallExceptions_.setConnectingIp("")`).

**D1 (accepted).** A tunnel that survives a helper kill is adopted only when:
- the restore replays it as connected (`protection_report::shouldReplayAsDisconnected`: its adapter is
  present and has the same index);
- the engine's management link to that OpenVPN is alive;
- the helper's report is complete and current (`HealthCheck` confirmed).
Otherwise the session is replayed as not connected and reconnects (now held as in F1).

**Local test results (2026-12-14, MSVC, static Qt; `run_all.sh` not run on Linux here):**
| Suite | Result |
|---|---|
| scopedpermits | pass (incl. the F1 and F2 tests) |
| openvpnproxyargs | pass |
| proxyowner | pass |
| shutdownawarewait | pass |
| firewallpolicy | 48/48 |
| firewallcontrollerwin | 6/6 |
| proxysettings | 38/38 |
| proxysettings (CLI) | 45/45 |
| connectivitydiagnostic (new) | 24/24 |

Other checks:
- `/Zs` (compile check with the real build flags) clean on every changed Windows source: `engine.cpp`,
  `connectionmanager.cpp`, the diagnostic sources, `backendcommander.cpp`, `connectionwindowitem.cpp`,
  `mainwindow.cpp`, `openvpncontroller.cpp`, `utils.cpp`.
- moc clean on the changed Q_OBJECT headers: `engine.h`, `connectionmanager.h`, `connectionwindowitem.h`.
- The new suite's other Q_OBJECT headers went through moc in its build.

**Limits of this round.**
- Not built or run locally, so a Linux run of `tools/fork-linux-tests/run_all.sh` (or a CI build)
  should confirm them: the connection-manager, OpenVPN-connector and attempt-strategy Qt suites (their
  harness is Linux-only), and the new `connectivitydiagnostic` entry in `run_all.sh` (it ran on Windows
  through the local runner).
- The F1 connection-manager change was covered by the decision-helper tests and the compile check
  only (the reviewer's Linux run then passed 16 connection-manager tests; seven are now permanent).
- F3's proxy check is skipped for a proxy given by host name (no direct lookup), which keeps the
  previous label.
- **Local build incident (2026-12-14):** a `cmake -DBUILD_TESTS=ON .` in `build/` made vcpkg remove the
  installed Qt and wstunnel packages and start rebuilding Qt (the registry baseline resolves a newer
  port version). It was stopped and the packages were restored from the local binary cache
  (`%LOCALAPPDATA%\vcpkg\archives`, by the ABI hashes in the status file). `build/CMakeCache.txt` is
  unchanged. **Do not run cmake or ninja in `build/` locally**; use `/Zs` with the compile database and
  direct MSVC test builds.

**Proposed retests (when the user says to build and test; no disruptive VPS test before that).**
- F6 with the firewall off and on: Throne stopped, app restart. Expect no Windscribe name in DNS and
  the log line "a proxy is selected ... no network probe is sent".
- R11 (invalid saved proxy, then corrected): expect one session retry and "Logged in".
- The Throne-down login: expect "cannot reach the proxy server" (no SSL prompt), then Throne started:
  one retry and logged in.
- R1a and R1b (restart while connected), R3 (two restarts), R6a and R6b (during connect and switch):
  expect "reconnecting", then connected after the restore, and no unexplained packet.
- G5, then CLI disconnect (F4): expect the new message, the firewall still on.
- R2 and R2b (kill, adopt, disconnect; F2): F2 is deferred, so the routes still stay until the next
  OpenVPN connect replaces the adapter (record, do not expect a fix).
- AO switch in the GUI (F5): expect the dialog; "Turn On" applies Always On (or Always On+), Cancel
  and closing the dialog keep the previous mode.

**Corrections after the review of a6ffaec0 (2026-12-14).** Every finding was checked against the code
and confirmed; no disagreement. One commit each:

| Commit | Finding | Change |
|---|---|---|
| `97b1346f` | 3, F5 | The requested mode is copied before the control is reset |
| `5846a2ec` | 1, F6 | Probes are cancelled synchronously; queued DNS workers never start after it |
| `c745954d` | 2, F6 | The advanced-parameters remote's firewall exception is reconciled |
| `d22f7933` | 4 and 5, F3 | Retry identity survives offline deferral; proxy checks bound to their wait |
| `064aaa3b` | 7, F4 | "disconnect" claims only what "status" claims |
| `0216b16b` | 6, F2 | The leftover-adapter deletion is reverted; F2 deferred |
| `a6489cd6` | 8 | Linux runner: connector suite links; F1 connection-manager tests added |

- **F5 (3).** `FirewallGroup` emits its own `settings_` by reference, and showing the saved mode
  again overwrote it before the dialog's callback copied it, so "Turn On" applied the old mode.
  - Fix: `always_on_confirmation::onUserChange` (`client-common/types/alwaysonconfirmation.h`) takes
    the requested settings by value first, then resets the control. The handler uses it.
  - Test: a real Qt signal emitting a member by reference, for Automatic/Manual to Always On and
    Always On+, with accept, cancel and dismissal, plus the Always On+ text and caution. The
    by-reference parameter fails it.
- **F6 (1).** A system-DNS worker thread called `getaddrinfo` without checking for cancellation. wsnet
  work was cancelled only at the deferred deletion.
  - The worker now decides under the channel lock, right before the resolver, whether the run is
    still live. `DnsProbes::cancel()` clears it under the same lock and counts the lookups already
    running.
  - `ConnectivityDiagnostic::finish()` calls `DnsProbes::cancel()` and `HttpProbes::cancel()`
    synchronously, then `deleteLater()`.
  - Results already queued are dropped. A `getaddrinfo` already running cannot be stopped. It is
    not waited for (the engine never blocks), and its count is recorded and logged as
    `systemDnsAlreadyRunningAtCancel`.
  - Seam: `diagnostic_probe_backend::systemDnsWorkerStarting()`, a no-op in production.
  - Tests:
    - workers held before the resolver, then proxy, deletion and release: no call (10 rounds);
    - workers already in the resolver: counted as 2, nothing after them;
    - wsnet DNS and HTTP cancelled before any event is processed.
- **F6 (2).** `addCustomRemoteIpToFirewallIfNeed` never cleared an obsolete exception.
  - `firewall_policy::customRemoteException` decides what the exception should be.
    `Engine::reconcileCustomRemoteException` applies it, an empty one included, and refreshes the
    firewall when it changed.
  - It runs at connect (the only lookup, never with a proxy), on proxy changes and on
    advanced-parameter changes (no lookup).
  - A literal-IP remote is kept as before.
  - Test: with the real `FirewallExceptions`, through direct mode, HTTP, SOCKS5, proxy off, remote
    removed or changed, a failed lookup and a literal IP.
- **F3 (4).** The retry's identity now lives in `SessionLoginRecovery`.
  - `takeRetry` leaves it outstanding, and the next session login that is actually sent is the retry.
  - A user login started first replaces it; a logout cancels it.
  - The engine flag `isNextLoginRetry_` is removed.
- **F3 (5).** Each proxy check carries a `ProxyCheckTicket`:
  - the login generation;
  - `SessionLoginRecovery::epoch()`, which moves on every change of the retry's state;
  - the request proxy's option, address and port.

  A poll's result is used only while the ticket still matches. If the settings change during the
  initial 3 s check, the old proxy is not polled; the retry is tried once with the new settings.
  - F3 tests: the offline sequence, with network return, VPN connect and VPN disconnect as
    triggers, then another failure; logout and a newer login while deferred; stale results across
    logout plus a newer session, a newer wait, a settings change, another proxy, another generation
    and a taken retry; each epoch move on its own.
  - Equivalent mutation: the `isWaitingForReachable` guard in `isPollResultCurrent` is a second
    layer, because a wait never ends without the epoch moving.
- **F4 (7).** `cli_disconnect::alreadyDisconnectedMessage` takes the status command's Protection text
  (`protectionStateString` of the same `helperProtectionState_`) and both pending flags.
  - While protection is not confirmed it claims nothing about the firewall and points to `status`.
  - Off or on requested but not confirmed: it says so.
  - Nothing is released.
- **F2 (6), deferred.** `9e923d77` could delete an adapter with no proof that this helper adopted a
  previous tunnel, and `release()` at a normal service stop reaches the same code. The helper keeps no
  adoption record and no stable adapter identity, so the deletion is reverted: only an adapter this
  instance created is removed, and `createAdapter` replaces a leftover at the next OpenVPN connect.
  Design for later:
  - When the client adopts a tunnel after a restore, it sends the helper an adoption record: the
    adapter's GUID or LUID and interface index, read by the client from the adapter it verified
    (`shouldReplayAsDisconnected`).
  - The helper stores the record in memory (a new instance starts with none).
  - `removeAdapter` from the client's disconnect deletes only when all of these hold:
    - there is a record;
    - this instance created no adapter;
    - the adapter named "Windscribe OpenVPN" still has the recorded GUID/LUID, checked right before
      the deletion;
    - no Windscribe OpenVPN process runs (process list read completely).
  - `release()` at service stop never uses the record.
  - Tests needed: no adoption, changed identity, a newer session, an incomplete process list, a valid
    adoption.
  - Needs a helper command (protocol change) and a Windows test, so it waits for the user's go-ahead.
- **Runner (8).** `run_all.sh` step 7 now builds `firewallcontroller.cpp`, with its moc header and a
  `StaticIpPortsVector::getAsStringWithDelimiters` stand-in in `ovc_stubs.cpp`.
  - Seven F1 tests are added to `connectionmanager.test.cpp`:
    - connected and connecting are held, then resumed once;
    - an ordinary loss reconnects at once;
    - a disconnect and a new request cancel the hold;
    - in the other order, a gate refusal is held and resumed;
    - a gate refusal without a restart still fails closed.
  - Checked here: `/Zs` with the engine's flags and moc. **Not run here**: no Linux, WSL or Docker on
    this machine, and the suite needs `Helper_win` stubs to build on Windows.
  - `run_all.sh` (steps 5 and 7) has not run since this change; the reviewer's harness or CI should
    run it.

Local results after these corrections (MSVC, static Qt):
- scopedpermits, openvpnproxyargs, proxyowner, shutdownawarewait: pass.
- firewallpolicy 50/50, firewallcontrollerwin 6/6.
- proxysettings 41/41, CLI build 48/48.
- connectivitydiagnostic 27/27.
- Every new rule was mutation-checked; the misses are the equivalent ones named above, plus the
  empty-host check in `customRemoteException` (an empty host is neither an IP nor a domain).
- `/Zs` clean: `engine.cpp`, the diagnostic sources (`diagnosticprobebackend.cpp` with
  `dnsprobes.cpp`'s flags, since it is not in the stale compile database), `connectionwindowitem.cpp`,
  `backendcommander.cpp`, `connectionmanager.cpp` and its test, `openvpncontroller.cpp`, `utils.cpp`.
- moc clean: `engine.h`, `firewallpolicy.test.h`, `connectionmanager.test.h`.

**Corrections after the review of 65da80a1 (2026-12-14, evening).** All four findings were confirmed in
the code and fixed; none is disputed. F2 stays deferred: no adapter deletion and no new helper command.
- **F4, `a591e85b`.** `alreadyDisconnectedMessage` (`clidisconnectgate.h`) tested a pending on only when
  the established state was off. On, then an unconfirmed off, then an unconfirmed on said "still on".
  - A pending on is now reported as pending, without a claim, whatever was established.
  - Order kept: unconfirmed protection first, then pending off. Nothing is released.
  - Test: `(true, false, true, ...)`, with and without Always On.
- **F6 cancellation, `c7a85bc0`.**
  - `finish()` now cancels first, before reading or logging anything.
    `DnsProbes::cancel()` closes resolver admission before it cancels the wsnet lookups.
    A running `getaddrinfo` is still not waited for.
  - The worker clears `isInResolver` under the lock when the resolver returns, so finished lookups
    are not counted as running.
  - New field `isNetworkProbingCancelledForProxy`, with its own hint (probes sent were cancelled,
    results incomplete). It is set when a run that had sent anything (app DNS, a system lookup that
    entered the resolver, or an HTTP request) is cancelled. A run that had sent nothing keeps the
    local-only flag and its hint.
  - Tests:
    - workers released from a Qt message handler during `finish()`'s logging never reach the
      resolver (15 rounds, the reviewer's reproduction);
    - finished lookups are counted as 0;
    - a cancelled run is not reported as local-only, and a local-only run still is.
- **F6 refresh order, `87d75f58`.** `firewall_policy::applyExceptionChanges` puts the new proxy and the
  remote's exception into `FirewallExceptions` together, then refreshes once, and only if something
  changed. `applyEngineTrafficProxy` and `reconcileCustomRemoteException` use it. The remote's decision
  comes from `Engine::customRemoteExceptionIp` (no lookup on the proxy path).
  - Test: with the real `FirewallExceptions`, each emitted refresh is recorded through direct, HTTP,
    SOCKS5 and back. None combines the proxy with the old remote, an unchanged state emits none, and a
    literal IP stays in each.
- **F3 initial check, `e39c67f2`.**
  - The engine counts effective changes of its requests' proxy, credentials included, in
    `proxyRevision_` (away and back counts twice). Only the counter is kept: no credentials in
    tickets or logs. The periodic check's ticket carries it too.
  - `login_proxy::initialCheckOutcome` (generation, last attempt, revision) decides before either
    result is reported: ignore, settings changed, unreachable, or as before.
  - When the settings changed:
    - neither the old proxy's error nor the stale SSL report is shown, and the old proxy is not
      polled;
    - `onProxyChangedDuringCheck` allows one retry, only for an unambiguous session login that is
      not itself a retry and whose session the server has not confirmed. It waits while the new
      settings are invalid. `retryBlockedSessionLogin` then makes it.
    - Without an eligible retry (a credentials login, for example), a neutral "settings changed, try
      again" error is shown.
  - Unchanged: certificate validation, no direct hostname lookup, no credential/2FA/signup replay,
    request proxy pinning.
  - Tests:
    - the outcome for port, credentials-only and away-and-back changes, with either result;
    - logout and a newer login;
    - a credentials-only change makes the poll ticket stale;
    - at most one retry, deferred for invalid settings, never in the excluded cases.

Local results (MSVC, static Qt):
- scopedpermits, openvpnproxyargs, proxyowner, shutdownawarewait: pass.
- firewallpolicy 51/51, firewallcontrollerwin 6/6.
- proxysettings 43/43, CLI build 50/50.
- connectivitydiagnostic 30/30.
- Mutation checks: every new rule was caught. That includes putting the logging back before
  cancellation, the refresh back between proxy and remote, and the revision out of the poll ticket.
- `/Zs` clean: `engine.cpp`, `connectivitydiagnostic.cpp`, `dnsprobes.cpp`, `httpprobes.cpp`,
  `diagnosticprobebackend.cpp`, `backendcommander.cpp`.
- moc clean: `engine.h`, `connectivitydiagnostic.h`.
- **Not run here:** the Linux suites (connectionmanager, openvpnconnection, attemptstrategy). No CM
  code changed in this round.

**Correction after the review of cfbcb240 (2026-12-14, night), `9480e84a`.** The finding was confirmed
in the code; it is not disputed.
- **Cause.** `updateProxySettings` ended the wait for the proxy and tried the retry on every preference
  change. While a connection request keeps its proxy (`RequestProxySettings`), the requests still use
  the old proxy, so the one retry went through it and was used up. The corrected proxy then took effect
  at the session's end with no retry left.
- **Fix.**
  - `login_proxy::applyEffectiveProxy` (`effectiveproxy.h`) tells `SessionLoginRecovery` only when the
    requests' proxy actually changes. A change while pinned, or one changed back, does nothing.
  - `applyEngineTrafficProxy` uses it. On an effective change it schedules the retry. Those changes
    are: the preference with no request in progress, the session's end, and a new request.
  - `updateProxySettings` no longer notifies or retries itself.
  - The retry runs from the event loop (`scheduleSessionRetry`, one call for several changes).
    `applyEngineTrafficProxy` runs inside connection-state changes and connect requests, so a login is
    never started re-entrantly there. `takeRetry` decides when the call runs, so logout, a newer login,
    invalid settings and offline deferral apply as before.
  - Unchanged: request pinning, the F6 firewall and diagnostic corrections, the proxy revision (it
    already counted only effective changes), and no password, 2FA or signup replay.
- **Tests** (`proxysettings.test.cpp`, the real `RequestProxySettings` and `SessionLoginRecovery` wired
  as the engine wires them):
  - the reviewer's sequence for port, credentials-only and HTTP-to-SOCKS5 changes. It ends at the
    session's end and at a new request: one retry, through the corrected proxy, and none after it fails;
  - an unpinned change retries at once;
  - changed and changed back while pinned: nothing used up, the wait continues;
  - settings that are invalid when they become effective: kept, made once corrected;
  - logout, a newer login, a credentials login and a confirmed session: no retry;
  - the initial check's revision across a pinned change.
  - Mutation checks, all caught: no notification, a notification on every change (the reviewer's
    case), and the engine traffic ignoring the pin.
  - The engine glue (`scheduleSessionRetry`, the call in `applyEngineTrafficProxy`) is mirrored by the
    test model, not run by it. The engine is not unit-testable here.
- **Local results:** all 9 suites pass (proxysettings 45/45, CLI build 52/52; the others as above).
  `/Zs` `engine.cpp` and moc `engine.h` clean. The Linux suites were not run here.

**Corrections after the review of d12099f7 (2026-12-14, late night).** Both findings were confirmed;
neither is disputed.
- **Shutdown, `fdb33abd`.** `cleanupImpl` destroys WSNet (`WSNet::cleanup()`), then
  `ConnectionManager::blockingDisconnect(false)` pumps events. A retry queued from the event loop could
  run then. `retryBlockedSessionLogin` read WSNet's auth hash for `takeRetry`'s arguments even with no
  retry pending.
  - `retryBlockedSessionLogin` returns first thing during cleanup, before reading any dependency.
  - `SessionRetryScheduler` (`sessionretryscheduler.h`): one call for several requests, from the event
    loop. After `shutdown()` a queued call is dropped and none is queued. `scheduleSessionRetry` and
    the blocked-result path use it, and `cleanupImpl` shuts it down right after setting `isCleanup_`.
  - The reachability poll timer is stopped at cleanup, and stops itself if it still fires. A proxy
    check that finishes during cleanup reports and triggers nothing.
  - No waits were added and normal retries are unchanged.
  - Test (real event loop): normal deduplicated deferral; a call queued before cleanup with events
    pumped after it, as in the disconnect, is dropped; requests during cleanup run nothing; a
    destroyed context runs nothing.
  - Mutations: dropping the shutdown check in the queued call and dropping the deduplication are
    caught. Dropping the early shutdown check in `schedule()` is equivalent (the queued call checks
    again).
  - **Known, not changed (upstream):** the order "WSNet cleanup, then a disconnect that pumps events"
    is upstream's (2024). Older upstream slots that use WSNet (`onNetworkChange`,
    `updateWsnetConnectivityState` and others) could in principle run in that pump too. Only the
    fork's own queued and timer-driven paths are guarded here.
- **Diagnostic tests, ``62f7253a``.** System-DNS workers are detached threads. `reset()` zeroed the
  counters while workers from the previous test (or test part) could still be alive. A late one then
  reached the next test's held start (6 waiting instead of 2) or its counters.
  - `DnsProbes::systemDnsWorkersInFlight()` is a read-only accessor for the existing process-wide
    count. It counts each worker from before its thread is created until it exits.
  - The fake counts worker starts as well as exits. `areSystemDnsWorkersDone()`: none in flight and
    started == ended.
  - `cleanup()`, every mid-test reset and every loop round release the held workers and wait for that
    (QTRY, no fixed sleep). `init()` asserts it. No cancellation assertion was changed.
  - Results on one CPU (`start /affinity 1`), 30 runs each:
    - before: 30/30 runs failed (`workersReleasedDuringLoggingNeverStart` in 30,
      `finishedSystemDnsIsNotCountedAsRunning` in 11);
    - after: 30/30 passed.
  - Mutations on one CPU, 10 runs each:
    - without the in-flight part: 10/10 failed (a worker created but not yet started is missed);
    - without the started == ended part: 10/10 passed. The gap it closes (the in-flight count drops
      just before the thread's exit is recorded) never showed here; it is kept as a safeguard.
- **Local results:** all 9 suites pass (proxysettings 46/46, CLI build 53/53, connectivitydiagnostic
  30/30). `/Zs` clean: `engine.cpp`, `dnsprobes.cpp`. moc clean: `engine.h`. The Linux suites were not
  run here.

### 11.7 Next: the Windows test round with run #32 (`839b583c`)

The user runs the tests and reports back; the session reads the logs they send. Ask before anything
disruptive. Install only where the user says (earlier rounds used the VPS; the personal PC only on
their word). Setup as in section 2: Throne at `127.0.0.1:2080`, OpenVPN TCP, Exclusive split
tunneling with Throne's core excluded, firewall Always On with Allow LAN.

Logs to collect for each test:
- the client log: `C:\Users\<user>\AppData\Local\Windscribe\Windscribe2`;
- the service log: `C:\Program Files\Windscribe\windscribe_service.log`;
- `windscribe-cli status` output;
- a Wireshark or `pktmon` capture where the test is about leaks.

1. **Install and basics.** Install the run #32 artifact. Connect and disconnect over HTTP, then over
   SOCKS5. DNS leak checks as in 11.1.
2. **Section 11.6's proposed retests**, all of them: F6 with the firewall off and on; R11; the
   Throne-down login; R1a, R1b, R3, R6a, R6b; G5, then CLI disconnect; R2 and R2b (F2 deferred, record
   only); the Always On switch in the GUI.
3. **The diagnostic with a proxy (F6).** Throne stopped and the app restarted, so the login fails. The
   log must show the proxy line and no Windscribe name in DNS. If a proxy is selected while a
   diagnostic is running, the log says the probes were cancelled, not "no network probe was sent".
4. **Proxy changed while connected (F3, pinned proxy).**
   - Saved session, Throne stopped, then start a connection: the login fails with "cannot reach the
     proxy".
   - While the connection attempt is still running, move Throne to another port and set that port in
     Proxy Settings.
   - Expected: no login retry while the connection keeps the old proxy. Disconnect: exactly one
     retry through the new port, then "Logged in".
   - Repeat with a credentials-only change, and with HTTP changed to SOCKS5.
5. **Proxy changed during the login's proxy check (F3).** Start a saved-session login with Throne
   stopped, and change the port within about 3 seconds. Expected: no stale error for the old port,
   one retry with the new one.
6. **Exit while a retry is pending (shutdown fix).** Throne stopped, a login waiting for the proxy,
   connected or connecting: quit the app several times. No crash or hang; the service log is clean.
7. **CLI firewall messages (F4).** Firewall on, then `windscribe-cli firewall off` and `firewall on`
   quickly, then `windscribe-cli disconnect`: the message must not claim the firewall is still on
   while an "on" is unconfirmed.
8. **Custom remote with a proxy (F6).** Only if the user uses a hostname remote in Advanced
   Parameters: turn the proxy on, and that remote's firewall exception must go at once (no refresh
   with the proxy and the old address).

Report back per item: pass, fail, or not run, with the log lines. Nothing is changed in the code during
the test round without the user's word; a failure is investigated and reported first.

### 11.8 VPS results, run #32 build (2026-12-14)

Run on the Windows Server 2022 VPS, 05:30-06:46 (VPS clock). The session drove the GUI and the CLI
itself, with the user's permission. Full report with log lines: `udp-socks-test/RUN32-RESULTS.md`;
evidence in `udp-socks-test/run32/` (both local, not committed: they hold public addresses). Setup:
Throne at 127.0.0.1:2080, OpenVPN TCP 443 (Manual), Exclusive split tunneling with ThroneCore
excluded, firewall Auto. The UDP-over-SOCKS flag was removed with the user's agreement, so OpenVPN UDP
was not tested.

| # | Item | Verdict |
|---|---|---|
| 1 | Install, HTTP and SOCKS5, DNS leak check | Pass: OpenVPN only through Throne; no Windscribe name in DNS outside the tunnel |
| 2 | 11.6 retests | F6 off/on, G5 + CLI disconnect, R1a, R1b, R6a, R6b, R2, Always On switch: pass. R2b: F2 routes stay (recorded). Throne-down login and R11 recovery: **fail (N1)**. R3: **fail (N2)** |
| 3 | Diagnostic with a proxy | Pass, including a proxy selected 0.7 s into a run: "its network probes are cancelled (probes sent before: yes ...)" |
| 4 | Proxy changed while connected | Pinning: pass for port, credentials-only and HTTP to SOCKS5 (no retry while connected, exactly one at disconnect). "Logged in": **fail (N1)** |
| 5 | Change during the login's proxy check | "The proxy settings changed during the proxy check; the new settings are tried", one retry: pass. "Logged in": **fail (N1)** |
| 6 | Quit while a retry is pending | Pass: connected 0.9 s, connecting 1.3 s, disconnected 0.3 s, during the check 0.3 s x2; no crash, no OpenVPN left, service log clean |
| 7 | CLI firewall messages | Pending on: pass. Pending off: **fail (N3)** |
| 8 | Hostname remote with a proxy | Pass (temporary `remote example.com`): exception removed 12 ms after the proxy change, firewall refreshed without it, no lookup with the proxy on |

Item 4 could not be run as written: with Throne stopped a connect fails within about 2 s and the CLI
refuses to connect while the login has failed. It was run with the app's proxy on an unused port
(2081) and a one-shot relay to Throne opened only for the connect, so the tunnel ran on the pinned old
port while the reachability poll saw it closed.

Findings:
- **N1 (high).** Every saved-session retry (about ten in the round) logged "logging in with the saved
  session (once)", then `onApiResourcesManagerLoginFailed, retCode = 1` 1 ms later. wsnet logs no
  attempt for it; its last lines are from the first failure: "reset failover", "Probe: all failovers
  failed, API not ready". The SSL Error prompt follows ("Login: Error: SSL error" in the CLI). An app
  restart logs in. Hypothesis, unconfirmed (wsnet's `ServerAPI` source is not public): ServerAPI stays
  in that state until reset; `Engine::setIgnoreSslErrors` calls `resetFailover()`,
  `Engine::retryBlockedSessionLogin` does not.
- **N2 (medium).** R3's second restart (and a restart 0.2 s into a connect) lands while the held
  attempt launches OpenVPN: "Can't run OpenVPN", "command 4 not sent: the helper restarted and this
  client's state is not restored into it yet" (twice), then "A required VPN process could not be
  started". The firewall stays on; nothing leaks. Restarts outside the launch window are held.
- **N3 (medium).** For about 50 ms after `firewall off` the CLI keeps the old "on": `disconnect` and
  `status` say on when it is already off, and a `firewall on` is answered "Firewall already on" and not
  applied, so the firewall stays off. Stock or fork origin not checked.
- Observations: stale dialogs queue after restarts (O8 of run #31 again); with a saved session and the
  proxy down the CLI says "Login: Unknown error" instead of the proxy message; after a restart with the
  proxy on None the saved address and port are empty.

Test-plan notes: the service log is `windscribe_service.log`; `client.log` is replaced at each start;
`windscribe-cli status` with the app closed relaunches the GUI and can hang; the CLI runs one instance
at a time.

State after the round: SOCKS5 127.0.0.1:2080, logged in, disconnected, firewall off (Auto), Connection
Mode Manual / OpenVPN TCP 443, Advanced Parameters empty.

### 11.9 Fixes for N1-N3 (2026-12-14, after the reviewer's decision)

Each finding was checked against the code before it was changed; all three were confirmed. No
disagreement with the reviewer's analysis. Not built; no build, PR or merge.

**N1, `f1224e72`.** Confirmed in wsnet 1.5.43 (the pinned source is in `build/_deps/wsnet-src`, read
only; the 11.8 note that it is not public was wrong). After a probe that finds all failovers failed
without an earlier success, `ServerAPI_impl` stays in `kFailed`; every later request is answered
`kFailoverFailed` (login `retCode = 1`) at once, without network activity, until `resetFailover()`.
Only `Engine::setIgnoreSslErrors` called it. Fix: `Engine::onLoginRequestSent`, which every login send
goes through right before `loginWithAuthHash` (the immediate retry, the uncached path and the deferred
`tryLoginNextConnectOrDisconnect_` paths), calls `serverAPI()->resetFailover()` when
`login_proxy::shouldResetFailoverBeforeSend(attempt)`: a saved-session retry that `SessionLoginRecovery`
granted, with a usable proxy, and not during cleanup. wsnet runs every ServerAPI call as a post on its
one io_context thread, so the reset runs before the session request; requests waiting for a probe are
sent by the reset. Unchanged: one retry per failure, pinning, credentials-only changes, shutdown,
cancellation, certificate checks (the reset does not set ignore-SSL). The user's own logins (password,
2FA, signup) are never resent or reset. O-b: `windscribe-cli` now shows wsnet's message for
`kSomeError` instead of "Unknown error"; the GUI is stock (it ignores login errors while the connect
window shows).
Test: `tools/wsnet-serverapi-tests/run_tests.ps1` builds wsnet's real `ServerAPI`, its probe executor and
request classes against fake HTTP and failovers, with MSVC: the failed state is retained; a granted retry
resets and really sends the session request (exactly one new request, success); a request waiting for
the probe is answered after the reset; no reset for the user's logins, a second retry, a replaced
attempt, a blocked proxy or after logout. 4/4; with the policy forced off, 2 tests fail (4 checks).

**N2, `35744809`.** Confirmed: `funcRunOpenVPN` treated "not sent: the helper restarted" like a failed
launch, retried twice 1 s apart (still refused before the restore) and ended with the launch error.
Fix: `Helper_win::executeOpenVPN` reports whether the helper answered;
`protection_report::classifyLaunchFailure` separates stopping, the helper's recovery (no answer), a
rejected config (an error detail) and a retryable failure. On no answer the connector ends as a tunnel
loss (no error), so the existing F1 hold keeps the session reconnecting, pinned to the same request, and
`resumeDeferredAttempt` resumes it once after the confirmed restore; this works in either event order
and for repeated restarts. Disconnect, a replacing request, shutdown and a failed restore keep the
existing handling (cancel, reconnection cap). An unanswered launch may have started OpenVPN in the
instance that went away: `protection_report::LaunchOutcome` makes the next launch send
`executeTaskKill(OpenVPN)` first and launch only once that is answered, so no second process starts.
Retry counts are unchanged.
Tests: `scopedpermits.test.cpp` (MSVC, passes; with the no-answer case removed, 5 checks fail): the
classification, the R3 sequence, R6a at 0.2 s, three restarts, cancel, a failed restore, kill-before-launch.
Two connection-manager tests (`testUnansweredLaunchAfterResumeIsHeldAgain` for R3,
`testUnansweredLaunchOfUserConnectIsHeld` for R6a) are in the Linux suite: syntax-checked here only.

**N3, `80d0466d`.** Confirmed with the real `firewallrequest.h`: the engine's state and pending reports
reach the frontend asynchronously, so a command before them reads the state from before the previous
one. On, off, on ended off; off, on, off ended on; status and disconnect claimed the old state. The fix
is in the frontend, so `cliAction` and `shouldForward` are unchanged: `firewall_request::RequestTracker`
(in `FirewallStateHelper`) records each request when `Backend` sends it and numbers it; `Engine::firewallOn`
and `firewallOff` emit `firewallRequestProcessed(sequence)` after the reports the request caused. While a
request is outstanding the latest is shown and decided on as pending in its direction; an older one's
report does not end it. Then the engine's own pending flags apply again, so an off or on the helper did
not confirm stays "requested, not confirmed". Always On refuses off before anything is tracked; an
outstanding off is not sent twice. The GUI toggle shows only the established state, as before.
Test: `frontend-common/backend/tests/firewallrequests.test` (the real `FirewallStateHelper` and
decisions, an engine stand-in on its own thread with delayed queued reports): both directions, an older
report during a newer request, delayed, refused and lost requests, a helper restart, superseding
requests, rapid GUI/CLI alternation, Always On. 14/14 (`run_firewallrequests_win.ps1`); with the tracker
disabled, 8 fail. Also in `run_all.sh` (3c).

Local results (MSVC, static Qt, on the final tree): wsnet session retry 4/4, scoped permits passed,
firewall requests 14/14, firewallpolicy 51/51, firewallcontrollerwin 6/6, proxysettings 46/46 and 53/53
(CLI). `/Zs` clean: `engine.cpp`, `backend.cpp`, `firewallstatehelper.cpp`, `localipcserver.cpp`,
`openvpnconnection.cpp`, `helper_win.cpp`, `windscribe-cli/strings.cpp`, `connectionmanager.test.cpp`;
moc clean on `engine.h` and the new test headers. Not run: `run_all.sh` (connectionmanager,
openvpnconnection and the rest need Linux), connectivitydiagnostic and the CLI suite (unchanged code), a
full build. Not done: N1's GUI message for O-b (stock), F2 (deferred), imported-profile hostname DNS
(separate).

### 11.10 Corrections after the review of `2a44341b` (2026-12-14)

The reviewer accepted N1, N3 and O-b for Windows retesting (527 Qt checks and five portable suites
passed after a temporary runner correction) and found three N2 gaps and a runner problem. Each was
checked against the code first; all four were confirmed, none disputed. Not built.

**Finding 4 (low), `4a37f0a7`.** `-Isrc/windscribe-cli` in `run_all.sh` (3c) made the CLI's `strings.h`
shadow the system `<strings.h>` on Linux. The test now includes `windscribe-cli/clidisconnectgate.h`
with `-Isrc` (`src/` holds only folders); the Windows script likewise. 14/14 here.

**Finding 1 (high), `1eb52ac8`.** Confirmed: any non-empty kill reply (an explicit `success=false`,
garbage) permitted the relaunch; the launch reply was read field by field, so a truncated "started"
returned success with port and PID 0; `OpenVPNController::terminateProcess` returned success after a
timed-out wait and closed the handle. Now:
- `helper_answer::readComplete` reads every field and requires nothing left over;
  `openvpn_launch::run` (the sequence `Helper_win::executeOpenVPN` runs, apart from the pipe) launches
  after an unknown outcome only on a complete kill reply that says success. The launch reply is
  "started" only when complete, success, port 1-65535 and PID non-zero; otherwise a failure with an
  unknown outcome (the next launch ends what it may have started first). The success flag is read as
  its byte and must be 0 or 1 (a bool would assert in Boost's debug check).
- No answer stays the helper's recovery (held); a cleanup the helper answers and does not confirm is an
  answered failure: two retries, then the launch error, so a healthy helper that cannot end the process
  does not loop. Cleanup, launch and recording the outcome are under one lock.
- Helper: `terminateProcess` is true only if the process had exited or exited within the wait after
  `TerminateProcess` (`protection_report::classifyProcessEnd`); otherwise false with the handle kept,
  and `executeTaskKill` falls back to the unchanged installed-path check (only Windscribe's
  `openvpn.exe`), true only once every such process has exited. No new permissions.
- Not changed: a launch the helper reports as failed after it could not end what it spawned in time
  (its own `terminateProcess` in `runOpenvpn`) is still a known failure to the engine; the helper keeps
  the handle, but the next `createAdapter` closes it. Rare (a 5 s termination timeout); recorded.

**Finding 2 (medium), `2173adcb`.** Confirmed: the hold was decided from the helper check when the
queued `disconnected()` was handled; a restore completed in between left no trace. Now
`IConnection::isEndedByHelperRecovery()` carries the connector's reason (set before the event, read
before the connector is retired); `shouldHoldSessionAfterTunnelLoss(active, restarting, reason)` keeps
the session in reconnecting either way: held and resumed once if the recovery is outstanding, started
at once (once) if it is already confirmed (the recovery hold is then false). Disconnect, shutdown, a
retired connector's event, a new request, a failed restore (held until the reconnection cap) and an
end without the reason are unchanged. The immediate start after a confirmed restore is bounded by the
reconnection cap, with no extra delay.

**Finding 3 (medium), `4489fb80`.** Confirmed: an unanswered `createOpenVpnAdapter` read as "not
created" and ended with `kAdapterNotInstalled`. Now it returns `AdapterSetup` (no reply:
`kHelperRecovering`; a reported failure or an unreadable reply: `kFailed`); `funcFailAdapterSetup` ends
the former with the helper-recovery reason (held as above) and keeps the adapter error for the latter.
A creation cut short is removed by the attempt's teardown and, at the latest, by the next creation (the
helper deletes a leftover adapter by name first); the old connector is deleted, its destructor waiting
for its thread, before the next dial, as for every redial. The adapter cleanup itself is unchanged (F2
stays deferred). Not covered: the DNS leak filter step for an unproxied OpenVPN session (after the
adapter) still reads no answer as a failed filter (`kDnsLeakProtectionFailed`); the user's proxied
setup skips that step. Recorded, not changed.

Tests and results (MSVC, static Qt, final tree `4489fb80`):
- `src/client/engine/engine/helper/tests/openvpnlaunch.test.cpp` (new; `run_openvpnlaunch_win.ps1`,
  `run_all.sh`): real `serializeResult` replies for launch (started, failed, missing, truncated at every
  length, malformed, trailing bytes, invalid flag, no port or PID), cleanup (confirmed, missing, failed,
  malformed, truncated, invalid flag) and adapter creation; a simulated helper never runs two OpenVPN;
  a failing cleanup ends after the bounded retries. 5/5. Controls: the old "any reply" cleanup rule
  fails 7 checks; the old partial read fails the truncated cases; no answer as "failed" fails the
  adapter case.
- scopedpermits: passed (reply, cleanup, process-end, hold and adapter rules). Controls: a timed-out
  wait as success fails; no answer as adapter failure fails.
- Connection-manager suite (Linux only; syntax-checked and moc'd here, not run): both event orders for
  OpenVPN TCP through HTTP and SOCKS5, for the user's connect (R6a) and a resumed attempt (R3); a bare
  end after a completed restore still ends (control); four restarts alternating the orders; a
  disconnect before the event is handled; an unanswered adapter creation held then cancelled; a genuine
  adapter error still ends.
- Unchanged and passing: firewall requests 14/14, wsnet session retry 4/4, firewallpolicy 51/51,
  firewallcontrollerwin 6/6, proxysettings 46/46 and 53/53 (CLI). `/Zs` clean: `helper_win.cpp`,
  `openvpnconnection.cpp`, `connectionmanager.cpp`, `connectionmanager.test.cpp`, helper
  `openvpncontroller.cpp`, `process_command.cpp`.
- Not run: `run_all.sh` (Linux), a full build.

### 11.11 Corrections after the review of `d0b6d0ab` (2026-12-14)

Both findings were checked against the code and confirmed; none disputed. Not built.

**Finding 1 (high), `a41f4e1f`: a launch that failed after its process was created.** Confirmed in
`OpenVPNController::runOpenvpn`: the message-channel failure called `TerminateProcess` and closed the
handle without waiting; the management-port failure ignored `terminateProcess()`'s result; both replied
`success=false` with the PID while the process could still run. The engine took every complete negative
reply as ended (`kFailed`), the connector retried after 1 s, and `runOpenvpn`/`createAdapter` dropped the
previous handle first: two OpenVPN at once. Now:
- Helper: `endProcess()` (terminate, wait, `classifyProcessEnd`) closes the handle only once the end is
  confirmed. Both post-spawn failures use it and report the PID only while the end is not confirmed
  (`failedLaunchPid`); an early exit (the fatal-line case) reports PID 0 and keeps the detail.
  `runOpenvpn` ends a process still held from an earlier launch first and starts nothing while that is
  not confirmed (`mayLaunchOver`, its PID reported); `createAdapter`/`removeAdapter` close the handle only
  after the process exited. The installed-path fallback and permissions are unchanged.
- Engine: a negative reply with a PID is `kFailedProcessMayRun`: the detail kept (a fatal line still
  ends at once), the PID never used, a confirmed kill required before the next launch (the rules of
  11.10: no answer is the helper's recovery; a kill the helper answers and does not confirm is a failure
  with the two retries, then the launch error, so no loop). PID 0 stays `kFailed`. An older helper that
  reports the PID of an ended process costs one kill that finds nothing.

**Finding 2 (medium), `84d2c0b2`: a launch after a stop.** Confirmed: `funcRunOpenVPN` checked
`bStopThread_` only after a failed launch, so a stop before the loop or during the 1 s delay still
launched; `Helper_win`'s cleanup-then-launch had no check between them. Now the loop is
`protection_report::runLaunchAttempts` (a stop checked before every launch; the delay cut short by a
stop), and `openvpn_launch::run` takes `isCancelled`, checked before anything is sent and after the
cleanup (done and recorded either way; a cancelled run is not the helper's recovery). A launch already
sent keeps its outcome as before (started: the teardown owns it; unknown: ended before the next).

Tests and results (MSVC, final tree `84d2c0b2`):
- openvpnlaunch 7/7 (new: the reviewer's three post-spawn cases, at most one process through the
  retries until a kill succeeds, an ended failure needing no kill; a stop before the loop, during the
  cleanup and during the delay launching nothing, the bounded retries and a started launch kept; the
  earlier case of a failure with a PID updated).
- scopedpermits passed (`kFailedProcessMayRun`, `failedLaunchPid`, `mayLaunchOver`).
- Controls: a negative reply with a PID as `kFailed` runs two processes (openvpnlaunch) and fails
  scopedpermits; the helper reporting PID 0 regardless fails scopedpermits; no check after the cleanup
  launches during it; no check before a launch (loop and `run` entry) launches after a stop.
- `/Zs` clean: helper `openvpncontroller.cpp`, `process_command.cpp`, `helper_win.cpp`,
  `openvpnconnection.cpp`. Not rerun (files untouched): firewall, proxy, wsnet and connection-manager
  suites. Not run: `run_all.sh` (Linux), a build.
- Limitation: a stop is seen between helper commands, not during one; a launch command already sent
  (up to the helper's ~10 s port wait) completes, and its process is ended by the teardown or the next
  launch.

### 11.12 Correction after the review of `59c7e723` (2026-12-14)

Confirmed in `HelperBackend_win`, not disputed: the stop check of `84d2c0b2` ran before `sendCmd`, which
then waited for `mutex_` and, on a reopened pipe, probed the instance before `exchangeLocked` wrote the
command; a stop in either window still launched. Fix (`f84ae167`):
- `protection_report::dispatchCommand` holds `sendCmdLocked`'s decisions (connect, the handshake or probe,
  the instance gate, unchanged) and checks a caller's stop last, under the lock, immediately before the
  command is written. A command not written is `Dispatch::kCancelled`, apart from `kLost` and `kRefused`.
- `IHelperBackend::sendCmdUnlessCancelled` (default: one check, then `sendCmd`) and
  `HelperBase::sendCommandUnlessCancelled`; used only for `executeOpenVPN`. The cleanup
  (`executeTaskKill`) and every other command are sent as before.
- `openvpn_launch::run`: a launch not written is cancelled with no outcome recorded and no cleanup asked;
  one written and unanswered stays unknown, as before.
- The post-spawn test's cases now differ (as the review suggested): the simulated helper follows
  `runOpenvpn`'s message-channel and management-port paths with its own rules (`classifyProcessEnd` per
  termination, `failedLaunchPid`, `mayLaunchOver`); a fourth case, the helper's own guard and the ended
  cases were added.

Results (MSVC, `f84ae167`): openvpnlaunch 7/7; scopedpermits passed (dispatch with the real
`InstanceGate` and a simulated pipe: a stop while waiting for the lock and during a same-instance probe,
30 rounds each, no late launch; an ordinary launch; a genuine replacement refused until restored; a lost
probe; the cleanup during a stop). `/Zs` clean: `helperbackend_win.cpp`, `helper_win.cpp`,
`openvpnconnection.cpp`. Controls: no stop check at dispatch (62 failed checks, both 30-round cases);
a launch not written taken as sent (an unknown outcome recorded); the helper launching over a live held
process; the helper reporting PID 0 regardless; the engine taking a failure with a PID as ended: each
fails. Not run: `run_all.sh` (Linux; the fake backend inherits the new method's default), a build.
Limitation, unchanged: a stop after the command is written does not recall it (the teardown or the next
launch ends that process).

### 11.13 VPS retest of N1-N3, run #33 build (2026-12-14)

Run #33: <https://github.com/driftcodes/Desktop-App/actions/runs/49370567253>, dispatched with
`{"signing":"dev-mode"}` as run #32. The user installed it, logged in, entered the custom-config
credentials and set split tunneling. Retest 12:08-12:18 (VPS clock), driven by the session (CLI,
service, Throne's window). Full report with log lines: `udp-socks-test/RUN33-RESULTS.md` (local, not
committed). Setup: SOCKS5 127.0.0.1:2080 (Throne ws-tls), firewall Auto; N2 on the built-in Toronto
location over OpenVPN TCP 443 (the CLI cannot pick custom configs).

| Finding | Test | Result |
|---|---|---|
| N1 | Throne's profile stopped, app restarted (login fails), profile started again; twice | Pass: "The session login retry resets the API failover state first", `resetFailover`, failover selected in 171-224 ms, "Logged in"; no SSL prompt |
| N2 | R3, second restart 2.2, 2.5 and 3.0 s after the first | Pass: 2.2 and 2.5 hit the launch window ("launch got no answer ... tunnel loss", held, resumed; at 2.5 "the helper confirmed ending any OpenVPN it left"); connected at ~9 s, one OpenVPN |
| N2 | R6a, restart 0.2, 0.4 and 0.6 s into a connect | Pass: 0.4 hit the launch window, 0.2 and 0.6 adapter creation ("adapter creation got no answer ... tunnel loss"); all held, resumed, connected |
| N2 | Disconnect while the attempt is held | Pass: no launch after it, no OpenVPN; the firewall off carried by the restore, confirmed 2 s later |
| N3 | CLI on/off/disconnect sequences (A, B, D, E of 11.8) | Pass: A (on; off, on) ends on with direct traffic blocked (run #32: off); E's `disconnect` and `status` say "off requested, not confirmed yet", then Off |

Not rerun: R11 and items 4/5 of 11.7 (the same retry as N1; they need GUI proxy edits). Notes for the
next round:
- Killing only `ThroneCore` does not take the proxy down (Throne restarts the core and the profile in
  about 1 s); stop the profile in Throne's window. Throne does not start a profile when it is launched.
- The session's own API traffic comes from Claude Code's `claude.exe` under
  `Claude-Data\claude-code\<version>\`, which the user's split tunneling does not exclude (only the
  desktop app's `Claude.exe` is). So each test ran as one script ending with the firewall off, with a
  watchdog that would restore connectivity after 5 minutes without a heartbeat (it never acted).
- `fw` is PowerShell's alias for Format-Wide; do not name a helper function that.
- The service log is replaced at each service start; the last instance had no warning or error.
- Server-pushed "Options error: option 'tcp-nodelay' ... [PUSH-OPTIONS]" on the built-in servers is
  harmless and not new.

State after the retest: SOCKS5 127.0.0.1:2080, logged in, disconnected, firewall Off (Auto), Throne
ws-tls running; the selected location is Toronto (it was torguard-udp before the CLI connects).

### 11.14 Remaining N1 tests on run #33: R11, items 4 and 5 (2026-12-14)

Report: `udp-socks-test/RUN33-REMAINING-TESTS.md` (local, not committed); logs and scripts in
`udp-socks-test/run33-remaining/`.

| Test | Result | Run #32 |
|---|---|---|
| R11: `proxy.invalid` written with `swc.py`, fixed in the GUI | Pass: blocked with the warning, then one retry with `resetFailover`, "Logged in"; no DNS for Windscribe names, nothing direct | recovery failed (N1) |
| Item 4 A: HTTP 2081 -> 2080 while connected | Pass: no retry while connected; one at disconnect; logged in | fail (N1) |
| Item 4 B: credentials only (temporary `tmpuser1`) while connected | Pass (4th attempt): one retry at disconnect, the new credentials sent | no login |
| Item 4 C: HTTP 2081 -> SOCKS5 2080 while connected | Pass | fail (N1) |
| Item 5: change during the login's ~3 s proxy check, at 1.66, 2.21 and 2.75 s | Pass all three: "The proxy settings changed during the proxy check; the new settings are tried", one retry, logged in | login failed (N1) |

Method notes for any later round:
- Item 4 uses `relay.py` on 127.0.0.1:2081 at the GUI connect click. The reachability poll ticks every
  5 s from the "proxy does not answer" failure and keeps retrying a closed loopback port for up to
  ~3 s, so the relay must open 3.1-3.2 s after a tick and close within 1.7 s, or the poll uses up the
  retry (three such collisions were recorded as inconclusive).
- Item 5 cannot be tested earlier than ~1.6 s into the check through the GUI: the check starts ~0.5 s
  after the window appears and opening Proxy Settings takes ~1.4 s. Clicks before the window settles
  hit the location list (one stray connect to torguard-mixed); after a restart the window can stay
  hidden, so a script must restore and focus it and abort if it is not in front (`item5.ps1`). Type
  the port just before Enter; a value typed 1.2 s earlier was once not committed.
- Each fallback connect asks "Set TCP as preferred protocol?"; answer Cancel to keep the mode Auto.

### 11.15 Imported OpenVPN regression on run #33 (2026-12-14)

Report: `udp-socks-test/RUN33-IMPORTED-OPENVPN-RESULTS.md` (local); evidence in
`udp-socks-test/run33-imported/`. TorGuard imports: torguard-tcp (`remote 67.200.108.113 995`),
torguard-mixed (`us-nj.torguard.com 1195` udp and tcp), torguard-udp.

| # | Test | Result |
|---|---|---|
| 1-2 | torguard-tcp via HTTP, then SOCKS5 | Pass: `Send to HTTP proxy: 'CONNECT 67.200.108.113:995'` / SOCKS5 handshake; exit 67.200.108.107; OpenVPN talks only to 127.0.0.1:2080 |
| 3 | Helper restart while connected | Pass: held, restored, reconnected to torguard-tcp via 2080 in 10.5 s; direct TCP blocked meanwhile; one OpenVPN |
| 4 | Restart 0.4 s into a connect | Pass: adapter creation interrupted, held, resumed, connected |
| 5 | Two restarts 2.2 s apart | Pass: "Can't run OpenVPN" (launch window), held, reconnected, one OpenVPN |
| 6 | Disconnect during the recovery hold | Pass: no launch after it, no OpenVPN, firewall Off after the restore |
| 7 | torguard-mixed via SOCKS5 and HTTP | Pass: TCP remote used, no UDP attempt; the hostname is resolved by system DNS first (known limit, `docs/fork-windows-build.md`, "Still direct") |
| 8 | torguard-udp with a proxy | Pass: "refusing to connect directly; the proxy cannot carry it", nothing started |
| 9 | Built-in TCP -> torguard-tcp -> built-in | Pass on the 2nd attempt; the 1st failed on a slow built-in node ("Tunnel test ... DNS never resolved"), which left the firewall On while disconnected (Auto) |
| 10 | SOCKS5 -> HTTP while connected | Pass: same OpenVPN kept 20 s, the reconnect used HTTP |

Monitoring: no packet to the TorGuard server's own address, no non-tunnel TCP from Windscribe or
OpenVPN, never two OpenVPN processes, no Windscribe API name in DNS outside the tunnel.
Observations, not regressions: the service logged "OpenVPNController: the OpenVPN process has not
exited; its handle is kept" at two torguard-mixed disconnects (no leftover process seen); "Blocked
non-whitelisted OpenVPN directive: setenv / tun-mtu-extra" (the import's own lines, as in run #32).
The CLI cannot pick an imported profile, but `windscribe-cli connect` with no location reconnects to
the last one, so select it once in the GUI.

State after both rounds: SOCKS5 127.0.0.1:2080, no credentials (the saved `engineSettings` decode to
the same proxy as before), logged in from the saved session, disconnected, firewall Auto / Before
Connection and Off, connection mode Auto, location torguard-udp, Throne ws-tls running; registry
backups `windscribe2-before.reg` in both folders; watchdogs stopped.

### 11.16 Phase 3 live results, run #34 build (2026-12-25)

Tested commit **`adc34884`**, VPS, IPv4 only, Throne SOCKS5 on 127.0.0.1:2080 with ThroneCore excluded.
**Accepted by the reviewer as the VPS baseline.** In every proxied run 0 packets went from the adapter to a VPN
server (positive control without a proxy: 1,810 UDP packets and 1 TCP connection start seen). No crash.

**Passed**
- UDP 1194 on the REALITY profile 3 of 3, UDP 1194 and 443 on ws-tls, each with a forced reconnect or a new port.
- TCP with the option off; option off + UDP refused; HTTP proxy; TCP over SOCKS5 with a forced reconnect; no proxy.
- Fallback to TCP: 3 of 3 with a test proxy, once real (UDP 443 on REALITY). Rule S gone before TCP dials.
- Cancel, disconnect, app killed: Rule S gone, absent in the next TCP session.
- Exclusions changed while connected: Rule S follows ThroneCore, unrelated changes leave it alone.
- Another excluded program's UDP still leaves outside the VPN, 3 of 3; excluded + exempted: 0 packets out.
- 30 minutes on ws-tls, 36 of 36 checks. Shared CDN address and port reached through the VPN by a normal program.
- Service restarted during a session, and with OpenVPN ended first: safe, new session, Rule S back after 2.6 s.
- Forced failure to delete Rule S: R1 3 of 3, R2, R3 (third try). The attempt is refused when the rule stays.
- Imported profiles: UDP and TCP TorGuard, PIA, Windscribe config, except the attempt below.

**Passed with a limit**
- Throne restarted (profile and whole program): never direct, but about 2 minutes without traffic (11.17).
- Management exclusions: both routes present in every session; no live RDP connection after 10:33 to prove it with.
- In the forced-failure cases Rule S outlived the start of the TCP tunnel by about 0.17 s, before "Connected".

**Failed or inconclusive attempts**
- torguard-mixed, first of three: connected, no traffic (11.17). Cause not proven.
- T4a (1), T12 (1), R3 (2): set-up or observation mistakes, repeated successfully.

**Not tested / still open**
- CDN rotation on a *working* tunnel (Throne changed servers, but the tunnel had not recovered yet).
- Adoption of a surviving tunnel: OpenVPN ends with the service, so the case did not occur.
- IPv6, Always On, home-network validation.
- Forced failures of begin, commit and rollback on real Windows; Throne profiles that use UDP themselves.

**Deviations:** build #34 was installed before preflight; round B ran on the owner's word before the review of
round A; the CDN test used the other profile instead of a copy with a second address.

### 11.17 Follow-up investigation of run #34 (2026-12-25; saved evidence and source only)

**1. Recovery after Throne restarts.**
- OpenVPN has its own SOCKS control TCP connection and relay; Windscribe's probe uses another, short one.
- The loss is reported at once: `read UDPv4: Connection reset by peer (WSAECONNRESET) (code=10054)`, first line
  within 3.4 s, third at most 2.0 s later, 206-457 lines in the runs. It never appeared in a run without a Throne
  stop. OpenVPN only logs it, never looks at the control connection again, and waits for the pushed
  `ping-restart 120`. Windscribe gets the lines and has no rule for them.
- An unreachable proxy ends the session (`kProxyUnreachable`, hard stop), also while reconnecting. So faster
  detection alone would turn the delay into a stopped session while Throne is still down.

**2. New fault: a soft restart dials the VPN server.** `phase2_socks_client()` (OpenVPN `socket.c`) connects to
`lsa->current_remote`, then replaces that list with the VPN server's address. `initialization_sequence_completed`
sets `no_advance`, so `do_close_link_socket()` keeps the list on a soft SIGUSR1, and the next control connection
goes to the VPN server.
- Seen in both automatic restarts: 2 SYNs each, on the VPN adapter only, because `persist-tun` kept the routes.
- The main firewall does not stop it: it permits the connecting IP for the VPN programs.
- A profile without `persist-tun` (the TorGuard UDP profiles) loses its routes *before* the reconnect, so a short
  direct TCP connection to the VPN server is expected there. **Not tested.** OpenVPN TCP is not affected.

**3. Proposed, waiting for review (nothing implemented):**
- First: in a UDP-over-SOCKS session never release OpenVPN's hold after `RECONNECTING`, end the process and start
  a new one; plus an OpenVPN patch that forgets the replaced address.
- Then, together: treat 3 relay errors within 5 s without received data as a dropped tunnel; and after an
  established session wait for the proxy (every 2 s, at most 2 minutes, firewall on, no direct fallback).

**4. torguard-mixed.** 189 packets went into the tunnel, 0 came back, also for a connection without DNS. Endpoint,
login, routes, Throne's UDP and filters were as in the good runs. That server did not push `compress`; the other
36 saved TorGuard connections all did. Likely that server's fault, not proven. Retest: the same server
by address, UDP and TCP, with a good server as control.

**5. Imported hostnames.** Looked up by the Windscribe process itself (A and AAAA, plain DNS to 1.1.1.1), once per
attempt, 12-17 ms before dialling, firewall already on. None while connected or after disconnecting. Known behaviour (5.1). Not
covered: an automatic reconnect of a hostname profile, and loading the folder.

**6. Maintenance items (not changed):** the periodic check should also remove a Rule S that is no longer wanted
(5.14); the text "Restoring after a service restart (not confirmed)" (`src/windscribe-cli/strings.cpp`, and the
tray) also appears when only the periodic protection check repairs something.

### 11.18 Stage 2: restart protection for OpenVPN UDP over SOCKS5 (2026-12-25; live results in 11.20)

Design and loopback evidence were reviewed first (Stage 1: 11 cases with the packaged OpenVPN, all addresses in
127.0.0.0/8). What it does: 5.13, last item. The rules behind the details:
- **Kill timer.** `armKillTimer()` / `disarmKillTimer()` queue to the object's own thread and carry the run number
  (`runNumber_`, one per `startConnect()`); in any other run, or once disconnected, they do nothing. The timer's
  own expiry does nothing once the connector is disconnected: the helper's kill ends whatever OpenVPN it runs.
- **Version mismatch (Windows).** An empty answer to `executeOpenVPNSocksUdp` is an older helper or a restarted one
  before the restore. `openvpn_launch::isLaunchCommandUnknown` asks for the instance id afterwards: the instance
  that holds this client's state does not know the command → an answered failure (two retries, then
  `kLocalProcessLaunchFailure`), else the usual recovery.
- **Kill without an answer.** `Helper_win::executeTaskKill(kTargetOpenVpn)` that is not confirmed makes the next
  launch end the old process first (`LaunchOutcome::onKillUnconfirmed`), as an unanswered launch already did.
- **Configuration unreadable at the SIGHUP** (deleted, emptied, unknown option, broken certificate, no remote,
  locked): OpenVPN exits with code 1, no direct connection (2 runs each, loopback, packaged OpenVPN).

Tests: `openvpnproxyargs`, `ovpndirectivewhitelist` (`usesUdp`), `openvpnlaunch`; `openvpnconnection` drives the
real connector against a scripted management interface and helper (`FakeOpenVpn`, `ScriptedHelperBackend`);
`connectionmanager` (`testRestartThenProcessEnd*`, `testUserStopDuringRestartStartsNoAttempt`). They were built and
run on Windows with MSVC outside the repository. **Not compiled or run for Linux and macOS**: run
`tools/fork-linux-tests/run_all.sh` before relying on them there. (Until 11.19 the POSIX connector tests listened on
`WS_OVPN_MGMT_SOCKET` and removed what was there first.)

### 11.19 Corrections after the review of Stage 2 (`ce863246`; 2026-12-25; live results in 11.20)

- **P1, unbounded worker.** The rule now: whoever reports the end of a run (`disconnected()`, or an error that ends
  it) stops that run's event loop in the same step (`OpenVPNConnection::reportRunEnded`), so the connection thread
  ends whether or not OpenVPN closes its management connection. Details to keep:
  - The loop and its timers belong to one run (`RunLoop`, new in `startConnect()`, never restarted). Stopping a loop
    leaves its pending read behind; in a restarted loop that read would end the *next* run.
  - The connection thread changes the state with `advanceState()`, which refuses once the end was reported.
  - The unconfirmed kill still precedes the next launch (`LaunchOutcome::onKillUnconfirmed`); a kill that went out
    while a launch was under way is repeated after it (`isKillRequested_`).
  - The same defect had more entrances, all sessions: OpenVPN's "write UDP ... 10065 / 10054" (reported the end, went
    on reading and left the process running; now killed), `blockingDisconnect` before sleep (polls without an event
    loop, so the kill timer cannot fire: `waitForDisconnect()` checks it) and a connector deleted before its end
    (`endRun()`: the rest of the kill timer's time, then the kill). ConnectionManager is unchanged.
  - Not limited by this: a helper call in progress (bounded by the helper backend) and a blocking write to a full
    management socket (the connector only writes a short line in answer to one, or to the user).
- **P2, kill reply.** `Helper_win::executeTaskKill` and the cleanup before a launch read it with one function,
  `openvpn_launch::readKillReply`: complete, a flag of 0 or 1, nothing after it. `helper_answer` checks a string's
  length field against the reply before allocating. The POSIX helpers' reply is one flag, its value is unused in the
  connector and those helpers end an old OpenVPN before every launch: unchanged.
- **P3, test isolation.** `managementSocketPath_` (POSIX) is `WS_OVPN_MGMT_SOCKET` in the app; the tests set it to a
  socket in their own temporary directory. Nothing is removed at the app's path, and a failed listen fails the test.

Tests: `openvpnconnection` (`testUnansweredKillEndsWorker`, with the whole 10 s in one row,
`testKilledRunLeavesNothingForTheNext`, `testEndedRunIsNotRevived`, `testUdpWriteErrorEndsRun`,
`testSleepDisconnectIsBounded`, `testDeletionBeforeTheEndIsBounded`, `testKillDuringLaunchEndsTheLateProcess`,
`testIncompleteKillReplyIsRetried`; POSIX: `testManagementSocketIsTheTestsOwn`) and `openvpnlaunch`
(`testKillReplies`). Built and run on Windows only, as in 11.18; the POSIX test is compiled but not run.

**P4, review of `7d692e71` (2026-12-25).** OpenVPN launched, its management socket not reached, then a stop: the
connection thread ended and left the kill to the timer. A connector deleted before the 10 s were up took the timer
along: no kill, and nothing recorded for the next launch. Now whoever gives up on the management socket ends the
process first, on the connection thread (`OpenVPNConnection::endProcess`), then reports the end:
- a stop, seen after a failed attempt or in the wait before the next one: kill, `disconnected()`; no longer after 10 s;
- the 20 s limit (`MAX_WAIT_OPENVPN_ON_START`): it reported the error and left the process running; now a kill first.
  A stop is looked at before the limit: ConnectionManager ignores an error while it stops, and would have gone on
  waiting for `disconnected()`.
No newer process can be hit: the end is reported after that kill, and `isKillRequested_` lets only one side send it,
this thread or the kill timer. An unconfirmed kill still precedes the next launch. Tests:
`testStopDuringManagementRetryEndsTheProcess`, `testStopBetweenManagementRetries`,
`testKillTimerDuringTheUnreachableKill`, `testUnansweredKillDuringManagementRetry`,
`testUnreachableManagementEndsTheProcess` (the whole 20 s).

**P5, review of `7b7e4035` (2026-12-25).** A stop that came while the connection thread waited for the helper's kill,
after the 20 s limit or a failed check of the management peer, still ended with `error()`. ConnectionManager ignores
errors in `kStopping` and waited for `disconnected()` for good. Now every run's end goes through one rule
(`setCurrentStateAndEmitError`): a stop requested before the end makes it `disconnected()`, else the error is
reported. The stop and the end are set under `runEndMutex_`, so a stop at that very moment is answered too: by the
thread, or by `startDisconnect()`, which finds the run ended. The kills after a failed peer check, a UDP write error and
a refused local proxy now go through `endProcess()` as well, so the kill timer cannot send a second one. Tests:
`testStopDuringCleanupWins`, `testStopAndFailureAtOnce` and, with the real ConnectionManager,
`testManagerStopDuringCleanupFinishes` (finished once, nothing dialed again).

### 11.20 Stage 3: live tests of build #35 on the VPS (2026-12-26)

Build #35 = `778ce0f9`, run 51912461542 (attempt 2). IPv4 only, through the real Throne. A Windows Firewall rule that
let the fork's OpenVPN reach loopback only stayed on in every proxied run; its drops were recorded, packets were
captured, and the acknowledged hold releases were counted per process.

- **Restart protection:** 19 restarts caught by the app (Throne's profile restarted, Throne closed and opened, Throne
  left off, stops around the restart, service restarted). Each time the app ended OpenVPN 3 to 21 ms after its restart
  message; where nobody had stopped the connection, a new process connected through Throne. One release per
  process, 0 attempts past the proxy, 0 packets to VPN servers. New session after about 38 s on TorGuard (`ping-restart` 30 s), about 129 s on Windscribe servers (120 s).
- **App ended by force before the restart:** OpenVPN waited on its management port and dialled nothing, the firewall
  stayed on; the app ended it when it came back. This does not single out `--remap-usr1`: the hold alone does it.
- **Hanging OpenVPN (threads paused):** Disconnect took 11 s, through the 10 s kill timer. Without a stop, the automatic
  mode went on to TCP 443 after about 55 s.
- **Service restart:** the split tunnelling routes are gone for 2 to 4 s, then restored. Build #34 did the same.
- **TCP over SOCKS5 restarts inside its process** and is released again. That is the design (11.18): the limit of one
  release is for UDP over SOCKS5 only.
- **Failed:** torguard-mixed on one of its servers connects and carries no traffic, with #34 as well. The same profile
  on another server is good. Probably the server; not proven, it was not tried without the proxy.
- **Not covered:** IPv6, Always On, reboot, sleep; the exact `RECONNECTING` moment for a stop (missed by about 40 ms in
  5 of 5 tries); the helper's layer alone; a server-sent restart; the P4 and P5 moments (unit tests only).
- **Open:** the Linux test suite before a merge; the WireGuard build cache correction before the next build.

### 11.21 Corrections after Stage 4, T0 and the IPv6 tests (2026-12-27; not built)

| Commit | What |
|---|---|
| `9ed8a24f` | Always On across a restart. The setting has a key of its own (`HKLM\SOFTWARE\WindscribeService`), written permanently and confirmed; an old value is taken over by the installer and by the helper before anything can remove protection; an unreadable or damaged value counts as on |
| `1dabfebb` | OpenVPN UDP over SOCKS5 is on by default (the user's request; it reverses the earlier "off by default" rule). Off with `ws-no-openvpn-udp-over-socks` |
| `ee105bfe` | `src/helper/windows/lan_rules.h`: with Allow LAN off an imported profile no longer opens the local network (LAN, ULA, mDNS, LLMNR, NetBIOS). DHCPv6 is let through in both rule sets: UDP 546 to 547, `ff02::1:2` and `fe80::/10`, for `svchost.exe` (corrected: the filter names the program, not the DHCP service, see 11.22) |
| `80334393` | Through a proxy no direct exception for the VPN server; `10.255.255.0/24` is refused as an endpoint (`ConnectError::kReservedEndpoint`) |
| `75997e7f` | `proxy/proxyretry.h`: a passing failure of the proxy is retried through the same proxy (5, 10, 20, 30, 30... s), one deadline per outage, for a session that was connected and for the app's own connection at its start under Always On or Always On+ |
| `e721d840` | `ConnectStateHelper` delivers states in order: the command line no longer reports an old failure and drops Disconnect while the app connects. Reproduced first by `connectstatehelper.test` |
| `d11471e3` | The saved session's login is retried (3, 10, 30 s) while the proxy answers, then reported as no connectivity, not as an SSL error; a saved account that only lacked connectivity may connect from the command line and automatically, whichever of the network change and the login error comes first (`savedsession.h`) |

**Deliberate limits**

- If a restart already removed the old value before the upgrade, nothing on the disk says that Always On was
  selected until the app starts once: the first restart after such an upgrade is not guaranteed.
- Rules that build #35 made permanent for an imported profile keep the local network open after the upgrade until
  the app's first firewall request.
- The user's own connect still reports a proxy failure at once; only the two cases above are retried. A SOCKS UDP
  refusal is retried only for the codes 1 and 3 to 6; unknown reasons never.
- A proxy that grants a UDP relay which does not work costs about 30 s per connection in Automatic mode before TCP.
- An imported profile with Allow LAN off can no longer use a DNS server on the local network when connected, like
  Windscribe's own locations. A profile with a host name whose DNS server is the router needs Allow LAN under
  Always On+.
- (Superseded by 11.22: wsnet now reports a refused certificate on its own.)

**Tests changed on purpose:** the literal remote with a proxy (now no exception) in `firewallpolicy.test`; the
answering proxy in `proxysettings.test` (now its own outcome, before "as before").

**Live tests still to do on the corrected build:** see the list in the report of 2026-12-27 and in the review:
fresh installation and upgrade from build #35, first and second restart, the old value present and already missing,
both Always On modes and Off, delayed sign-in and app start, IPv4, IPv6 and DNS seen from outside; then LAN, DHCPv6
renewal, retries, command line.

### 11.22 Corrections after the review of `c1c32a43` (2026-12-27)

The reviewer's six diagnostics on `c1c32a43` were reproduced with identical results before anything was changed.

| Commit | What |
|---|---|
| `dfff25b2` | Finding 1. The default blocks as Windows has them decide, at the service's start and in every retry. Always On saved and blocks missing: they are put back; without any firewall the smallest one is installed (default blocks, DHCP, loopback, neighbor discovery, local network closed), the DNS baseline first; tried again and reported as pending until read back. Never saved, off, or unreadable without any rules: nothing is put up |
| `62706370` | Finding 2. "Off" is an answer only when the old place is known not to say otherwise. A known "on" is written to the permanent key and read back before the installer stops the old service (10 tries, 300 ms apart); if that fails the update ends and the version in place keeps protecting |
| `73a91b64` | Finding 3. wsnet patch 0002 reports a refused certificate (curl's verification errors) on its own; only that offers to ignore certificates. Everything else, a cut-off handshake included, is a connection error, for the window, the command line and the automatic connection |
| `efcd4846` | Finding 4. `lan_rules::localPermits`, `firewall/scopedendpoints.h`: what the connection uses in the local network is named by the client, each for its own purpose (below). A test of its own for the UDP default (`extraconfig.test`) |

**Permits in the local network with Allow LAN off** (the VPN server and the proxy for every location, DNS for imported profiles)

| Address | Programs | Protocol and port | When |
|---|---|---|---|
| VPN server, without a proxy | VPN programs, System | the attempt's; any only if an advanced parameter (`remote`, `port`, `rport`, `proto`) or the protocol (IKEv2) leaves it open | the session |
| Proxy | Windscribe's | TCP, the proxy's port | while selected |
| UDP relay of a SOCKS5 proxy, at the proxy's own address | Windscribe's | UDP, the port OpenVPN reports (`SOCKS proxy wants us to send UDP to`) | that attempt and session |
| The DNS policy's servers | Windscribe's | UDP and TCP 53 | only while the VPN server's name is looked up; not under Always On+, not connected |

A proxy, a ping target, the server and the tunnel's own DNS never get port 53 by being an exception.

**Deliberate limits**

- With Always On saved and no rules, the computer is closed until the app's first request: remote access works only
  through the provider's console, or through what the user excluded once the app runs. A client that runs gets 15 s to
  restore its own rules first. The service cannot prove protection for the time before it started.
- A SOCKS5 relay at another address in the local network than the proxy is not opened; the attempt gets no answer over
  UDP and goes on to OpenVPN TCP through the same proxy where Automatic mode or the profile has it. No case opens all
  ports.
- With Allow LAN off, an imported profile's ping name and API names are not looked up at a DNS server in the local
  network, except during the lookup window above. Like Windscribe's own locations.
- DHCPv6: the permit names `svchost.exe`. Any service it hosts could use UDP 546 to 547 with these addresses. That a lost
  lease comes back is still to be tested on the IPv6 VPS.
- The failed migration was never observed on a real installer, only in the tests.

**Follow-up review of `8643cf94` (P1), corrected in `0089dc1e`.** The client's `firewallOn`, alone or in
`restoreClientState`, cleared the service's pending restore before it was applied. If it then failed and the client was
gone or hung, nothing put the blocks back. Now:

- `PendingFirewallWork::onFirewallOn()` ends only what would remove something. `onFirewallOnApplied()` ends a restore
  only when the default blocks are read back as installed (not by the request's answer), and otherwise goes on with it,
  or starts one if Always On is enabled or its setting is not known.
- The client's 15 s turn runs from the first moment and is not extended by failed requests. Off cancels everything.
- The order of the command is `scoped_permits::runFirewallOn`, used by `firewallOnImpl` and by the tests.
- Found on the way: a pending start decision (setting not readable) and the startup removal of the LAN permit were
  dropped in the same way; a restore under way became a start decision while the firewall could not be read, which could
  make a running client's commands be refused. All three corrected.
- The reviewer's program passes unchanged (13 of 15 before, 15 of 15 after). Permanent tests:
  `testFailedClientRequestKeepsTheRestore`, `testClientRequestIsCheckedByWhatIsInForce`.

**Recovery tools outside the repository** (both VPS machines) had to learn the new place of the setting, see the live
plan: stop the service, set `HKLM\SOFTWARE\WindscribeService\FirewallOnBoot` to 0 if that key exists, remove the old
value, remove the rules, start the service, look again after 25 s.

**Live tests still to do, on the build made from the reviewed commit (not on #36):** the validation plan (fresh installation, upgrade
from build #35, both Always On modes and Off, delayed app start, two restarts, effective local network rules, IPv4,
IPv6 and DNS seen from outside, DHCPv6 lease).

### 11.3 VM results, run #28 build (2026-12-12)

Machine: Windows Server 2022 VPS, public address on the only adapter, no LAN, reached over RDP; the
session ran there with its own programs and the RDP client IP excluded by IP. Throne 1.4.6 (sing-box
mixed inbound on 127.0.0.1:2080, VLESS profiles on its Xray core inside `ThroneCore.exe`), profiles
"reality" (TCP) and "ws-tls" (CDN address). Proxy SOCKS5 unless noted; flag on; firewall Auto/Before
Connection unless noted; Allow LAN off. Captures: pktmon on the adapter, WFP drop events (5152),
Windscribe.exe socket sampling, client/service/OpenVPN/Throne logs.

Phase 3 trace with Throne's core excluded as an app (item 8/9):
- Firewall on: relay on the adapter address; OpenVPN's UDP to it dropped by the WindscribeFirewall
  block-all at ALE connect (5 retries); "Connection timed out" → error 28 → OpenVPN TCP, connected.
- Firewall off: the packets reached the relay port, but Throne had already closed it: `dial udp
  127.0.0.1:<port>: connect: The requested address is not valid in its context` (sing-box → Xray hop).
  Same with both profiles. With Windscribe disconnected Throne offers the relay on 127.0.0.1 and carries
  UDP (STUN through it saw the VLESS exit). Note: DNS queries are no UDP test through Throne, sing-box
  answers port 53 itself.

With the workaround (core not excluded, VLESS server IP excluded; note that the ws-tls server's
address is a shared CDN address, so this exclusion also let any other program reach it outside the
VPN, see the user guide):

| Test | Result |
|---|---|
| Automatic and manual UDP, built-in server | UDP:443, relay 127.0.0.1, no direct UDP to the node, no drops |
| Manual TCP / manual WireGuard | TCP connects / refused (text says TCP only, see 5.13) |
| Imported UDP-only and TCP profiles | both connect through Throne |
| Disconnect x4 (4a, follow-up 1) | Windscribe.exe sockets only via tunnel or 127.0.0.1:2080; no Windscribe DNS on the adapter; race not provoked |
| App start disconnected, also with `NO_PROXY=*` (phase 1) | API by name via Throne; no Windscribe DNS or direct sockets |
| DNS leak, disconnected with firewall on | nslookup to adapter and other public DNS, and the Windows resolver: all blocked |
| DNS leak, connected; adapter DNS changed while connected | adapter DNS blocked (also via the tunnel), new one blocked within 5 s |
| Wrong port / login Throne does not want | "could not reach the proxy" in 4 s / "refused the SOCKS5 handshake" at once |
| Invalid proxy | GUI refuses an empty address; None → SOCKS5 keeps the old fields; the invalid state was seen in the real setup's log (requests refused, not direct) |
| HTTP proxy: Automatic / manual UDP / imported UDP / imported TCP | TCP / refused / refused / connects |
| Always On: connect, disconnect | UDP connects; after Disconnect firewall stays on, DNS and direct HTTPS blocked |
| reality profile (its IP excluded) | UDP through Throne works (STUN), but OpenVPN UDP:443 got no answer → TCP after 30 s; manual UDP:1194 connects. Profile flow `xtls-rprx-vision`, no mux: Vision's UDP/443 refusal is the likely cause (not confirmed) |

Not run there: reboot / Always On at boot and helper restart (lockout risk), router-DNS outage, Allow
LAN, network pull. They still need the user's home PC.

### 11.23 The first seconds of Windows (2026-12-28; not built)

**Found** with build #37 on the second VPS, in packet recordings that run from the start of Windows. With Always On
in force and no app, each of two restarts let out at 3.4 to 3.5 s four DNS questions to the local resolver and two
NetBIOS broadcasts, and one TCP reset to a connection attempt from outside (4.3 and 3.6 s). Afterwards nothing until the end, about
five minutes. The probes started at 12 s and saw nothing: only a recording shows this.

**Cause.** The firewall's rules are persistent filters. Windows applies them when its filtering engine (BFE) runs;
the network is up shortly before. The helper starts later still and cannot close this. Upstream has no boot-time
filters either (read, not tested).

**Correction.** `start_rules.h` (portable table) and `start_filters.cpp` add boot-time copies of the default
blocks and the essential permits (DHCP, DHCPv6, neighbor discovery, loopback; narrowed further in 11.24). Windows ends
them itself when the persistent rules apply, without a gap. The reset does not come from a program, so those blocks
do not see it; Windows's own "silent drop" callout at the inbound transport discard layers does, at boot time and
persistent, never for loopback. While the firewall is on, a connection attempt to a closed port is therefore not
answered instead of refused, as with Windows's own firewall.

- Written and removed in the main firewall's transactions, whatever turned it on (replacement: see 11.24). With Always On off the helper
  removes them with the firewall at its start, as before.
- **Own sublayer, on purpose.** Windows leaves boot-time filters out of an ordinary listing, and refuses to delete a
  sublayer that holds one (both checked on Windows Server 2025). In the firewall's sublayer, an earlier version could
  not turn its own firewall off after a downgrade. What an earlier version leaves behind closes only the first seconds
  and keeps the silent drop; the next on or off of a version that knows them replaces or removes it.
- `checkBootBlocks()` counts them: after an update without an app start the helper adds them by itself.
- They do not stop the firewall from going on; without them the request is reported incomplete. `off()` and
  `-firewall_off` succeed only with them gone.

**Checked, without a build:** `scopedpermits.test` (the rule table as Windows arbitrates it, the packets of the
recordings among them); new `startfilters.test` (writes, reads and removes the filters in a transaction that is
always aborted; needs elevation); 16 deliberate breaks, all noticed. The helper's own sources linked to a small driver on
the second VPS: on, on again, rules lost, restored, off, and off by the previous version's way. Then two restarts
with these rules and Always On saved: nothing out but DHCP, DHCPv6, neighbor discovery and multicast listener
reports, with 115 connection attempts arriving between 3 and 6 s each time. Not covered: the app, an update, other
versions of Windows, a network card other than that VPS's.

The recovery tools outside this repository look for the new rules by name (`WindscribeFirewallStart`).

### 11.24 Review of 11.23: kept whole, narrow, removable (2026-12-28)

The reviewer's program reproduced every finding on `2b0e9692`.

**P1, protection lost or incomplete without notice.** An ordinary firewall request deleted the start rules first and
committed whatever part of the new ones Windows accepted; `readBlocks()` looked at the blocks only, not at a missing
DNS veto or at a disabled filter.
- `start_filters::ensure()` writes nothing when the whole set is in place. Otherwise `scoped_permits::replaceFilters()`
  adds the new set beside the old one and deletes the old only when every new filter is in. On a failure it takes the
  added ones back: the old set stays, the runtime firewall is still committed, and the request is reported
  incomplete, so it is sent again. (WFP has no transaction inside a transaction.) The restore at a service start still
  requires them and commits nothing without them.
- `readBlocks()` compares every filter with the expected one: layer, flags (disabled ones included; `INDEXED` is set
  by Windows and ignored), action, callout, weight and conditions. Missing, changed, disabled, doubled or added means
  not whole, and `verifyInstalledRules()` and `checkBootBlocks()` have it repaired.

**P2, exceptions.** DHCPv4 only as UDP from port 68 to 67 by `svchost.exe` (the answer belongs to that flow; the
permit for a local port 67 is gone). The link-local permit is gone, and with it the DNS veto it needed. Left for IPv6:
DHCPv6 (546 to 547, `svchost.exe`, `ff02::1:2` and link-local servers), ICMPv6 130 to 137 and 143, loopback. These are
the start rules only; the runtime firewall's own DHCP and link-local permits are upstream's and unchanged.

**P2, removal.** Everything that turns the firewall off removes the start rules, also when nothing else of it is
left: `off()`, `-firewall_off`, the service's start with Always On off, an uninstallation.
- **Downgrade.** The firewall stays in place during an update, and a version from before 11.23 cannot remove these
  rules. The uninstaller of the version being replaced therefore removes them (`WindscribeService.exe
  -start_rules_off`), unless the installer that runs it says that its version knows them, through an environment variable
  (`start_rules_update.h`). The rest of the firewall stays, as before.
- **`tools/fork-recovery/start-rules.ps1`** needs no Windscribe at all: it lists the filters of every layer with
  explicit boot-time enumeration (`FWP_FILTER_ENUM_FLAG_INCLUDE_BOOTTIME`), and with `-Remove` takes out all of them
  and their sublayer in one transaction. Exit code 0 none there, 1 some, 2 not known. The recovery tools outside this
  repository contain it, and call it after `-firewall_off` and again at the end.

**Checked, without a build:** `startfilters.test` includes `start_filters.cpp` with Windows's calls made to fail at each
step in turn, each filter missing, changed or disabled in turn, and only the boot-time ones left (an ordinary listing
then shows none). `scopedpermits.test` has the replacement and the narrowed exceptions. The helper's own sources in a
small driver on the second VPS: a refused start rule left the earlier set and committed the firewall; the next
request repaired it; `start-rules.ps1` found and removed 18 boot-time filters with nothing else left. One restart with
Always On saved and the narrowed rules: nothing out between 3 and 6 s but DHCP, DHCPv6, neighbor discovery and
multicast reports (116 connection attempts arrived), all layers whole when read back. The installer and uninstaller
changes are compiled, not run: that needs a build. The Linux suite was not run here.

20 deliberate breaks, 19 noticed. One showed a gap in the test (a filter with only its conditions changed), closed.
The one not noticed, a refused deletion ignored in `remove()`, changes nothing by itself: Windows then refuses to
delete the sublayer. With both ignored it is noticed.

---

### 11.25 Build #38 on the second VPS, and the exceptions without a proxy (2026-12-28)

Build #38 is `71729eae`. Live results on the second VPS (real IPv6): the start of Windows stays closed with a
SOCKS5 proxy, before and after an update; repair, removal, recovery, reconnect after an outage and the narrow
openings in the local network behaved as designed; the uninstaller, with Always On on, leaves nothing that
closes the computer.

**Known limit of the update from build #35.** #35 may have lost its saved Always On before the update. Then
nothing says it was on, and a restart before the app has started once is open. One start of the app repairs it.

**Found on a fresh installation (no proxy, default settings): a leak.** Always On, two restarts, nobody signed in:
a program that is not Windscribe's completed TCP to 1.1.1.1:443 with the real address in every round. The rules
for the first seconds were not the cause. `FirewallExceptions::getIPAddressesForFirewall()` puts the DNS policy's
servers (default Cloudflare), ControlD's, the API hosts and all ping targets into the list for every program.
Upstream's code does the same; the fork had limited it only with a proxy. It was not compared live with the
official app.

**Fix (Windows).** The reviewer confirmed the leak in the packet recordings and the limit to programs, and asked for
three changes to the first version (`c02c9cc3`): no ping permit for every program, no open remote, and rules left by
an earlier version put right without the app.

| Address | Programs | When and what |
|---|---|---|
| DNS servers, ControlD; without a proxy API hosts and the locations' ping targets | Windscribe's | not connected, not Always On+; any port (`windscribeOnlyIps`) |
| Advanced-parameters `remote` | `windscribeopenvpn.exe`, System (its driver) | while a session's OpenVPN uses it, Always On+ included; TCP or UDP, the port if known (`firewall_policy::customRemoteTransport`, `lan_rules::customRemotePermits`); not persistent |
| Loopback, the proxy | every program | unchanged |

- **No ICMP ping with the firewall on** (`ping_policy`, `PingManager::setIcmpAllowed`). A permit with a program
  condition does not cover `IcmpSendEcho2` (measured on Windows Server 2025), so it could only be for all.
  Locations are measured over HTTP, also with `ws-use-icmp-pings`; an imported profile's server is not measured and
  not counted as failed.
- **The remote.** Only OpenVPN connects to it in the place of the server. WireGuard picks the node with that address
  and IKEv2 dials it as its server, so both have the ordinary server exception. An imported profile does not get the
  advanced parameters. Never "any protocol": with System among the programs a ping could be covered.
- **Rules of an earlier version** (`rules_migration.cpp`). They are persistent and stayed until the app had started.
  Now the service removes, at its start and after its blocks were seen to, every persistent permit in the firewall's
  sublayer that weighs less than 4 and has no program, no adapter and more than loopback. One transaction: if a step
  fails nothing changes, and it is tried again with the service's other retries. Rules of this version carry
  `rules version 2` in the sublayer's description and are not touched; raise `kRulesVersion` when a persistent
  permit is narrowed again. Permits that are not persistent stay (an excluded RDP address during an update).

macOS and Linux cannot limit a permit to programs and are unchanged.

**Limits.** The proxy's address stays open to every program, as before (loopback for a local Throne). A `remote` given
as a hostname is looked up by OpenVPN itself, as before. If the service cannot identify Windscribe's programs, it
opens none of these addresses and the request counts as incomplete.

**Checked, without a build (Windows, 2026-12-28):** `firewallpolicy` 61/61 (new: `testNoIcmpPingUnderTheFirewall`,
`testCustomRemoteOnlyForOpenVpnDuringASession`, `testCustomRemoteTransport`), `connectionmanager` 287/287,
`firewallcontrollerwin`, `connectivitydiagnostic`, `proxysettings`, `extraconfig`, the attempt strategies,
`ikev2connection`, `wireguardconnection`, `scopedpermits` (new: `testObsoletePermits`, `testCustomRemotePermits`),
`rulesmigration` (new: against Windows itself, in a transaction that is always aborted and a sublayer of its own),
`startfilters`, `openvpnproxyargs` (without `/WX`) and four more of the helper's suites. 42 deliberate breaks, 41
noticed. The other, a failed listing ignored before the deletion, changes no result: the check afterwards refuses.
The service's own calls to the migration are compiled, not tested by a suite: the update on the second VPS shows them.
Not run here: `openvpnconnection` (compiled only), `phantomwireguarddevices` (it removes every phantom WireGuard
device of the machine; its files are unchanged) and the Linux suite.

**Still to show with a finished installer:** the update from #38 with its rules in place and a restart before the app
runs; the fresh installation with Always On and two restarts again; that login, location latency and a connection
without a proxy work with Always On on; the remote; SOCKS5 and Always On+ again.

### 11.26 Build #39 live, the ICMP errors of the first seconds, and build #40 live (2026-12-28 and 29)

**Build #39 (`d15d0c02`), second VPS: no leak.** The update from #38 (its wide permits are gone 5.8 s after the update
begins, without the app) and two restarts; a fresh installation with Always On and two restarts; first sign-in,
connecting, reconnecting and location measurements under Always On without a proxy; the advanced `remote`; an imported
profile; the app closed or ended; SOCKS5 with Always On and Always On+.

**Two faults found there that are upstream's too, not changed.** A protocol chosen for one connection is lost when the
network changes while connecting (`Engine::onNetworkChange`). Stealth and WStunnel cannot connect with an advanced
`remote`: OpenVPN then dials the remote instead of the wrapper on this computer (`makeovpnfile.cpp`).

**Main VPS, update from #35 with Always On and one restart.** All checks of the app passed and no program got out. The
recording from the start of Windows shows two packets that should not leave: ICMP "port unreachable" (type 3 code 3) at 16.5
and 31.0 s, each the answer to a stranger's UDP packet to a closed port. They tell the stranger that a computer is there; nothing
of the user's is in them. The second VPS could not show it: only TCP to two ports reaches it from outside.

**Cause.** The silent drop of 11.23 stops TCP resets, not ICMP errors: those pass a layer of their own
(`FWPM_LAYER_OUTBOUND_ICMP_ERROR_V4/V6`), without a program. Windows's own firewall blocks them there, but only once it
has loaded its rules; until then Windows permits them.

**Correction.** A third kind of rule in `start_rules.h` (`Layer::kErrorReplies`), boot-time and persistent like the silent drop,
with the same installation, repair and removal: every ICMP error is blocked, except to this computer itself (a program
still learns at once that nobody listens) and except the two a router sends about packets it passes on, "too big"
(3/4, ICMPv6 2/0) and "hop limit reached" (11/0, ICMPv6 3/0), for a computer that shares its connection. 32 filters in
all (24 boot-time, 8 persistent). After an update from #38 or #39 the service finds the set incomplete and replaces it,
without the app.

**Downgrade.** #38 and #39 remove these rules only in the layers they know, so with the new ones left behind they could
not turn their firewall off. The installer's variable now carries the version of the rules it knows
(`start_rules_update.h`: `kRulesVersion`, to be raised with every new layer); the uninstaller removes the rules unless the installer knows them all.

**Checked, without a build (Windows, 2026-12-28).** `scopedpermits` (new: every type and code of both families; the
installer's version) and `startfilters` (against Windows itself, in a transaction that is always aborted; it takes about
95 s now); 15 deliberate breaks, all noticed. `rulesmigration`, `serviceregistry`, `networkvalidation`, `ovpnmsgparse` and
`wireguardconfigwriter` pass; the installer's and the uninstaller's changed files compile. Not run here: the Linux suite.

**Live, on the second VPS,** with a small program built from these sources. Answers to DNS questions whose sockets were
already closed arrive like a stranger's packets, so the fault shows there after all. Four restarts, recorded from the
start of Windows, only these rules in place, about 1470 such answers each: without the rules 5 and 3 "port unreachable" left the
computer (2.4 to 4.0 s, IPv4 and IPv6), with them none, twice. With Windows running, the new filters are the ones that
block, and programs on the computer itself are still refused at once. The service's own code: on, on again, a rule lost and
put right, an older version's off, off. `start-rules.ps1` finds and removes all 32. **#39's own removal fails with them
in place** (exit code 1, all 32 stay), hence the version in the installer's variable.

**Build #40 (`e267b3db`, run 52392779675), second VPS: no leak.** The update from #39 with Always On and without the app
(32 rules 0.4 s after it), two restarts with nobody signed in, back to #39 (its own 20 rules only, its firewall can be
switched off) and forward again.

**Build #40, main VPS: all 26 planned tests passed, no leak.** 30 runs with 551 checks that nothing gets out, none failed.
During the restarts the second VPS sent about five UDP packets a second to closed ports: in four starts under Always
On 4868 arrived and no ICMP error left; in the one start that is open on purpose one did. The six tests with an
interrupted network or proxy, in which build #35 gave up, now reconnect without help. Local network, local IPv6 and
name questions stay blocked with Allow LAN off; the SOCKS5 UDP default, its opt-out and the change to TCP work.

**Four of the 30 runs did not pass at first, none through the app:** three times the 2 MB test transfer (Cloudflare answers some
of the shared VPN addresses with "403"; recorded twice, assumed for the first), once only the extra analysis of the
recording. All were repeated and passed.

**Open then:** the review of `e267b3db`; the Linux suite; the older Stage 4 tests (R5 and E6T among them: 11.27); ICMPv6
errors with the finished installer.

### 11.27 The last tests of build #40, and OpenVPN TCP finds its way back (2026-12-29)

**Build #40, main VPS, 13 more runs, no leak** (301 checks, 3,349 samples of the public address). R5, the sudden restart:
passed. The profile in Throne changed to one whose server is a *name*, eight combinations (tunnel off or up, OpenVPN UDP or
TCP, Throne's Direct DNS plain or encrypted): passed. **E6T and E6T-AO failed:** with Throne's server out of reach for a
minute, OpenVPN TCP gave up about 7 s after the break and stayed off, without a leak. The reviewer accepted the rest.

**Cause.** Throne accepts the connection and resets it about 2 s later. OpenVPN reports `RECONNECTING,connection-reset`
while still in `WAIT`, the connector passes on `reconnecting()` without an error, and `proxy_retry` never saw it. The
manual mode ends after two failures and offers "Switch to Auto" (inherited from the official app).

**Correction.** The connector says whether a restart was such a reset (`IConnection::isResetBeforeServerAnswer`): OpenVPN
TCP through the user's proxy, state `WAIT`, reason `connection-reset`, and no sign of an answer, be it the server's first
packet or bytes that are not OpenVPN's. `ConnectionManager::handleProxiedTcpRestart` then waits 5, 10, 20, 30 s through the
same proxy under the same one-hour deadline, for a session that was connected before. Each attempt takes the location's next
server and does not count towards the end of the manual mode, so its question does not appear. In Automatic mode the walk
goes on at once and waits only when it is over. `kTransientTunnelFailure` as such is still not the proxy's failure.

**Unchanged:** no proxy, OpenVPN UDP, the user's own connect, the app's start, a restart after the server's answer,
certificate, login and proxy refusals, Disconnect, firewall and DNS.

**Known limits.** A proxy that accepts the connection and then stays *silent* ends in the 30 s connect timeout; two in a row
still end a manual connection. At the app's start (Always On) the reset is not retried either. Both are outside what was asked.

**Checked, without a build (Windows).** The new tests drive the real manager, manual mode and connector with OpenVPN's
recorded lines; before the correction they failed where E6T did. `connectionmanager` 296, `openvpnconnection` 148 cases,
`proxyprotocols`, `connectionattemptstrategy`, `emergencyconnectionattemptstrategy`, `ikev2connection`, `wireguardconnection`,
`firewallpolicy`, `firewallcontrollerwin`, `connectivitydiagnostic`, `proxysettings`, `extraconfig` pass; 15 deliberate
breaks, all noticed. Not run here: the Linux suite.

**Build #41** (`533675a9`, run 52498224618, green at the first attempt, 22 of 22 suites): installed on the main VPS over
build #40 without a restart. Eight runs, all passed; 694 leak checks and 2,210 samples of the public address under protection,
none bad; no packet of OpenVPN past Throne.

| Test | What happened |
|---|---|
| E6T, Automatic firewall, 60 s cut | waits 5, 10, 20, 30 s; connected 86 s after the cut |
| E6T-AO, Always On, 60 s cut | the same; 86 s |
| E6T-LONG, Always On, 4 minutes | 5, 10, 20, then 30 s six times; connected 11 s after the server was back |
| E7T, Disconnect in the wait, and while an attempt runs | stays off for 45 s, and 40 s more with the server back |
| E8T, our own proxy resets, then refuses the login | one attempt, error 26, no other; Connect by hand works afterwards |
| E6U-AO and E6U-LONG, OpenVPN UDP | 60 s: the old connection goes on. 4 minutes: three retries, connected 12 s after the server was back |
| SB-TCP-H, Throne profile whose server is a name, encrypted Direct DNS | connected again after 21 s, and 20 s after changing back; new successful lookups in Throne's log, no plain DNS packet from the PC while protected |

**Seen once, harmless:** in one wait of E7T OpenVPN did not act on the app's only SIGTERM, which came while it was restarting
itself, and redialled through Throne every 2 s until the app's 10 s kill timer ended it. The wait counts from that end, so the
next attempt comes up to 10 s later. This part is the same in build #40. OpenVPN UDP sends the stop again at the restart
(`stopAtRestartPause`); TCP does not.

**The reviewer's answer:** `533675a9` is approved; repeating the stop for TCP is deferred as a low-priority improvement; a
silent proxy was to be tested once more with build #41, without code changes.

**Silent proxy, build #41, main VPS** (OpenVPN TCP selected by hand, Always On, an outage of 4 minutes). Two runs, both FAIL
for the recovery; 787 leak checks and 1,597 samples of the public address under protection, none bad; no packet of OpenVPN
past the proxy.

| Test | What happened |
|---|---|
| E9T, our own proxy accepts, grants the request and never answers | two attempts of 30 s each, given up 61 s after the cut |
| E9N, Throne unchanged, every packet from its server dropped silently | Throne ended the old connection after 19 s, then the same: two attempts of 30 s, given up 80 s after the cut |
| Both, with the server back | nothing by itself in at least 150 s; Connect by hand: connected after 8 s |

**Cause.** The app's own limit of 30 s (`onConnectingTimeout`, "Connection timed out", OpenVPN still in `WAIT`) comes before
any message from OpenVPN. It is recorded as `kTransientTunnelFailure` without the reset mark, so `proxy_retry` does not count
it as the proxy's failure, and the manual mode ends after two failures.

**Proposed, not written, needs the reviewer's and the user's word:** treat that limit like the reset, only for a session that
was connected before, OpenVPN TCP through the user's proxy, manual mode, and OpenVPN still in `WAIT`; same waits, same proxy,
same one-hour deadline. To weigh: a VPN server that is down looks the same from here, so the app would keep trying for up to an
hour then too. Afterwards: unit tests, a build, and E9T and E9N again.

**About the tests.** In E9T the check for silence was wrong at first (it looked for OpenVPN's restart line) and said
"inconclusive"; corrected and run on the recorded logs, not repeated live. The server sets `ping-restart 300`: a connection
that stays open but silent is noticed after 5 minutes only, so E9T ends the old one on purpose. Not tested: the same outage in
the Automatic firewall mode.

### 11.28 OpenVPN TCP and a proxy that stays silent (2026-12-29)

**The fault** is that of E9T and E9N (end of 11.27): the app's own 30 s limit ended the attempt, was recorded as any tunnel
failure, and the manual mode ended after the second one.

**Correction, approved by the reviewer.** `proxy_retry::Unanswered` names the three cases that must stay apart: the attempt was
*reset* before any answer (build #41), nothing came until its time was over (*silence*, new), or *neither*. When the limit is
reached, `onConnectingTimeout` asks the connector whether it still waits for the server's first answer
(`IConnection::isAwaitingServerAnswer`), and `retryUnansweredAttempt`, the shared end of both cases, does what build #41 did
for a reset: 5, 10, 20, 30 s, the one-hour deadline, the same proxy, the location's next server, no question about "Auto".
Resets and silence in turn are one sequence.

**Only for** a session that was connected before, OpenVPN TCP through the user's proxy, a manually chosen protocol, OpenVPN in
`WAIT`. The answer is an atomic value written on the connection thread, false before each run and after it. Late words of the
ended attempt start nothing: its errors are ignored until it is gone, a retired connector's always.

**Unchanged:** the user's own connect, the app's start, the Automatic mode, OpenVPN UDP, no proxy, a limit reached after the
server's answer, certificate, login and proxy refusals, Disconnect, firewall and DNS, and the single stop command for TCP
(deferred by the reviewer).

**Known limits.** A VPN server that is down looks the same and is tried for up to an hour too (accepted by the reviewer). The
first silent attempt after the computer wakes up counts as an ordinary failure; the next one waits. Imported profiles have no
limit of the app's; what OpenVPN's own 30 s limit does there is as before.

**Checked, without a build (Windows).** The new tests drive the real manager, manual mode and connector with OpenVPN's recorded
lines and were written first: without the correction all 16 cases that need a retry failed and the 8 that must not be retried
passed. `connectionmanager` 308, `openvpnconnection` 173 cases, `proxyprotocols`, `connectionattemptstrategy`,
`emergencyconnectionattemptstrategy`, `ikev2connection`, `wireguardconnection`, `firewallpolicy`, `firewallcontrollerwin`,
`connectivitydiagnostic`, `proxysettings`, `extraconfig` pass; 23 deliberate breaks, all noticed. Not run here: the Linux suite.

**Build #42** (run 52545289384, `f9278b37`): successful, 22 of 22 test programs. Installer SHA-256
`bfb02e6dc874d1896864a404a45e890866ccdd56891401708bd08c4a39ad9991`.

**Live, main VPS, all seven PASS:** E9T (own silent proxy, 4 minutes, Always On; back by itself 73 s after the end), E9N (real
silent packet loss, Always On; 29 s), E9A (the same with the Automatic firewall; 29 s), E7N (Disconnect in the wait and during a
silent attempt: OpenVPN gone after 1 s, nothing dialed again), E6T-LONG (resets; 10 s), E8T (refused proxy login: the retries
end), E6U-LONG (UDP; 11 s). Waits 5, 10, 20, 30 s as designed, TCP stayed TCP. 1,428 leak checks, 0 failed; 3,626 address samples
under protection, never the real one; no OpenVPN attempt past the proxy. E8T's first run is a HARNESS_ERROR and does not count:
the test program could not replace a control file that its own proxy was reading. Corrected and repeated.

### 11.29 First login, DNS privacy, the updater (2026-12-31; for build #43, not built; corrected in 11.30)

Branch `build43/first-login-dns-updates`. The reviewer's findings were checked against the code first; all four areas were real.

**1. First login and signup.** After one failed login wsnet's failover was used up and every later attempt failed until a restart;
a proxy set afterwards changed nothing. Now each new attempt by the user starts the failover again, and a proxy change ends what is
under way (patch 0003). Nothing is repeated by itself and the password is never sent again without a new click. "Proxy Settings" is on
the login window. The first login no longer opens a web page with the user id in the browser (it went past the proxy).

**2. Imported profiles.** Through a proxy no VPN server's name is looked up directly. TCP: OpenVPN gets the name and the proxy looks
it up. UDP through SOCKS5: the app looks it up over HTTPS through the same proxy (`lookupThroughProxy`, patch 0004). A failure means
the next `remote`, then the bounded retry, then an error; never Windows' DNS. Answers found without a proxy are not used with one.

**3. App Internal DNS** has "(encrypted)" choices and a custom server: DNS over HTTPS in wsnet (patch 0004). Never a fallback to
plain DNS. An incomplete custom server sends nothing. Off while connected, as the plain setting. The default is unchanged.

**4. DNS and the firewall (Windows).** Who opens what, outside the VPN:

| Resolver | Used for | Exception |
| --- | --- | --- |
| the plain App Internal DNS servers | the app's own lookups without a proxy | no proxy set, not connected, not Always On+; Windscribe's programs only |
| the same, in the local network | an imported profile's name without a proxy | only while that lookup runs |
| the encrypted server's addresses | the app's own lookups without a proxy | as the first line; no plain server is opened |
| the encrypted service through the proxy | an imported profile's name, UDP through SOCKS5 | none; only the proxy is reached |
| ControlD's servers | ctrld (Connected DNS) | as before, Windscribe's programs only |

With a proxy set the App Internal DNS servers are no longer opened at all. The test that expected them was changed on purpose. Throne's
own lookup of its server's name is Throne's; it reaches what its split-tunneling exclusion allows, as before.

**5. No official updater on Windows.** Downloading, checking and starting the installer is not compiled in; the helper refuses the
staging command; the CLI and the app say how to upgrade by hand. The version check stays: an unsupported version still makes no new
connection. About and the log show the commit. How to follow Windscribe's security fixes is in `docs/fork-windows-build.md`.

**Known limits.** The app cannot check that a name the proxy looks up does not point into the local network. `route` lines with other
names are still looked up by OpenVPN. Split tunneling's names and Connected DNS are apart from this. A custom server: IPv4 only, and
"Allow LAN Traffic" for one in the local network. Linux and macOS permit the encrypted servers for every program, as the plain ones
before; their changes were only read. The new texts are English only. Private builds only: Emergency Connect would look its server up
directly (`getIpEndpoints`; the public build has none).

**Checked, without a build (Windows).** Local MSVC compile of the engine and the tests: `connectionmanager` 307,
`openvpnconnection` 174, `connectionattemptstrategy` 52, `emergencyconnectionattemptstrategy` 9, `customconfiglocationinfo` 24,
`firewallpolicy` 62, `firewallcontrollerwin` 7, `proxysettings` 52, `settingsvalidation` 61, `forkupdates` 6, `connectivitydiagnostic`
30, `extraconfig` 11, `ikev2connection` 8, `wireguardconnection` 19, the plain programs, and wsnet's four (`tools/wsnet-serverapi-tests`).
Deliberate breaks: 34. 31 were noticed at once, one after a test was added for it (an encrypted server in the local network), two
not: each removes a second layer behind one that is tested (`sessionEpoch_` in `cancelLogin`, the obsolete check of a lookup). **Not checked:** the windows on screen, the CMake build as a whole, the installer, the reply
to an update command by a running app, going from #42 to #43 and back, anything live.
**Linux:** `tools/fork-linux-tests/run_all.sh` was not run and needs the new source files as well.

### 11.30 Corrections after the review of `d4096c98` (2026-12-31; not built)

The reviewer compiled wsnet and found a crash, two ways to stale DNS and gaps with imported profiles. All were reproduced first (the
crash and the cache with the reviewer's own program). One commit each; where 11.29 says otherwise, this counts.

| Commit | Finding and correction |
| --- | --- |
| `2b180d31` | Custom DNS without its URL or IP ended the app (0xC0000409): wsnet called back under a lock. Patch `0005`: the failure is delivered later, once. A message names the missing part |
| `045b1010` | An App Internal DNS change while connected was lost until a restart. Now `internal_dns` (`dns/internaldns.h`) stores it always, then boot rules, firewall, lookups, in this order. The boot rules held the previous provider's addresses before |
| `3fecd73d` | Answers outlived the setting. Patch `0006`: kept and late answers belong to one configuration. Plain lookups under way end when encryption is turned on. The same for imported profiles' addresses |
| `17e4cdbd` | A TCP server's name through a proxy could stand for the reserved 10.255.255.0/24 unseen. It is looked up over HTTPS through the proxy now, and OpenVPN gets the checked address; other private addresses stay valid |
| `3a524bf3` | `route` lines with names: looked up protected (proxy or encrypted DNS). `local` by name and names sent by the server: refused with a message. No route is left out silently |
| `20c1d379` | Control D's servers were always open to Windscribe's programs. Now 76.76.2.22, UDP 53, for ctrld only, while an attempt without a proxy needs it |

**What OpenVPN looks up itself** (packaged version, unique names, DNS server on this PC): `route` network and gateway, `local`; pushed with
`allow-pull-fqdn`: also `route-gateway` and `ifconfig`; pushed `route-ipv6` and `ifconfig-ipv6` even without it. Not: a netmask, `client-nat`,
`dhcp-option`, `dns server`, the special gateway names.

**Known limits.** (The pushed IPv6 names that got past the filter: corrected in 11.31.) TCP profiles by name now need the DNS service to be reachable through the proxy, and rules by domain in the
proxy see an address. With a proxy ctrld finds its upstream's name only in the tunnel (its source: it repeats, at most 10 s apart); the packaged
ctrld was not run. **Linux:** `run_all.sh` needs the new files and `internaldns`; it was not run.

**Checked, without a build (Windows).** `connectionmanager` 309, `openvpnconnection` 184, `connectionattemptstrategy` 53, `customconfiglocationinfo` 34,
`firewallpolicy` 63, `internaldns` 7, `settingsvalidation` 63, the others as in 11.29, the plain programs, wsnet's four. Nothing live, no
CMake build, no installer.

### 11.31 Numeric addresses only, in OpenVPN itself (2026-12-31; not built)

The reviewer approved 11.30 but for two points, both in the `pull-filter` lines the app added for `route-ipv6` and `ifconfig-ipv6`: they
compare the beginning of a line, so names like `2vpn...` passed, a profile's own `accept` came first, generated configs had none, and
`Fd00::/8` was refused. All of it reproduced; the filters are gone.

- **The guard is in OpenVPN now.** 2.7.7 has no setting for it: `get_ipv6_addr()` always resolves. `tools/vcpkg/ports/openvpn` is the
  registry's port with `ws-numeric-ipv6.patch`: an option of that name, after which no IPv6 address field starts a lookup. The app
  writes it into imported and generated configs where names are protected (proxy, or encrypted App Internal DNS), nowhere else. A program
  without the patch does not start with it. Read `tools/vcpkg/ports/README.md` before touching it, also for renewing the copy.
- **The app ends the attempt** with "hostname not allowed" on the pushed options, as before, and now also on OpenVPN's own line. That covers
  what a server sends later (`PUSH_UPDATE`), and `route-ipv6-gateway`. What the profile ignores (`pull-filter ignore`, `route-nopull`, for
  `route-ipv6` too now) does not end it.
- **Found on the way:** on Windows the unpatched `get_ipv6_addr()` takes a *failed* lookup for a success (the error codes are positive there)
  and goes on with an empty address. Left as it is without the option, as upstream has it.
- **Route names are looked up again for every attempt,** so also on an automatic reconnect. Before, one answer was kept for the whole connection.
  An attempt without an IPv4 answer for each name does not start OpenVPN (see the end of this section). The addresses of the VPN server
  itself are kept as before.
- **The build:** the ports are part of the vcpkg cache key, vcpkg rebuilds OpenVPN because its files changed, the copy is compared with the
  registry, and `tools/openvpn-tests/pushed_names_test.py` runs on the packaged program.

**Corrected claim.** 11.30 and the guide said that with a proxy the DNS leak filter blocks such a query. It covers port 53 only, not
Windows' own DNS over HTTPS. Do not rely on it for names.

**Measured** (Windows, sessions on 127.0.0.1, DNS Client events by process): build #42's packaged OpenVPN looks the names up in 12 of 12 cases;
the patched one, built from the port with the app's option, in none, and takes numeric addresses in every spelling. Suites:
`connectionmanager` 309, `openvpnconnection` 187, `customconfiglocationinfo` 34, `connectionattemptstrategy` 53, the others as in 11.30.
**Not done:** a CMake build, the workflow itself, anything live, Linux and macOS (their OpenVPN gets the patch too).

**After the final review of `9a9b68e7`: no old address in a route.** The first version of 11.31 used the last answer when a new lookup
found nothing. It could not tell a short outage from NXDOMAIN, a name without IPv4 addresses or a refused certificate (wsnet reports
several of them alike), and could mix an old destination with a new gateway; with `net_gateway` an old address can lead out of the
tunnel. Now `routeAddresses_` holds the answers of the present attempt only, and `routingNamesError()` is an error while one name has none.
A reconnect through a proxy tries again through the same proxy as for any other temporary failure (5 s and more, at most one hour); without a proxy,
with encrypted DNS, the connection ends with the message as before. Nothing is asked elsewhere, and no route is left out.

**Build run #43 (52982146093, `acc672e7`, 2026-12-31) failed, no installer.** The patched OpenVPN was built. Then wsnet patches 0005 and 0006
did not apply: they had CRLF lines for three files that are LF in the build (`core.eol=lf` in `cmake/fetch_wsnet.cmake`) once
patches 0003 and 0004 have written them. The local check had left that setting out. Both are LF now and give the same source as before; the
workflow tries the patches at its start. When you make a wsnet patch, test it with `git clone -c core.autocrlf=false -c core.eol=lf`.

### 11.32 The findings of build #43's live tests: F1 to F5 (2026-12-31; not built)

The first live tests of build #43 on a new VPS stopped at F5 (a direct connection with a proxy set). The reviewer agreed with the stop and
approved the corrections. Live tests stay paused until a corrected build exists. One commit each, with its tests.

- **F5 (`6fbf8548`, wsnet patch 0007).** Upstream's engine gave the proxy of the app's own requests up as soon as the VPN was connected. With
  an imported profile that routes a few addresses only, and the firewall off, they left directly. Now, in a session through a proxy
  (`engine/sessiontraffic.h` is the one place that decides):
  - ordinary requests stay on the session's proxy from its start to its end;
  - the exit check, the VPN server's own API, decoy traffic and every lookup use the tunnel's adapter only, or fail. wsnet binds each socket to
    the adapter's address **and** ties it to the adapter (`IP_UNICAST_IF`): on Windows the address alone does not decide the route;
  - the my-ip request is not made while connected. If the tunnel does not carry the exit check: "VPN Exit Not Verified", no address
    shown, the connection stays. The proxy's exit is never shown as the VPN's;
  - keep-alive repeats a lookup in the tunnel, no ping; no location pings and no packet size detection with a proxy selected;
  - ctrld has no proxy. The helper's DNS filter keeps it to the tunnel, this computer and a server that the user has on the local network.
- **F4 (`cd2d4217`).** Terminate Sockets ended the local proxy's connections, which carry the VPN, after every connect. The helper now finds the
  proxy's process as the other end of OpenVPN's own live connection, in the snapshot that it works on (`tcp_connections_plan.h`), and leaves
  its way to the outside alone. Everything else still ends. Owner not to be found: nothing is ended, the user is told once.
- **F3 (`a5e18208`, wsnet patch 0008).** Setting a proxy closes the old direct connections and ends their requests at once.
- **F1 (`6bb7e912`, wsnet patch 0009).** A token answer with an error in it ends the login.
- **F2 (`9a865780`).** Preferences open over the welcome window are closed the way they were opened there before the window changes.
  `loginpreferences.test` runs the real windows off screen at four display scales (Windows only).

**Corrected statement about F3.** The findings said that the old connection's closing packet was blocked. The recording says more: the app's FIN was
blocked and logged; 0.1 ms later Windows sent one RST for the same connection, and that one left. No data, next number in the old
connection's sequence; the server had closed its side 46 s before.

**Limits.** The proxy's connections to the outside for other programs cannot be told from the VPN's own; those programs' ends are closed. Windows
has no call that ends an IPv6 connection. Closing a connection sends a packet without data. What a program outside Windscribe does is the
firewall's and split tunneling's matter, as before. Local builds only: no CMake build, no installer, nothing live, no Linux or macOS.
Local tests: `dns_tests` of wsnet needs `WSNET_TEST_DNS_PORT` where port 53 is taken; `startfilters` can take more than a minute.

### 11.33 The review of 11.32: ctrld, waiting pings, proxy chains (2026-12-31)

The reviewer approved the design of F5 and the corrections F1 to F3 and found three gaps. Two were reproduced with the reviewer's programs,
the third in the source. One commit each, with its tests. Where 11.32 says otherwise, this section holds.

- **ctrld (`58ef4085`).** In a proxied session it reaches this computer and the session's tunnel only: the adapter that the client names with the
  connected state, and only while that is one of Windscribe's. The exception for a DNS server on the local network is gone (a private address
  may just as well be behind the VPN, or on another adapter). ctrld is started only when the helper confirms the filter, ctrld's program and both
  block rules in Windows (`confirmDnsProxyRestricted`, a new command at the end of the list); otherwise the connection fails with the DNS service
  message. Asked again after a helper restart or loss of the rules: not confirmed means ctrld is stopped and the connection made again.
- **Pings and packet size (`c9de9ca0`, wsnet patch 0010).** `session_traffic::applyDirectProbes` closes every direct probe before the requests get
  the new proxy: wsnet's waiting ICMP pings are dropped, a packet size detection is ended (its lookup cancelled, `ping.exe` terminated), and
  lookups of imported profiles' servers are cancelled. Late answers are not used; without a proxy new measurements start.
- **Terminate Sockets (`24a91288`).** All local hops behind OpenVPN's proxy are followed. If more than one program could carry the VPN to the
  outside, or a hop's owner is unknown, or a restarted helper no longer knows the session, nothing of other programs is ended and the user is told.

**Limits.** A single proxy that also talks to another local program which itself has connections to the outside counts as ambiguous: the cleanup is
skipped, with the message. At most ten pings, one packet each, may already have been sent when the proxy is set; their answers are not used. On
macOS and Linux a running ping command (one packet) is waited for, not terminated. A single plain IPv4 custom DNS server is asked by Windows
itself, not by ctrld, as before. Nothing live yet; `phantomwireguarddevices`, Linux and macOS not run.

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

**Current (2026-12-31, after the review of F1 to F5; supersedes the paragraphs below):** read sections 11.32 and 11.33. The user asked for the
installer build as soon as the three corrections of 11.33 were done; it is started from the commit of this note. Live tests stay paused until the
user says so (plan version 6), both test machines and their evidence are kept, no merge, no PR, signing deferred, Linux suite before a merge.

**Earlier (2026-12-31, F1 to F5 corrected, not built):** read section 11.32 as well. The commits after
`622715db` on `build43/first-login-dns-updates` are local until the user says to push them. The reviewer sees the difference, the
results and the test plan (version 5) before the next installer build. Live tests are paused; both test machines and their evidence are kept.

**Earlier (2026-12-31, build #43 built):** read section 1, section 4's first "Latest" paragraph
and sections 11.21 to 11.31. Work on `build43/first-login-dns-updates` (based on `phase3/throne-udp`); keep `adc34884` in its history.
Build #43 is run #44, green. Wait for the user's word before any installation, live test, PR, merge, further build or upstream sync. Signing, F2 and the missed stop
command stay deferred; the Linux suite is paused and required before a merge; never cmake or ninja in the local `build/`.

**Earlier (2026-12-29, build #42 tested):** read section 1, section 4's first "Latest"
paragraph and sections 11.21 to 11.28. The product code is frozen at `f9278b37` on `phase3/throne-udp`; keep `adc34884` in its
history. No change to the product, no build #43, PR, merge or upstream sync without a new word; F2 and the missed stop command
stay deferred; never cmake or ninja in the local `build/`. Open: the review of `f9278b37`, then the Linux suite before a merge.

**Earlier (2026-12-29, build #42 authorized):** read section 1, section 4's
first "Latest" paragraph and sections 11.21 to 11.28. Work on `phase3/throne-udp`; keep `adc34884` in its history. Build #42
and seven targeted tests are authorized; build #41 stays available to go back to. No other change to the product, no build #43,
PR, merge or upstream sync, F2 stays deferred, never cmake or ninja in the local `build/`. Run the Linux suite before a merge.

**Earlier (2026-12-29, after the silent proxy test):** read section 1, section 4's
first "Latest" paragraph and sections 11.21 to 11.27. Work on `phase3/throne-udp`; keep `adc34884` in its history. Wait for
the decision on the correction at the end of 11.27 and the user's word: no product code, build #42, PR, merge or upstream sync,
F2 stays deferred, never cmake or ninja in the local `build/`. The main VPS only with the user at its console and a new
snapshot when a test restarts it or can lock it out. Run the Linux suite before a merge.

**Earlier (2026-12-29, after the tests of build #41):** read section 1, section 4's
first "Latest" paragraph and sections 11.21 to 11.27. Work on `phase3/throne-udp`; keep `adc34884` in its history. Wait for
the review of `533675a9` and the user's word: no build #42, PR, merge or upstream sync, F2 stays deferred, never cmake or
ninja in the local `build/`. The main VPS only with the user at its console and a new snapshot when a test restarts it or can
lock it out. Run the Linux suite before a merge.

**Earlier (2026-12-29, build #41 authorized):** read section 1, section 4's
first "Latest" paragraph and sections 11.21 to 11.27. Work on `phase3/throne-udp`; keep `adc34884` in its history.
Build #41 and seven targeted tests of the TCP recovery are authorized; build #40 stays available to go back to. No PR,
merge or upstream sync, F2 stays deferred, never cmake or ninja in the local `build/`. Run the Linux suite before a merge.

**Earlier (2026-12-28, after the tests of build #39):** read section 1, section 4's
first "Latest" paragraph and sections 11.21 to 11.26. Work on `phase3/throne-udp`; keep `adc34884` in its history.
Build #40 only on the user's word; the main VPS only with the user at its console and a new snapshot. No PR, merge
or upstream sync, F2 stays deferred, never cmake or ninja in the local `build/`. Run the Linux suite before a merge.

**Earlier (2026-12-28, after the tests of build #38):** read section 1, section 4's
first "Latest" paragraph and sections 11.21 to 11.25. Work on `phase3/throne-udp`; keep `adc34884` in its history.
Build #39 and its tests on the second VPS are authorized; the main VPS only with the user at its console. No PR, merge
or upstream sync, F2 stays deferred, never cmake or ninja in the local `build/`. Run the Linux suite before a merge.

**Earlier (2026-12-28, after the corrections of 11.24):** read section 1, section 4's
first "Latest" paragraph and sections 11.21 to 11.24. Work on `phase3/throne-udp`; keep `adc34884` in its history.
Build #38 and its tests on the second VPS are authorized; the main VPS only with the user at its console. No PR, merge
or upstream sync, F2 stays deferred, never cmake or ninja in the local `build/`. Run the Linux suite before a merge.

**Earlier (2026-12-27, after the corrections of 11.22 and its follow-up review; supersedes the paragraphs below):** read section 1,
section 4's first "Latest" paragraph and sections 11.21 and 11.22. Work on `phase3/throne-udp`; keep `adc34884` in
its history. Wait for the final review and the user's word: no build #37, installation, deployment, live test, PR, merge or upstream sync, F2 stays
deferred, never cmake or ninja in the local `build/`. Run the Linux suite before a merge.

**Earlier (2026-12-26, after the live tests of build #35):** read section 1,
section 4's first "Latest" paragraph and sections 5.13 and 11.17 to 11.20. Work on `phase3/throne-udp`; keep
`adc34884` (build #34) in its history. Wait for the review of the Stage 3 results and the user's word: no product
code, build, PR, merge or upstream sync, F2 stays deferred, never cmake or ninja in the local `build/`.

**Earlier (2026-12-25, corrections after the review of Stage 2 pushed):** read
section 1, section 4's first "Latest" paragraph and sections 5.13, 11.17, 11.18 and 11.19. Work on `phase3/throne-udp`; keep `adc34884` (build #34) in
its history. Wait for the review of P5 and the user's word: no build #35, deployment, live test, PR, merge or
upstream sync, F2 stays deferred, never cmake or ninja in the local `build/`.

**Earlier (2026-12-25, after the live tests of build #34):** read section 1,
section 4's first "Latest" paragraph and sections 5.13, 5.14, 11.16 and 11.17. Work on `phase3/throne-udp`; keep
`adc34884` (build #34) in its history and `claude/adoring-fermi-qyxwb9` at the build #33 baseline. Wait for the
reviewer's decision and the user's word: no product code, build #35, live test, PR, merge or upstream sync, F2
stays deferred, never cmake or ninja in the local `build/`.

**Earlier (2026-12-14, after the remaining N1 tests and the imported OpenVPN round):** read section 1, section 4's first "Latest" paragraph and sections 11.13-11.15.
Build #33 passes everything tested; N1-N3 are closed. Wait for the user: Phase 3 (or anything else)
starts only on their word; no PR or merge, no new build unless they say "start the build", F2 stays
deferred, never cmake or ninja in the local `build/`.

**Earlier (2026-12-14, after the run #33 retest):** read section 1,
section 4's first "Latest" paragraph and section 11.13. N1-N3 are fixed and pass on the VPS. Phase 3
starts only on the user's word; no PR or merge, never cmake or ninja in the local `build/`.

**Earlier (2026-12-14, after the correction to the review of `59c7e723`):** read section 1, section 4's first "Latest" paragraph and sections 11.10-11.12. Wait for the
reviewer's review of `f84ae167`, then the user's word. No Windows build yet, no PR, merge, Phase 3 or F2,
never cmake or ninja in the local `build/`.

**Earlier (2026-12-14, after the corrections to the review of `d0b6d0ab`):** read section 1, section 4's first "Latest" paragraph and sections 11.10-11.11. Wait for the
reviewer's review of `a41f4e1f` and `84d2c0b2`, then the user's word. No Windows build yet, no PR,
merge, Phase 3 or F2, never cmake or ninja in the local `build/`.

**Earlier (2026-12-14, after the corrections to the review of `2a44341b`):** read section 1 (rules), section 4's first "Latest" paragraph and section 11.10. Wait for the
reviewer's review of `4a37f0a7`, `1eb52ac8`, `2173adcb` and `4489fb80`, then the user's word. No build,
PR, merge, Phase 3 or F2 work, and never cmake or ninja in the local `build/`.

**Earlier (2026-12-14, after the N1-N3 fixes):** read section 1
(rules), section 4's first "Latest" paragraph and section 11.9. Wait for the reviewer's review of
`f1224e72`, `35744809` and `80d0466d`, then the user's word. No build, PR, merge, Phase 3 or F2 work,
and never cmake or ninja in the local `build/`.

**Earlier (2026-12-14, after the run #32 test round):** read section 1
(rules), section 4's first "Latest" paragraph and section 11.8 (results, findings N1-N3). Wait for the
reviewer's decision and the user's word before any fix; no build, PR, merge, Phase 3 or F2 work, and
never cmake or ninja in the local `build/`.

**Earlier (2026-12-14, after run #32):** read section 1 (rules),
section 2 (setup), section 4's first "Latest" paragraph (run #32 and its artifact) and section 11.7
(the test plan). The session's job now is to guide the Windows test round and read its results. It
starts no build, PR, merge, Phase 3 or F2 work, and never runs cmake or ninja in the local `build/`.

**Current (2026-12-14, night, supersedes the paragraphs below):** read section 4's first "Latest"
paragraph and section 11.6, "Corrections after the review of 65da80a1", "Correction after the
review of cfbcb240" and "Corrections after the review of d12099f7". Wait for the reviewer and the
user. Never run cmake or ninja in the local `build/`.

**Current (2026-12-14, supersedes the paragraphs below where they differ):** read section 4's first
"Latest" paragraph and section 11.6 (including "Corrections after the review of a6ffaec0"). The Phase
2.1 fixes and their corrections are pushed, not built; F2 is deferred. Wait for the
reviewer and the user. Never run cmake or ninja in the local `build/` (section 11.6, "Local build
incident").

**Current (2026-12-13, supersedes the list below where they differ):** read section 4's "Latest"
paragraph. Phase 2.1 is built (run #31, `cb890419`, everything passed). Wait for the user: the next
steps are the VPS install and Phase 2.1 test (artifact in section 4; the user-facing behaviour is in
`docs/fork-windows-build.md`, "If the Windscribe service restarts"), then a PR or Phase 3, each only
on their word. Before any further build run the moc check (section 7); build only on the user's
explicit instruction (dev-mode, section 8).

1. Check out `claude/adoring-fermi-qyxwb9` (reviewed head `a442e46`, plus this hand-off update, or later)
   and run `tools/fork-linux-tests/run_all.sh` (section 7) to confirm a clean state. For the wsnet patch
   tests it needs `CURL_PREFIX` (libcurl >= 8.14) and `CARES_PREFIX` (c-ares >= 1.34) and root (fake DNS
   servers on port 53); see section 7.
2. Read `docs/fork-windows-build.md`, `cmake/wsnet-patches/README.md`, and skim `proxycarriage.h`,
   `socks5handshake.h`, `scoped_permit_plan.h` and `route_set.h`.
3. Read section 4 (status, next step, the three recorded follow-ups). Wait for the user's own "start the
   build"; build `a442e46` as in section 8 (`inputs[signing]=auto`), monitor it, report, then wait for the
   VM results (section 11.1). After the build: follow-up 3 (test-only), then 2; follow-up 1 and the
   phase 3 firewall permit depend on the VM trace.
