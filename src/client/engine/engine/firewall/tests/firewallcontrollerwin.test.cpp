#include "firewallcontrollerwin.test.h"

#include <functional>
#include <vector>
#include <QtTest>

#include "firewall/firewallcontroller_win.h"
#include "firewall/firewallpolicy.h"

using protection_report::FirewallOffResult;

namespace {
void turnOn(FirewallController_win &c)
{
    c.firewallOn("", QSet<QString>{"1.2.3.4"}, true, false, false, QSet<QString>());
}

// The engine's view of an off (Engine::turnFirewallOff): claimed off now, or pending until a report
// confirms it (FirewallOffConfirmation).
bool isClaimedOff(FirewallController_win &c, protection_report::FirewallOffConfirmation &claim)
{
    return claim.onRequested(c.lastFirewallOffResult());
}
} // namespace

void TestFirewallControllerWin::testOffAfterUnconfirmedOnIsSent()
{
    // Review round 6: a confirmed off, an on the helper did not confirm, then off again on the same
    // instance. Before, the controller compared the second off with the old committed off and answered
    // "removed" without calling the helper: the rules stayed, the replay still wanted on, and the app
    // showed off.
    struct Case {
        const char *name;
        bool installsOnFailure;  // partly installed / applied with the reply lost (true), absent (false)
        bool isVerifiedOnReport; // a report of the same instance confirmed the on in between
    };
    const Case cases[] = {
        {"partial", true, false},
        {"lost reply", true, false},
        {"absent", false, false},
        {"partial, then a verified on report", true, true},
    };
    for (const Case &k : cases) {
        Helper helper;
        helper.isInstalled = true;
        FirewallController_win c(nullptr, &helper);
        protection_report::FirewallOffConfirmation offClaim;
        protection_report::FirewallOnConfirmation onClaim;
        // A confirmed off.
        c.firewallOff();
        QVERIFY2(isClaimedOff(c, offClaim) && helper.offCalls == 1 && !helper.isInstalled, k.name);
        // The on the helper does not confirm.
        helper.onAnswer = false;
        helper.installsOnFailure = k.installsOnFailure;
        turnOn(c);
        QVERIFY2(helper.onCalls == 1 && helper.wantsOn, k.name);
        QVERIFY2(!onClaim.onRequested(firewall_policy::isOnApplied(c)), k.name);  // not claimed on
        if (k.isVerifiedOnReport) {
            // The engine shows on from the report (confirmFirewallOnIfDone); the controller's cache is
            // not touched by it.
            QVERIFY2(onClaim.onConfirmation(true, true), k.name);
        }
        // Off again: sent to the helper, which removes the rules and records the off for the replay.
        c.firewallOff();
        QVERIFY2(helper.offCalls == 2, k.name);
        QVERIFY2(!helper.isInstalled, k.name);
        QVERIFY2(!helper.wantsOn, k.name);  // the replay's intent is off
        QVERIFY2(isClaimedOff(c, offClaim), k.name);
    }
}

void TestFirewallControllerWin::testSecondOffNotConfirmedStaysPending()
{
    // The second off itself refused before a restore (kNotSent) or still being retried (kPending): it
    // is pending, not cleared by the first off's confirmation, and a later off is sent again.
    for (const FirewallOffResult answer : {FirewallOffResult::kNotSent, FirewallOffResult::kPending}) {
        Helper helper;
        helper.isInstalled = true;
        FirewallController_win c(nullptr, &helper);
        protection_report::FirewallOffConfirmation offClaim;
        c.firewallOff();
        QVERIFY(isClaimedOff(c, offClaim));
        helper.onAnswer = false;
        turnOn(c);
        helper.offAnswer = answer;
        c.firewallOff();
        QCOMPARE(helper.offCalls, 2);
        QVERIFY(!helper.wantsOn);
        QVERIFY(helper.isInstalled);                // still in place
        QVERIFY(!isClaimedOff(c, offClaim));        // pending, not claimed
        QVERIFY(offClaim.isAwaiting());
        QVERIFY(c.isFirewallOffRequested());        // refreshes keep it (isOnForRefresh)
        QVERIFY(!c.isOnForRefresh());
        // Asked again: sent again (not "already off" from the first off).
        helper.offAnswer = FirewallOffResult::kRemoved;
        c.firewallOff();
        QCOMPARE(helper.offCalls, 3);
        QVERIFY(!helper.isInstalled);
        QVERIFY(isClaimedOff(c, offClaim));
    }
}

void TestFirewallControllerWin::testRedundantConfirmedOffSkipsHelper()
{
    // The fast path stays for an off that is genuinely redundant: a confirmed off, then off again.
    Helper helper;
    helper.isInstalled = true;
    FirewallController_win c(nullptr, &helper);
    c.firewallOff();
    QCOMPARE(helper.offCalls, 1);
    c.firewallOff();
    QCOMPARE(helper.offCalls, 1);
    QVERIFY(c.lastFirewallOffResult() == FirewallOffResult::kRemoved);
    // A confirmed on, then off: sent, as always.
    turnOn(c);
    QVERIFY(firewall_policy::isOnApplied(c));
    c.firewallOff();
    QCOMPARE(helper.offCalls, 2);
    QVERIFY(!helper.isInstalled && !helper.wantsOn);
    // A confirmed on repeated with the same parameters: not resent; after an unconfirmed one, resent.
    turnOn(c);
    turnOn(c);
    QCOMPARE(helper.onCalls, 2);
    helper.onAnswer = false;
    c.firewallOn("", QSet<QString>{"5.6.7.8"}, true, false, false, QSet<QString>());
    QCOMPARE(helper.onCalls, 3);
    helper.onAnswer = true;
    c.firewallOn("", QSet<QString>{"5.6.7.8"}, true, false, false, QSet<QString>());
    QCOMPARE(helper.onCalls, 4);  // the failed one was not committed
    QVERIFY(firewall_policy::isOnApplied(c));
}

void TestFirewallControllerWin::testScopedEndpointsAreSentWhenTheyChange()
{
    Helper helper;
    FirewallController_win c(nullptr, &helper);
    turnOn(c);
    QCOMPARE(helper.onCalls, 1);
    QVERIFY(helper.lastEndpoints == ScopedEndpoints());
    // Each of them, with everything else the same: sent again, once.
    ScopedEndpoints e;
    int calls = 1;
    const std::vector<std::function<void()>> changes = {
        [&e]() { e.proxyIp = "192.168.1.20"; }, [&e]() { e.proxyPort = 1080; }, [&e]() { e.proxyRelayPort = 50123; },
        [&e]() { e.serverPort = 1194; }, [&e]() { e.serverProtocol = 17; }, [&e]() { e.dnsServers = {"192.168.1.1"}; },
        [&e]() { e.dnsServers.clear(); }, [&e]() { e.proxyRelayPort = 0; }, [&e]() { e = ScopedEndpoints(); }};
    for (const auto &change : changes) {
        change();
        c.setScopedEndpoints(e);
        turnOn(c);
        turnOn(c);
        QCOMPARE(helper.onCalls, ++calls);
        QVERIFY(helper.lastEndpoints == e);
    }
}

void TestFirewallControllerWin::testPortsDoNotRevalidateTheFirewall()
{
    // The base class's static-IP port cache has its own flag: updating it after an unconfirmed on does
    // not make the old committed off count again.
    Helper helper;
    helper.isInstalled = true;
    FirewallController_win c(nullptr, &helper);
    c.firewallOff();
    helper.onAnswer = false;
    turnOn(c);
    c.FirewallController::whitelistPorts(api_responses::StaticIpPortsVector());
    c.firewallOff();
    QCOMPARE(helper.offCalls, 2);
    QVERIFY(!helper.isInstalled && !helper.wantsOn);
}

QTEST_GUILESS_MAIN(TestFirewallControllerWin)
