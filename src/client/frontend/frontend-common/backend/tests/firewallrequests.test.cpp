#include "firewallrequests.test.h"

#include <QCoreApplication>
#include <QtTest>

#include "../firewallstatehelper.h"
#include "windscribe-cli/clidisconnectgate.h"
#include "types/firewallrequest.h"

// Run #32, N3. The frontend side is the real FirewallStateHelper (what Backend asks for the state and
// pending flags, and what LocalIPCServer sends the CLI) and the real decisions: the CLI's cliAction, the
// IPC server's shouldForward and the CLI's disconnect message. The engine is a stand-in on its own
// thread that, like Engine::firewallOn/firewallOff, handles a request later and emits its state and
// pending reports, then firewallRequestProcessed, through queued connections. Each request is wired the
// way Backend::firewallOn/firewallOff does it (the sequence from FirewallStateHelper::onRequest).

namespace {

struct Rig
{
    QThread engineThread;
    FakeEngine *engine = nullptr;
    FirewallStateHelper *helper = nullptr;
    bool isAlwaysOn = false;
    int requestsSent = 0;

    Rig()
    {
        helper = new FirewallStateHelper();
        engine = new FakeEngine();
        engine->moveToThread(&engineThread);
        // As Backend connects them (Backend::onEngineFirewallStateChanged forwards the state).
        QObject::connect(engine, &FakeEngine::firewallStateChanged, helper, &FirewallStateHelper::setFirewallStateFromEngine);
        QObject::connect(engine, &FakeEngine::firewallPendingChanged, helper, &FirewallStateHelper::setFirewallPendingFromEngine);
        QObject::connect(engine, &FakeEngine::firewallRequestProcessed, helper, &FirewallStateHelper::onRequestProcessedByEngine);
        engineThread.start();
    }
    ~Rig()
    {
        engineThread.quit();
        engineThread.wait();
        delete engine;
        delete helper;
    }

    // The established state at the start, as the engine reported it.
    void establish(bool isOn)
    {
        engine->setEstablished(isOn);
        helper->setFirewallStateFromEngine(isOn);
        helper->setFirewallPendingFromEngine(false, false);
    }

    // Backend::firewallOn / firewallOff.
    void backendRequest(bool wantOn)
    {
        ++requestsSent;
        engine->request(wantOn, helper->onRequest(wantOn));
    }

    // "windscribe-cli firewall on|off": the CLI decides from the state it read from the app, then the
    // app's IPC server decides again from its own state, then Backend sends it. No event is processed
    // in between (the engine has not answered yet).
    firewall_request::CliAction cli(bool wantOn)
    {
        const auto action = firewall_request::cliAction(wantOn, helper->isEnabled(), helper->isOffPending(),
                                                        helper->isOnPending(), isAlwaysOn);
        if (action == firewall_request::CliAction::kSend &&
            firewall_request::shouldForward(wantOn, helper->isEnabled(), helper->isOffPending(), helper->isOnPending(),
                                            isAlwaysOn)) {
            backendRequest(wantOn);
        }
        return action;
    }

    QString disconnectMessage() const
    {
        return cli_disconnect::alreadyDisconnectedMessage(helper->isEnabled(), helper->isOffPending(),
                                                          helper->isOnPending(), isAlwaysOn, QString());
    }

    // Everything the engine was asked has been handled and delivered.
    bool settle(int timeoutMs = 5000)
    {
        QElapsedTimer t;
        t.start();
        while (t.elapsed() < timeoutMs) {
            QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
            if (!helper->isOffPending() && !helper->isOnPending() && helper->isEnabled() == engine->established()) {
                // one more round for anything still queued
                QCoreApplication::processEvents(QEventLoop::AllEvents, 50);
                return true;
            }
        }
        return false;
    }

    bool claimsOn() const { return helper->isEnabled() && !helper->isOffPending() && !helper->isOnPending(); }
    bool claimsOff() const { return !helper->isEnabled() && !helper->isOffPending() && !helper->isOnPending(); }
};

Rig *g_rig = nullptr;

} // namespace

void TestFirewallRequests::init()
{
    g_rig = new Rig();
}

void TestFirewallRequests::cleanup()
{
    delete g_rig;
    g_rig = nullptr;
}

// Run #32 item 7, case A: on (settled), then off, on, without waiting. Before: "Firewall already on",
// the on was never applied and the firewall ended off while status claimed on.
void TestFirewallRequests::testOnOffOnEndsOn()
{
    Rig &r = *g_rig;
    r.establish(true);
    QCOMPARE(r.cli(false), firewall_request::CliAction::kSend);
    QCOMPARE(r.cli(true), firewall_request::CliAction::kSend);  // before: kAlreadyOn
    QCOMPARE(r.requestsSent, 2);
    QVERIFY(!r.claimsOn());   // not claimed while the engine works
    QVERIFY(!r.claimsOff());
    QVERIFY(r.settle());
    QVERIFY(r.engine->established());
    QVERIFY(r.claimsOn());
}

// The reverse direction (the reviewer's reproduction): off, then on, off. Before: it ended on.
void TestFirewallRequests::testOffOnOffEndsOff()
{
    Rig &r = *g_rig;
    r.establish(false);
    QCOMPARE(r.cli(true), firewall_request::CliAction::kSend);
    QCOMPARE(r.cli(false), firewall_request::CliAction::kSend);  // before: kAlreadyOff
    QCOMPARE(r.requestsSent, 2);
    QVERIFY(r.settle());
    QVERIFY(!r.engine->established());
    QVERIFY(r.claimsOff());
}

// The first request's acknowledgement arrives while the second is still outstanding: it does not end it.
void TestFirewallRequests::testOlderAcknowledgementDoesNotEndNewerRequest()
{
    Rig &r = *g_rig;
    r.establish(true);
    r.cli(false);
    r.cli(true);
    // Wait for the first one only: the engine applied off and acknowledged it.
    QTRY_VERIFY_WITH_TIMEOUT(!r.helper->isEnabled(), 3000);
    // The on is still outstanding: shown as requested, neither on nor off claimed.
    QVERIFY(r.helper->isOnPending());
    QVERIFY(!r.helper->isOffPending());
    QVERIFY(!r.claimsOff());
    QVERIFY(r.disconnectMessage().contains("Firewall on was requested"));
    QVERIFY(r.settle());
    QVERIFY(r.claimsOn());
}

// Run #32 item 7, case E: on (settled), off, disconnect at once. Before: "The firewall is still on".
void TestFirewallRequests::testOutstandingOffIsNotClaimedOn()
{
    Rig &r = *g_rig;
    r.establish(true);
    r.cli(false);
    const QString msg = r.disconnectMessage();
    QVERIFY(msg.contains("Firewall off was requested"));
    QVERIFY(!msg.contains("still on"));
    QVERIFY(r.settle());
    QCOMPARE(r.disconnectMessage(), QStringLiteral("Already disconnected"));
}

// Off (settled), on, disconnect at once (item 7, case D): no claim either way until it is handled.
void TestFirewallRequests::testOutstandingOnIsNotClaimedOff()
{
    Rig &r = *g_rig;
    r.establish(false);
    r.cli(true);
    QVERIFY(r.disconnectMessage().contains("Firewall on was requested"));
    QVERIFY(r.settle());
    QVERIFY(r.disconnectMessage().contains("still on"));
}

// The helper refuses the off (or its answer is lost): after the engine handled the request the engine's
// own pending off is shown; the firewall is not claimed off until a report confirms it.
void TestFirewallRequests::testRefusedOffStaysPendingAfterAcknowledgement()
{
    Rig &r = *g_rig;
    r.establish(true);
    r.engine->setMode(FakeEngine::Mode::kRefuse);
    r.cli(false);
    QTest::qWait(400);  // handled and acknowledged
    QVERIFY(r.helper->isOffPending());
    QVERIFY(!r.claimsOff());
    QVERIFY(r.disconnectMessage().contains("Firewall off was requested"));
    // Another off is not sent again; it is reported as already requested.
    QCOMPARE(r.cli(false), firewall_request::CliAction::kOffPending);
    QCOMPARE(r.requestsSent, 1);
    // A later check finds it gone.
    r.engine->confirmLater(false);
    QVERIFY(r.settle());
    QVERIFY(r.claimsOff());
}

// The engine never acknowledges (lost): the request stays shown as requested; nothing is claimed.
void TestFirewallRequests::testLostAcknowledgementNeverClaims()
{
    Rig &r = *g_rig;
    r.establish(false);
    r.engine->setMode(FakeEngine::Mode::kNoAcknowledgement);
    r.cli(true);
    QTest::qWait(400);
    QVERIFY(r.helper->isOnPending());
    QVERIFY(!r.claimsOn());
    QVERIFY(!r.claimsOff());
    // The user can still change their mind: the latest request is the one shown and sent.
    r.engine->setMode(FakeEngine::Mode::kApply);
    QCOMPARE(r.cli(false), firewall_request::CliAction::kSend);
    QVERIFY(r.settle());
    QVERIFY(r.claimsOff());
}

// The helper restarted: the on is handled but not confirmed (engine pending on); a report from the new
// instance after its restore confirms it.
void TestFirewallRequests::testUnconfirmedOnAfterHelperRestart()
{
    Rig &r = *g_rig;
    r.establish(false);
    r.engine->setMode(FakeEngine::Mode::kRefuse);
    r.cli(true);
    QTest::qWait(400);
    QVERIFY(r.helper->isOnPending());
    // An on waiting is sent again (a genuine retry), not answered "already on".
    QCOMPARE(r.cli(true), firewall_request::CliAction::kSend);
    QCOMPARE(r.requestsSent, 2);
    r.engine->setMode(FakeEngine::Mode::kApply);
    r.engine->confirmLater(true);
    QVERIFY(r.settle());
    QVERIFY(r.claimsOn());
}

// An off already outstanding is not sent twice (existing rule), and the IPC server agrees.
void TestFirewallRequests::testRepeatedOffIsNotSentTwice()
{
    Rig &r = *g_rig;
    r.establish(true);
    QCOMPARE(r.cli(false), firewall_request::CliAction::kSend);
    QCOMPARE(r.cli(false), firewall_request::CliAction::kOffPending);
    QVERIFY(!firewall_request::shouldForward(false, r.helper->isEnabled(), r.helper->isOffPending(),
                                             r.helper->isOnPending(), false));
    QCOMPARE(r.requestsSent, 1);
    QVERIFY(r.settle());
    QVERIFY(r.claimsOff());
}

// Always On: off is refused before anything is tracked or sent.
void TestFirewallRequests::testAlwaysOnRefusesOffAndTracksNothing()
{
    Rig &r = *g_rig;
    r.isAlwaysOn = true;
    r.establish(true);
    QCOMPARE(r.cli(false), firewall_request::CliAction::kAlwaysOn);
    QCOMPARE(r.requestsSent, 0);
    QVERIFY(!r.helper->isOffPending());
    QVERIFY(r.claimsOn());
}

// Many alternating requests (GUI and CLI mixed) faster than the engine: it ends with the last one.
void TestFirewallRequests::testRapidAlternationEndsWithTheLastRequest()
{
    Rig &r = *g_rig;
    r.engine->setDelayMs(40);
    r.establish(false);
    bool want = true;
    for (int i = 0; i < 7; ++i) {
        if (i % 2) {
            r.backendRequest(want);  // a GUI click
        } else {
            QCOMPARE(r.cli(want), firewall_request::CliAction::kSend);
        }
        want = !want;
    }
    const bool last = !want;
    QVERIFY(r.settle());
    QCOMPARE(r.engine->established(), last);
    QCOMPARE(r.helper->isEnabled(), last);
}

void TestFirewallRequests::testTrackerSequenceRules()
{
    firewall_request::RequestTracker t;
    QVERIFY(!t.isOutstanding());
    QVERIFY(t.isOffPending(true));   // nothing outstanding: the engine's flags
    QVERIFY(!t.isOnPending(false));
    const auto a = t.onRequest(false);
    const auto b = t.onRequest(true);
    QVERIFY(b > a);
    QVERIFY(t.isOnPending(false));
    QVERIFY(!t.isOffPending(true));  // the latest wins over the engine's older pending off
    t.onProcessed(a);                // an older acknowledgement
    QVERIFY(t.isOutstanding());
    t.onProcessed(b);
    QVERIFY(!t.isOutstanding());
    t.onProcessed(b);                // repeated: no effect
    QVERIFY(!t.isOutstanding());
    t.onProcessed(0);                // an engine call without a sequence
    QVERIFY(!t.isOutstanding());
}

QTEST_MAIN(TestFirewallRequests)
