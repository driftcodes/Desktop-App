#include "connectivitydiagnostic.test.h"

#include <QCoreApplication>
#include <QSignalSpy>
#include <QElapsedTimer>
#include <QTest>
#include <QThread>

#include "../connectivitydiagnostic.h"
#include "../diagnosticprobepolicy.h"
#include "../dnsprobes.h"
#include "../httpprobes.h"
#include "../iconnectivitydiagnosticcollector.h"
#include "fakeprobebackend.h"
#include "types/proxysettings.h"

namespace {

class FakeCollector : public IConnectivityDiagnosticCollector
{
public:
    FakeCollector() : IConnectivityDiagnosticCollector(nullptr) {}
    void collectLocalSnapshot(ConnectivityDiagnosticResult &result) override
    {
        ++calls;
        sawLocalOnlyFlag = result.isNetworkProbingSkippedForProxy;
        result.haveActiveInterface = true;
        result.haveDefaultRouteV4 = true;
        result.proxyMode = ProxyMode::kApp;
    }
    int calls = 0;
    bool sawLocalOnlyFlag = false;
};

// The user's setup and its variants: a proxy that is valid, one whose settings are invalid, one that is
// valid but not running (unreachable: indistinguishable here, which is the point: nothing is sent).
types::ProxySettings proxy(PROXY_OPTION option, bool isValid)
{
    return types::ProxySettings(option, isValid ? QStringLiteral("127.0.0.1") : QString(), isValid ? 2080 : 0, QString(), QString());
}

void processEvents()
{
    for (int i = 0; i < 5; ++i) {
        QCoreApplication::processEvents(QEventLoop::AllEvents);
        QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
    }
}

} // namespace

// Review of d12099f7, finding 2: system-DNS workers are detached threads. A test (or a part of one)
// ends only when every worker it started has exited; held ones are released first.
#define WAIT_FOR_SYSTEM_DNS_WORKERS()                                               \
    do {                                                                            \
        fake_probe_backend::setWorkerStartHeld(false);                              \
        fake_probe_backend::releaseSystemDns();                                     \
        QTRY_VERIFY_WITH_TIMEOUT(fake_probe_backend::areSystemDnsWorkersDone(), 10000); \
        processEvents();                                                            \
    } while (false)

void TestConnectivityDiagnostic::init()
{
    QVERIFY(fake_probe_backend::areSystemDnsWorkersDone());  // none left by an earlier test
    fake_probe_backend::reset();
}

void TestConnectivityDiagnostic::cleanup()
{
    WAIT_FOR_SYSTEM_DNS_WORKERS();
}

void TestConnectivityDiagnostic::proxySelection_data()
{
    QTest::addColumn<int>("preference");
    QTest::addColumn<int>("request");
    QTest::addColumn<int>("effective");
    QTest::addColumn<bool>("isSelected");
    QTest::newRow("none") << int(PROXY_OPTION_NONE) << int(PROXY_OPTION_NONE) << int(PROXY_OPTION_NONE) << false;
    QTest::newRow("HTTP preference") << int(PROXY_OPTION_HTTP) << int(PROXY_OPTION_NONE) << int(PROXY_OPTION_NONE) << true;
    QTest::newRow("SOCKS5 preference") << int(PROXY_OPTION_SOCKS) << int(PROXY_OPTION_NONE) << int(PROXY_OPTION_NONE) << true;
    QTest::newRow("Auto-detect, nothing found") << int(PROXY_OPTION_AUTODETECT) << int(PROXY_OPTION_NONE) << int(PROXY_OPTION_NONE) << true;
    QTest::newRow("SOCKS5 kept by the request") << int(PROXY_OPTION_NONE) << int(PROXY_OPTION_SOCKS) << int(PROXY_OPTION_NONE) << true;
    QTest::newRow("HTTP kept by the request") << int(PROXY_OPTION_NONE) << int(PROXY_OPTION_HTTP) << int(PROXY_OPTION_NONE) << true;
    QTest::newRow("Auto-detect resolved to HTTP") << int(PROXY_OPTION_NONE) << int(PROXY_OPTION_NONE) << int(PROXY_OPTION_HTTP) << true;
}

void TestConnectivityDiagnostic::proxySelection()
{
    QFETCH(int, preference);
    QFETCH(int, request);
    QFETCH(int, effective);
    QFETCH(bool, isSelected);
    QCOMPARE(connectivity_diagnostic::isAnyProxySelected(static_cast<PROXY_OPTION>(preference), static_cast<PROXY_OPTION>(request),
                                                         static_cast<PROXY_OPTION>(effective)),
             isSelected);
}

void TestConnectivityDiagnostic::noProbeWhileProxySelected_data()
{
    QTest::addColumn<int>("option");
    QTest::addColumn<bool>("isValid");
    QTest::newRow("HTTP, valid") << int(PROXY_OPTION_HTTP) << true;
    QTest::newRow("HTTP, invalid") << int(PROXY_OPTION_HTTP) << false;
    QTest::newRow("SOCKS5, valid (also: not running)") << int(PROXY_OPTION_SOCKS) << true;
    QTest::newRow("SOCKS5, invalid") << int(PROXY_OPTION_SOCKS) << false;
    QTest::newRow("Auto-detect") << int(PROXY_OPTION_AUTODETECT) << false;
}

void TestConnectivityDiagnostic::noProbeWhileProxySelected()
{
    QFETCH(int, option);
    QFETCH(bool, isValid);
    const types::ProxySettings selected = proxy(static_cast<PROXY_OPTION>(option), isValid);
    if (option != PROXY_OPTION_AUTODETECT) {
        QCOMPARE(selected.isValid(), isValid);
    }

    FakeCollector collector;
    ConnectivityDiagnostic diagnostic(nullptr, &collector, nullptr, nullptr);
    // As the engine reports it, from the preference (also the request's and the effective one).
    diagnostic.setProxySelected(connectivity_diagnostic::isAnyProxySelected(selected.option(), PROXY_OPTION_NONE, PROXY_OPTION_NONE));
    diagnostic.run();
    processEvents();
    QTest::qWait(50);  // a system-DNS worker thread, had one been started, has run by now
    processEvents();

    // Neither wsnet's resolver (app DNS), nor getaddrinfo (system DNS), nor any HTTP request.
    QCOMPARE(fake_probe_backend::counters().appDnsV4.load(), 0);
    QCOMPARE(fake_probe_backend::counters().appDnsV6.load(), 0);
    QCOMPARE(fake_probe_backend::counters().systemDnsV4.load(), 0);
    QCOMPARE(fake_probe_backend::counters().systemDnsV6.load(), 0);
    QCOMPARE(fake_probe_backend::counters().http.load(), 0);
    QVERIFY(!diagnostic.isRunning());
    QCOMPARE(collector.calls, 1);
    QVERIFY(diagnostic.lastResult().isNetworkProbingSkippedForProxy);
    QCOMPARE(diagnostic.lastResult().appDnsV4.status, ProbeStatus::kSkipped);
    QCOMPARE(diagnostic.lastResult().systemDnsV4.status, ProbeStatus::kSkipped);
    QCOMPARE(diagnostic.lastResult().appApiNormal.status, ProbeStatus::kSkipped);

    // Repeated failures (API failover) do not send anything either.
    diagnostic.run();
    processEvents();
    QCOMPARE(fake_probe_backend::counters().any(), 0);
}

void TestConnectivityDiagnostic::noProbeBeforeProxyStateIsKnown()
{
    FakeCollector collector;
    ConnectivityDiagnostic diagnostic(nullptr, &collector, nullptr, nullptr);
    diagnostic.run();  // the engine has not reported the proxy state yet: fail closed
    processEvents();
    QTest::qWait(50);
    QCOMPARE(fake_probe_backend::counters().any(), 0);
    QVERIFY(diagnostic.lastResult().isNetworkProbingSkippedForProxy);
}

void TestConnectivityDiagnostic::probesRunWithoutProxy()
{
    // The control case: without a proxy the probes do go out, so the tests above can see them.
    FakeCollector collector;
    ConnectivityDiagnostic diagnostic(nullptr, &collector, nullptr, nullptr);
    diagnostic.setProxySelected(false);
    diagnostic.run();
    QVERIFY(diagnostic.isRunning());
    QCOMPARE(fake_probe_backend::counters().appDnsV4.load(), 1);
    QCOMPARE(fake_probe_backend::counters().appDnsV6.load(), 1);
    QTRY_COMPARE(fake_probe_backend::counters().systemDns(), 2);
    QCOMPARE(fake_probe_backend::counters().http.load(), 0);
    QVERIFY(!collector.sawLocalOnlyFlag);

    QCOMPARE(fake_probe_backend::deliverAppDns("192.0.2.10", false), 2);
    processEvents();
    // normal, forced v4, non-API and the certificate check (no v6 address: that one is skipped)
    QCOMPARE(fake_probe_backend::counters().http.load(), 4);
    const auto ips = fake_probe_backend::httpOverrideIps();
    QVERIFY(std::find(ips.begin(), ips.end(), std::string("192.0.2.10")) != ips.end());
}

void TestConnectivityDiagnostic::dnsProbesDeclinedSendNothing()
{
    // The probe class itself, both paths: wsnet's resolver and getaddrinfo.
    DnsProbes probes(nullptr, []() { return false; });
    QSignalSpy finished(&probes, &DnsProbes::finished);
    QSignalSpy appFinished(&probes, &DnsProbes::appDnsFinished);
    probes.start(QStringLiteral("api.windscribe.com"));
    QTest::qWait(50);
    QCOMPARE(fake_probe_backend::counters().appDns(), 0);
    QCOMPARE(fake_probe_backend::counters().systemDns(), 0);
    QCOMPARE(finished.count(), 1);
    QCOMPARE(appFinished.count(), 1);
    QCOMPARE(probes.appDnsV4().status, ProbeStatus::kSkipped);
    QCOMPARE(probes.appDnsV6().status, ProbeStatus::kSkipped);
    QCOMPARE(probes.systemDnsV4().status, ProbeStatus::kSkipped);
    QCOMPARE(probes.systemDnsV6().status, ProbeStatus::kSkipped);

    // An empty function allows nothing either.
    DnsProbes unset(nullptr, std::function<bool()>());
    unset.start(QStringLiteral("api.windscribe.com"));
    QTest::qWait(50);
    QCOMPARE(fake_probe_backend::counters().any(), 0);
}

void TestConnectivityDiagnostic::httpProbesDeclinedSendNothing()
{
    HttpProbes probes(nullptr, []() { return false; });
    QSignalSpy finished(&probes, &HttpProbes::finished);
    probes.start(QStringLiteral("https://api.windscribe.com/"), QStringLiteral("https://windscribe.com"),
                 QStringLiteral("192.0.2.10"), QStringLiteral("2001:db8::10"));
    QCOMPARE(fake_probe_backend::counters().http.load(), 0);
    QCOMPARE(finished.count(), 1);
    QVERIFY(probes.isFinished());
    QCOMPARE(probes.appApiNormal().status, ProbeStatus::kSkipped);
    QCOMPARE(probes.appApiV4().status, ProbeStatus::kSkipped);
    QCOMPARE(probes.appApiV6().status, ProbeStatus::kSkipped);
    QCOMPARE(probes.nonApiHost().status, ProbeStatus::kSkipped);
}

void TestConnectivityDiagnostic::proxySelectedDuringDnsCancelsTheRun()
{
    FakeCollector collector;
    ConnectivityDiagnostic diagnostic(nullptr, &collector, nullptr, nullptr);
    diagnostic.setProxySelected(false);
    diagnostic.run();
    QTRY_COMPARE(fake_probe_backend::counters().systemDns(), 2);
    QCOMPARE(fake_probe_backend::counters().appDns(), 2);

    diagnostic.setProxySelected(true);  // the user selects a proxy (or a request keeps one)
    QVERIFY(!diagnostic.isRunning());
    processEvents();
    QCOMPARE(fake_probe_backend::counters().cancels.load(), 2);  // both wsnet lookups cancelled

    // Cancelled lookups are never delivered (wsnet's guarantee); nothing else goes out.
    QCOMPARE(fake_probe_backend::deliverAppDns("192.0.2.10", false), 0);
    processEvents();
    QCOMPARE(fake_probe_backend::counters().http.load(), 0);
    diagnostic.run();  // and the next failure sends nothing
    processEvents();
    QCOMPARE(fake_probe_backend::counters().appDns(), 2);
    QCOMPARE(fake_probe_backend::counters().http.load(), 0);
}

void TestConnectivityDiagnostic::proxySelectedWithDnsResultsQueuedStartsNoHttp()
{
    // The results are already in the engine thread's queue when the proxy is selected: the queued
    // callbacks still run, and must not start the HTTP probes.
    FakeCollector collector;
    ConnectivityDiagnostic diagnostic(nullptr, &collector, nullptr, nullptr);
    diagnostic.setProxySelected(false);
    diagnostic.run();
    QCOMPARE(fake_probe_backend::deliverAppDns("192.0.2.10", true), 2);  // queued, not processed yet
    diagnostic.setProxySelected(true);
    processEvents();
    QCOMPARE(fake_probe_backend::counters().http.load(), 0);
    QVERIFY(!diagnostic.isRunning());
}

void TestConnectivityDiagnostic::proxySelectedDuringHttpCancelsRequests()
{
    FakeCollector collector;
    ConnectivityDiagnostic diagnostic(nullptr, &collector, nullptr, nullptr);
    diagnostic.setProxySelected(false);
    diagnostic.run();
    QCOMPARE(fake_probe_backend::deliverAppDns("192.0.2.10", false), 2);
    processEvents();
    QCOMPARE(fake_probe_backend::counters().http.load(), 4);
    QCOMPARE(fake_probe_backend::counters().httpCancels.load(), 0);

    diagnostic.setProxySelected(true);
    processEvents();
    QVERIFY(!diagnostic.isRunning());
    QCOMPARE(fake_probe_backend::counters().httpCancels.load(), 4);  // every request in flight
    QCOMPARE(fake_probe_backend::counters().http.load(), 4);
}

void TestConnectivityDiagnostic::lateSystemDnsResultIsDropped()
{
    // A getaddrinfo() cannot be cancelled; one already running when the proxy is selected may return
    // later. Its result is dropped and starts nothing.
    fake_probe_backend::setSystemDnsBlocked(true);
    {
        FakeCollector collector;
        ConnectivityDiagnostic diagnostic(nullptr, &collector, nullptr, nullptr);
        diagnostic.setProxySelected(false);
        diagnostic.run();
        QTRY_COMPARE(fake_probe_backend::counters().systemDns(), 2);
        diagnostic.setProxySelected(true);
        processEvents();
        fake_probe_backend::releaseSystemDns();
        QTest::qWait(50);
        processEvents();
        QCOMPARE(fake_probe_backend::counters().http.load(), 0);
        QVERIFY(!diagnostic.isRunning());
    }
    processEvents();
}

void TestConnectivityDiagnostic::queuedSystemDnsWorkersNeverStartAfterCancel()
{
    // Review of a6ffaec0, F6 finding 1: both system-DNS workers are held before they reach the
    // resolver; a proxy is selected and the probe objects are deleted; then the workers are released.
    // Neither may call the resolver. Repeated: each round is a fresh pair of threads.
    for (int round = 0; round < 10; ++round) {
        WAIT_FOR_SYSTEM_DNS_WORKERS();
        fake_probe_backend::reset();
        fake_probe_backend::setWorkerStartHeld(true);
        {
            FakeCollector collector;
            ConnectivityDiagnostic diagnostic(nullptr, &collector, nullptr, nullptr);
            diagnostic.setProxySelected(false);
            diagnostic.run();
            QTRY_COMPARE(fake_probe_backend::workersWaitingAtStart(), 2);
            diagnostic.setProxySelected(true);
            QVERIFY(!diagnostic.isRunning());
            QCOMPARE(diagnostic.lastResult().systemDnsAlreadyRunningAtCancel, 0);
            processEvents();  // includes the deferred deletion of the probes
            fake_probe_backend::setWorkerStartHeld(false);
            QTRY_COMPARE(fake_probe_backend::workersEnded(), 2);
            processEvents();
        }
        QCOMPARE(fake_probe_backend::counters().systemDns(), 0);
        QCOMPARE(fake_probe_backend::counters().http.load(), 0);
    }
}

void TestConnectivityDiagnostic::runningSystemDnsIsCountedAsUnavoidable()
{
    // A getaddrinfo() already running when the proxy is selected cannot be stopped: it is counted as
    // such, its result is dropped and nothing follows it.
    fake_probe_backend::setSystemDnsBlocked(true);
    {
        FakeCollector collector;
        ConnectivityDiagnostic diagnostic(nullptr, &collector, nullptr, nullptr);
        diagnostic.setProxySelected(false);
        diagnostic.run();
        QTRY_COMPARE(fake_probe_backend::counters().systemDns(), 2);
        diagnostic.setProxySelected(true);
        QCOMPARE(diagnostic.lastResult().systemDnsAlreadyRunningAtCancel, 2);
        fake_probe_backend::releaseSystemDns();
        QTRY_COMPARE(fake_probe_backend::workersEnded(), 2);
        processEvents();
        QCOMPARE(fake_probe_backend::counters().systemDns(), 2);  // none more
        QCOMPARE(fake_probe_backend::counters().http.load(), 0);
        QVERIFY(diagnostic.lastResult().systemDnsV4.status != ProbeStatus::kFailure);  // the late result dropped
    }
    processEvents();
}

void TestConnectivityDiagnostic::wsnetWorkIsCancelledSynchronously()
{
    // Selecting the proxy cancels the wsnet lookups and requests in flight before it returns, not at
    // the next event loop pass.
    {
        FakeCollector collector;
        ConnectivityDiagnostic diagnostic(nullptr, &collector, nullptr, nullptr);
        diagnostic.setProxySelected(false);
        diagnostic.run();
        QCOMPARE(fake_probe_backend::counters().appDns(), 2);
        diagnostic.setProxySelected(true);
        QCOMPARE(fake_probe_backend::counters().cancels.load(), 2);  // no event processed in between
    }
    processEvents();
    WAIT_FOR_SYSTEM_DNS_WORKERS();
    fake_probe_backend::reset();
    {
        FakeCollector collector;
        ConnectivityDiagnostic diagnostic(nullptr, &collector, nullptr, nullptr);
        diagnostic.setProxySelected(false);
        diagnostic.run();
        QCOMPARE(fake_probe_backend::deliverAppDns("192.0.2.10", false), 2);
        processEvents();
        QCOMPARE(fake_probe_backend::counters().http.load(), 4);
        diagnostic.setProxySelected(true);
        QCOMPARE(fake_probe_backend::counters().httpCancels.load(), 4);  // no event processed in between
    }
}

namespace {
// Releases the held system-DNS workers from inside the first diagnostic log message and waits there
// until both have made their decision (entered the resolver, or left without it): the reviewer's
// reproduction of finding 1 (65da80a1), made deterministic.
QtMessageHandler g_previousHandler = nullptr;
bool g_isReleaseOnLog = false;
void releaseWorkersOnLog(QtMsgType type, const QMessageLogContext &context, const QString &message)
{
    if (g_isReleaseOnLog && message.contains(QStringLiteral("ConnectivityDiagnostic"))) {
        g_isReleaseOnLog = false;
        fake_probe_backend::setWorkerStartHeld(false);
        QElapsedTimer timer;
        timer.start();
        while (fake_probe_backend::workersEnded() + fake_probe_backend::counters().systemDns() < 2 && timer.elapsed() < 5000) {
            QThread::msleep(1);
        }
    }
    if (g_previousHandler)
        g_previousHandler(type, context, message);
}
} // namespace

void TestConnectivityDiagnostic::workersReleasedDuringLoggingNeverStart()
{
    // Review of 65da80a1, F6 finding 1: admission to the resolver closes before finish() logs.
    for (int round = 0; round < 15; ++round) {
        WAIT_FOR_SYSTEM_DNS_WORKERS();
        fake_probe_backend::reset();
        fake_probe_backend::setWorkerStartHeld(true);
        {
            FakeCollector collector;
            ConnectivityDiagnostic diagnostic(nullptr, &collector, nullptr, nullptr);
            diagnostic.setProxySelected(false);
            diagnostic.run();
            QTRY_COMPARE(fake_probe_backend::workersWaitingAtStart(), 2);
            g_isReleaseOnLog = true;
            g_previousHandler = qInstallMessageHandler(releaseWorkersOnLog);
            diagnostic.setProxySelected(true);
            qInstallMessageHandler(g_previousHandler);
            QVERIFY(!g_isReleaseOnLog);  // the handler ran during finish()
            QTRY_COMPARE(fake_probe_backend::workersEnded(), 2);
            processEvents();
        }
        QCOMPARE(fake_probe_backend::counters().systemDns(), 0);
    }
}

void TestConnectivityDiagnostic::finishedSystemDnsIsNotCountedAsRunning()
{
    // Both system lookups returned before the proxy was selected: none is "still running".
    FakeCollector collector;
    ConnectivityDiagnostic diagnostic(nullptr, &collector, nullptr, nullptr);
    diagnostic.setProxySelected(false);
    diagnostic.run();
    QTRY_COMPARE(fake_probe_backend::workersEnded(), 2);
    QCOMPARE(fake_probe_backend::counters().systemDns(), 2);
    diagnostic.setProxySelected(true);
    QCOMPARE(diagnostic.lastResult().systemDnsAlreadyRunningAtCancel, 0);
}

void TestConnectivityDiagnostic::cancelledRunIsNotReportedAsLocalOnly()
{
    // A run cancelled after it had sent probes is not reported as "no network probe was sent".
    {
        FakeCollector collector;
        ConnectivityDiagnostic diagnostic(nullptr, &collector, nullptr, nullptr);
        diagnostic.setProxySelected(false);
        diagnostic.run();
        QCOMPARE(fake_probe_backend::counters().appDns(), 2);
        diagnostic.setProxySelected(true);
        const ConnectivityDiagnosticResult &r = diagnostic.lastResult();
        QVERIFY(r.isNetworkProbingCancelledForProxy);
        QVERIFY(!r.isNetworkProbingSkippedForProxy);
        const QString hints = r.analyzeHints().join('\n');
        QVERIFY(hints.contains(QStringLiteral("probes already sent were cancelled")));
        QVERIFY(!hints.contains(QStringLiteral("no network probe was sent")));
    }
    processEvents();
    WAIT_FOR_SYSTEM_DNS_WORKERS();
    fake_probe_backend::reset();
    // A local-only run keeps its own report.
    {
        FakeCollector collector;
        ConnectivityDiagnostic diagnostic(nullptr, &collector, nullptr, nullptr);
        diagnostic.setProxySelected(true);
        diagnostic.run();
        const ConnectivityDiagnosticResult &r = diagnostic.lastResult();
        QVERIFY(r.isNetworkProbingSkippedForProxy);
        QVERIFY(!r.isNetworkProbingCancelledForProxy);
        QVERIFY(r.analyzeHints().join('\n').contains(QStringLiteral("no network probe was sent")));
        QCOMPARE(fake_probe_backend::counters().any(), 0);
    }
}

void TestConnectivityDiagnostic::proxyRemovedAllowsTheNextRun()
{
    FakeCollector collector;
    ConnectivityDiagnostic diagnostic(nullptr, &collector, nullptr, nullptr);
    diagnostic.setProxySelected(true);
    diagnostic.run();
    processEvents();
    QCOMPARE(fake_probe_backend::counters().any(), 0);

    // A run without probes does not hold back the next one once no proxy is selected.
    diagnostic.setProxySelected(false);
    diagnostic.run();
    QCOMPARE(fake_probe_backend::counters().appDns(), 2);
}

void TestConnectivityDiagnostic::localOnlyRunKeepsLocalSnapshot()
{
    FakeCollector collector;
    ConnectivityDiagnostic diagnostic(nullptr, &collector, nullptr, nullptr);
    diagnostic.setProxySelected(true);
    diagnostic.run();
    QCOMPARE(collector.calls, 1);
    QVERIFY(collector.sawLocalOnlyFlag);  // so the collector does not ask Windows for the system proxy
    QVERIFY(diagnostic.lastResult().haveActiveInterface.value_or(false));
    QVERIFY(diagnostic.lastResult().haveDefaultRouteV4.value_or(false));
    const QStringList hints = diagnostic.lastResult().analyzeHints();
    QVERIFY(!hints.isEmpty());
    QVERIFY(hints.first().contains(QStringLiteral("proxy is selected")));
}

QTEST_MAIN(TestConnectivityDiagnostic)
