#pragma once

#include <QElapsedTimer>
#include <QObject>

#include "connectivitydiagnosticresult.h"
#include "diagnosticprobepolicy.h"

class IConnectivityDiagnosticCollector;
class INetworkDetectionManager;
class FirewallController;
class DnsProbes;
class HttpProbes;
class QTimer;

// Cross-platform orchestrator for the kNoApiConnectivity diagnostic. Lives on
// the engine thread. run() is fire-and-forget: it self-rate-limits, collects a
// local snapshot synchronously, kicks off async DNS/HTTP probes, and logs the
// per-probe lines plus a final classification line to the local debug log only.
//
// Async, non-blocking, time-bounded state machine:
//   1. Rate limit: a running_ guard plus a global cooldown, so at most one run
//      per login attempt and never more than one run per cooldown window.
//   2. Collect the local section-A snapshot synchronously (fast, no I/O).
//   3. Kick off the section-B DNS probes. As soon as the app-DNS (A/AAAA) probes
//      report, reuse their resolved addresses to drive the section-C HTTP probes
//      — the (non-cancelable) system-DNS probes are NOT a gate, they are only
//      comparison data collected best-effort within the cap.
//   4. A single overall QTimer cap bounds the whole run. The run ends early once
//      the HTTP probes AND all DNS probes are done, or on the cap firing; either
//      way the result is built, the per-probe and classification lines are
//      logged, and running_ is reset.
//
// All wsnet DNS/HTTP callbacks are marshalled back onto the engine thread by the
// probe helpers, so every slot here runs on the engine thread.
//
// Privacy: writes only to the local debug log (qCInfo/qCWarning(LOG_BASIC)) and
// never uploads or includes usernames, hosts, addresses, credentials or bodies.
class ConnectivityDiagnostic : public QObject
{
    Q_OBJECT
public:
    ConnectivityDiagnostic(QObject *parent,
                           IConnectivityDiagnosticCollector *collector,
                           INetworkDetectionManager *networkDetectionManager,
                           FirewallController *firewallController);
    ~ConnectivityDiagnostic() override;

    // Fire-and-forget. Safe to call repeatedly; self-rate-limited. With a proxy selected, or before the
    // engine reported the proxy state, only the local snapshot is collected and logged: no DNS or HTTP
    // probe is sent (diagnosticprobepolicy.h).
    void run();

    // The engine reports whether any proxy is selected, at start, on every proxy change and right before
    // each run(). A proxy selected while a run is in progress ends that run at once: its outstanding
    // lookups and requests are cancelled and no later probe starts (their late results are dropped).
    void setProxySelected(bool isSelected);

    // For the tests: whether a run is in progress, and the last run's result.
    bool isRunning() const { return running_; }
    const ConnectivityDiagnosticResult &lastResult() const { return result_; }

private slots:
    // App-DNS probes (A/AAAA via the wsnet resolver) have reported. Starts the
    // section-C HTTP probes pinned to the resolved A/AAAA addresses, WITHOUT
    // waiting for the system-DNS probes (a hung getaddrinfo() must not hide the
    // HTTP evidence).
    void onAppDnsReady();
    // All DNS probes (app + system) have reported before the cap. The HTTP probes
    // were already started from onAppDnsReady(); this only lets the run end early
    // once they are done too.
    void onDnsProbesFinished();
    // HTTP probes (section C) have all reported. Finishes the run once the DNS
    // probes have also all reported (otherwise the overall cap ends it).
    void onHttpProbesFinished();
    // Overall time cap fired. Finishes the run with whatever state the probes have
    // reached so far (unfinished probes remain ProbeStatus::kNotRun).
    void onOverallTimeout();

private:
    void copyDnsResults();
    void copyHttpResults();
    // Ends the run early only once both the HTTP probes are done AND all DNS
    // probes have reported. A hung system-DNS lookup keeps it from firing, so the
    // run instead ends on the overall cap — but with the HTTP evidence collected.
    void maybeFinish();
    // Idempotent: logs the per-probe and classification lines, tears down the
    // probe objects and timer, and clears running_. Safe to call from either the
    // probe-finished slots or the overall-timeout slot.
    void finish();
    void logResults() const;
    // The run without network probes (a proxy is selected): the local snapshot only.
    void runLocalOnly();

    IConnectivityDiagnosticCollector *collector_;
    INetworkDetectionManager *networkDetectionManager_;
    FirewallController *firewallController_;

    DnsProbes *dnsProbes_ = nullptr;
    HttpProbes *httpProbes_ = nullptr;
    QTimer *overallTimer_ = nullptr;

    ConnectivityDiagnosticResult result_;

    // Rate limiting. running_ rejects re-entrant runs; cooldownTimer_ rejects runs
    // that arrive within the cooldown window of the previous run's start.
    // localOnlyCooldownTimer_ does the same for the runs without network probes, which do not start
    // cooldownTimer_ (a run with probes may follow as soon as no proxy is selected).
    bool running_ = false;
    bool isCancellingForProxy_ = false;  // finish() called because a proxy was selected during the run
    QElapsedTimer cooldownTimer_;
    QElapsedTimer localOnlyCooldownTimer_;

    // Closed until the engine reports the proxy state and while a proxy is selected; the run's
    // generation lets a probe launch or callback started under an earlier state be dropped.
    connectivity_diagnostic::ProbeGate gate_;
    std::uint64_t runGeneration_ = 0;

    // Set once the HTTP probes have all reported; gates the early-finish path in
    // maybeFinish(). Reset at the start of every run().
    bool httpProbesDone_ = false;
};
