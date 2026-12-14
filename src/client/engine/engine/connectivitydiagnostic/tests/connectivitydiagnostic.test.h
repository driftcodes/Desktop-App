#pragma once

#include <QObject>

// Phase 2.1 F6: the kNoApiConnectivity diagnostic must send nothing that bypasses a selected proxy.
// Built against the real ConnectivityDiagnostic, DnsProbes and HttpProbes, with the network calls
// (wsnet's resolver, getaddrinfo, wsnet's HTTP manager) replaced by a recording fake.
class TestConnectivityDiagnostic : public QObject
{
    Q_OBJECT

private slots:
    void init();
    void cleanup();

    void proxySelection_data();
    void proxySelection();
    void noProbeWhileProxySelected_data();
    void noProbeWhileProxySelected();
    void noProbeBeforeProxyStateIsKnown();
    void probesRunWithoutProxy();
    void dnsProbesDeclinedSendNothing();
    void httpProbesDeclinedSendNothing();
    void proxySelectedDuringDnsCancelsTheRun();
    void proxySelectedWithDnsResultsQueuedStartsNoHttp();
    void proxySelectedDuringHttpCancelsRequests();
    void lateSystemDnsResultIsDropped();
    void queuedSystemDnsWorkersNeverStartAfterCancel();
    void runningSystemDnsIsCountedAsUnavoidable();
    void wsnetWorkIsCancelledSynchronously();
    void workersReleasedDuringLoggingNeverStart();
    void finishedSystemDnsIsNotCountedAsRunning();
    void cancelledRunIsNotReportedAsLocalOnly();
    void proxyRemovedAllowsTheNextRun();
    void localOnlyRunKeepsLocalSnapshot();
};
