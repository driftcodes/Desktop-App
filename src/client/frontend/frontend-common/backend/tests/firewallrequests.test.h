#pragma once

#include <QMutex>
#include <QObject>
#include <QThread>

// A stand-in for Engine's firewall requests: handled later on its own thread, then reported through
// queued signals (state, pending, then firewallRequestProcessed), as Engine::firewallOn/firewallOff do.
class FakeEngine : public QObject
{
    Q_OBJECT
public:
    enum class Mode { kApply, kRefuse, kNoAcknowledgement };

    // Called from the frontend thread (like Engine::firewallOn): handled later on the engine thread.
    void request(bool wantOn, quint64 sequence)
    {
        QMetaObject::invokeMethod(this, [this, wantOn, sequence]() { handle(wantOn, sequence); }, Qt::QueuedConnection);
    }
    void setDelayMs(int ms) { QMutexLocker l(&m_); delayMs_ = ms; }
    void setMode(Mode mode) { QMutexLocker l(&m_); mode_ = mode; }
    void setEstablished(bool isOn) { QMutexLocker l(&m_); isOn_ = isOn; }
    bool established() { QMutexLocker l(&m_); return isOn_; }
    // A later report from the helper (a check after a restart) confirms what is in place.
    void confirmLater(bool isOn)
    {
        QMetaObject::invokeMethod(this, [this, isOn]() {
            { QMutexLocker l(&m_); isOn_ = isOn; }
            emit firewallPendingChanged(false, false);
            emit firewallStateChanged(isOn);
        }, Qt::QueuedConnection);
    }

signals:
    void firewallStateChanged(bool isEnabled);
    void firewallPendingChanged(bool isOffPending, bool isOnPending);
    void firewallRequestProcessed(quint64 sequence);

private:
    void handle(bool wantOn, quint64 sequence)
    {
        int delay;
        Mode mode;
        {
            QMutexLocker l(&m_);
            delay = delayMs_;
            mode = mode_;
        }
        QThread::msleep(delay);  // the helper round trip
        if (mode == Mode::kApply) {
            { QMutexLocker l(&m_); isOn_ = wantOn; }
            emit firewallPendingChanged(false, false);
            emit firewallStateChanged(wantOn);
        } else {
            // Refused or lost at the helper: the state stays, the request is pending (Engine's
            // FirewallOffConfirmation / FirewallOnConfirmation).
            emit firewallPendingChanged(!wantOn, wantOn);
        }
        if (mode != Mode::kNoAcknowledgement) {
            emit firewallRequestProcessed(sequence);
        }
    }

    QMutex m_;
    int delayMs_ = 150;
    Mode mode_ = Mode::kApply;
    bool isOn_ = false;
};

// Run #32, N3: firewall requests from the CLI and the GUI against an engine that answers later, on its
// own thread (as Engine does), through FirewallStateHelper and the CLI/IPC decisions.
class TestFirewallRequests : public QObject
{
    Q_OBJECT

private slots:
    void init();
    void cleanup();

    void testOnOffOnEndsOn();
    void testOffOnOffEndsOff();
    void testOlderAcknowledgementDoesNotEndNewerRequest();
    void testOutstandingOffIsNotClaimedOn();
    void testOutstandingOnIsNotClaimedOff();
    void testRefusedOffStaysPendingAfterAcknowledgement();
    void testLostAcknowledgementNeverClaims();
    void testUnconfirmedOnAfterHelperRestart();
    void testRepeatedOffIsNotSentTwice();
    void testAlwaysOnRefusesOffAndTracksNothing();
    void testRapidAlternationEndsWithTheLastRequest();
    void testTrackerSequenceRules();
};
