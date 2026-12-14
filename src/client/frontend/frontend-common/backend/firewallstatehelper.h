#pragma once

#include <QObject>
#include "types/firewallrequest.h"

class FirewallStateHelper : public QObject
{
    Q_OBJECT
public:
    explicit FirewallStateHelper(QObject *parent = nullptr);

    void firewallOnClickFromGUI();
    void firewallOffClickFromGUI();
    void setFirewallStateFromEngine(bool isEnabled);
    void setFirewallPendingFromEngine(bool isOffPending, bool isOnPending);
    // Run #32, N3: a request accepted now (GUI or CLI), before the engine handles it; its sequence
    // number goes to the engine, which reports it back once handled (onRequestProcessedByEngine).
    quint64 onRequest(bool wantOn);
    void onRequestProcessedByEngine(quint64 sequence);
    // What the engine established (review round 4, A1): a click does not change it.
    bool isEnabled() const;
    // Pending: the engine's unconfirmed request, or one accepted and not handled by the engine yet (the
    // latest wins).
    bool isOffPending() const { return requests_.isOffPending(isOffPending_); }
    bool isOnPending() const { return requests_.isOnPending(isOnPending_); }

signals:
    void firewallStateChanged(bool isEnabled);

private:
    bool isEnabled_;
    bool isOffPending_ = false;
    bool isOnPending_ = false;  // an on the helper did not confirm (review round 5, 1)
    firewall_request::RequestTracker requests_;
};
