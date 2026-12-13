#pragma once

#include <QObject>

class FirewallStateHelper : public QObject
{
    Q_OBJECT
public:
    explicit FirewallStateHelper(QObject *parent = nullptr);

    void firewallOnClickFromGUI();
    void firewallOffClickFromGUI();
    void setFirewallStateFromEngine(bool isEnabled);
    void setFirewallPendingFromEngine(bool isOffPending, bool isOnPending);
    // What the engine established (review round 4, A1): a click does not change it.
    bool isEnabled() const;
    bool isOffPending() const { return isOffPending_; }
    bool isOnPending() const { return isOnPending_; }

signals:
    void firewallStateChanged(bool isEnabled);

private:
    bool isEnabled_;
    bool isOffPending_ = false;
    bool isOnPending_ = false;  // an on the helper did not confirm (review round 5, 1)
};
