#pragma once

// A stand-in for Helper_win in the Windows firewall controller's tests (firewallcontrollerwin, see
// docs/fork-handoff.md, section 7): it is found before src/client/engine/engine/helper/helper.h, so
// the real FirewallController_win is compiled against it. Like Helper_win it records each firewall
// request before sending it (what a restore replays: wantsOn), then answers as scripted.
#include <QString>
#include <QStringList>
#include "firewall/firewallcontroller.h"

class Helper
{
public:
    QString lastProxyIp;
    uint lastProxyPort = 0;
    // The firewall's answer to firewallOn: applied completely (true), or not (false: absent, partly
    // installed, or applied with the reply lost, depending on installsOnFailure).
    bool onAnswer = true;
    bool installsOnFailure = true;
    protection_report::FirewallOffResult offAnswer = protection_report::FirewallOffResult::kRemoved;

    bool isInstalled = false;  // the rules Windows has
    bool wantsOn = false;      // the latest request recorded for the replay
    int onCalls = 0;
    int offCalls = 0;

    bool firewallOn(const QString &, const QStringList &, const QStringList &, bool, bool, const QString &proxyIp, uint proxyPort)
    {
        lastProxyIp = proxyIp;
        lastProxyPort = proxyPort;
        wantsOn = true;  // recorded before it is sent
        ++onCalls;
        if (onAnswer || installsOnFailure) {
            isInstalled = true;
        }
        return onAnswer;
    }
    protection_report::FirewallOffResult firewallOff()
    {
        wantsOn = false;  // recorded before it is sent
        ++offCalls;
        if (offAnswer == protection_report::FirewallOffResult::kRemoved) {
            isInstalled = false;
        }
        return offAnswer;
    }
    bool firewallActualState() { return isInstalled; }
    bool whitelistPorts(const QString &) { return true; }
    bool deleteWhitelistPorts() { return true; }
    bool setFirewallOnBoot(bool) { return true; }
};
