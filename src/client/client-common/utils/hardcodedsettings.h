#pragma once

#include <QSettings>
#include <QString>
#include <QStringList>

#include "version/appversion.h"

class HardcodedSettings
{
public:

    static HardcodedSettings &instance()
    {
        static HardcodedSettings s;
        return s;
    }

    QString windscribeHost() const { return "windscribe.com"; }
    QString windscribeServerUrl() const {
        if (AppVersion::instance().isStaging())
            return "www-staging." + windscribeHost();
        return "www." + windscribeHost();
    }

    const QStringList openDns() const;
    const QStringList googleDns() const;
    const QStringList cloudflareDns() const;
    const QStringList controldDns() const;
    // Where ctrld, the Connected DNS program, asks for the address of an upstream given by hostname when the system's
    // servers do not answer (PremiumDNSBoostrapIP in its source): UDP, port 53.
    const QString ctrldBootstrapDns() const;

private:
    HardcodedSettings();
};
