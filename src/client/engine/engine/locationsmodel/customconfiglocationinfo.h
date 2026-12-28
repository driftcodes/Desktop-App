#pragma once

#include <QHostInfo>
#include <QSharedPointer>
#include <wsnet/WSNet.h>
#include "baselocationinfo.h"
#include "engine/customconfigs/icustomconfig.h"
#include "engine/wireguardconfig/wireguardconfig.h"

#ifdef WINDSCRIBE_BUILD_TESTS
class TestCustomConfigLocationInfo;
#endif

namespace locationsmodel {

// describe consig location
class CustomConfigLocationInfo : public BaseLocationInfo
{
    Q_OBJECT
public:
    explicit CustomConfigLocationInfo(const LocationID &locationId,
                                      QSharedPointer<const customconfigs::ICustomConfig> config);

    bool isExistSelectedNode() const override;
    QString getLogString() const override;
    QString getVerifyX509name() const override { return ""; }

    // onlyProtocol (e.g. "tcp"): keep and resolve only the OpenVPN remotes using that protocol.
    void resolveHostnames(const QString &onlyProtocol = QString());
    // Whether that asks a DNS server (or already has, and waits): a remote it keeps is a hostname without
    // an address yet.
    bool needsHostnameLookup(const QString &onlyProtocol = QString()) const;
    // Whether the OpenVPN config has a remote using this protocol (always false for WireGuard).
    bool hasRemoteWithProtocol(const QString &protocol) const;

    // ovpn-specific
    QString getSelectedIp() const;
    uint getSelectedPort() const;
    QString getSelectedProtocol() const;
    // The finished .ovpn text for the selected endpoint: config body plus the selected remote
    // line with the resolved IP substituted.
    QString getOvpnConfigForSelectedEndpoint() const;
    QString getFilename() const;
    CUSTOM_CONFIG_TYPE configType() const { return config_->type(); }
    QSharedPointer<WireGuardConfig> getWireguardCustomConfig(const QString &endpointIp) const;
    bool isAllowFirewallAfterConnection() const;
    void selectNextNode();
    // Starting from the current node, moves the selection to the first node whose protocol is
    // `protocol` (case-insensitive, e.g. "tcp"). Returns false and leaves the selection unchanged
    // when no resolved node uses that protocol.
    bool selectNodeWithProtocol(const QString &protocol);


signals:
    void hostnamesResolved();

private slots:
    void onDnsRequestFinished(const std::string &hostname, std::shared_ptr<wsnet::WSNetDnsRequestResult> result);

private:
#ifdef WINDSCRIBE_BUILD_TESTS
    // Tests seed remotes_ directly for the resolved-hostname case; real resolution goes through
    // wsnet DNS.
    friend class ::TestCustomConfigLocationInfo;
#endif

    struct RemoteDescr
    {
        QString ipOrHostname_;
        bool isHostname;
        bool isResolved;
        QStringList ipsForHostname_;

        QString remoteCmdLine;
        uint port;              // 0 if not set
        QString protocol;       // empty if not set
    };

    void resolveHostnamesForWireGuardConfig();
    void resolveHostnamesForOVPNConfig(const QString &onlyProtocol);
    QString getSelectedRemoteCommand() const;
    QString getOvpnData() const;

    QSharedPointer<const customconfigs::ICustomConfig> config_;
    QVector<RemoteDescr> remotes_;
    QString globalProtocol_;
    uint globalPort_;

    bool bAllResolved_;
    int selected_;          // index in remotes_ array
    int selectedHostname_;  // index in remotes_[selected].ipsForHostname, or 0 if
                            // remotes_[selected].isHostname == false

    bool isAllResolved() const;

};

} //namespace locationsmodel
