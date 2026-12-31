#pragma once

#include <QHostInfo>
#include <QSharedPointer>
#include <memory>
#include <vector>
#include <wsnet/WSNet.h>
#include "baselocationinfo.h"
#include "engine/customconfigs/icustomconfig.h"
#include "engine/customconfigs/ovpnroutingpolicy.h"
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

    ~CustomConfigLocationInfo() override;

    bool isExistSelectedNode() const override;
    QString getLogString() const override;
    QString getVerifyX509name() const override { return ""; }

    // onlyProtocol (e.g. "tcp"): keep and resolve only the OpenVPN remotes using that protocol.
    void resolveHostnames(const QString &onlyProtocol = QString());
    // The same for an OpenVPN config that is reached through a proxy. No hostname is ever looked up in plain
    // DNS or outside the proxy: it is looked up over HTTPS through the proxy, and only when that remote's turn
    // comes. For TCP too, although the proxy would take the name: nobody here would then know which address is
    // dialed, and one reserved for the inside of the tunnel is refused (firewall_policy::isReservedEndpoint).
    // A remote whose lookup fails is skipped, and looked up again the next time its turn comes; with none left,
    // no node is selected (isExistSelectedNode).
    void resolveHostnamesThroughProxy(const QString &onlyProtocol);
    // Both, for an OpenVPN config with a proxy or an encrypted App Internal DNS: the hostnames in its route lines are
    // looked up in the same way before hostnamesResolved(), and OpenVPN gets their addresses. It would ask the
    // system's DNS servers, in plain text. See routingNamesError(). They are looked up again for every attempt, also
    // of an automatic reconnect. If that finds nothing, the last addresses that this object got are used.
    // Both: what was looked up with another App Internal DNS setting is not used, also when the setting is changed
    // while the lookup runs; it is looked up again.
    // Ends the lookups under way: no hostnamesResolved() comes from them, and nothing more is sent.
    void cancelLookups();
    // Whether that asks a DNS server (or already has, and waits): a remote it keeps is a hostname without
    // an address yet.
    bool needsHostnameLookup(const QString &onlyProtocol = QString()) const;
    // Whether App Internal DNS is an encrypted one whose server did not answer the last time (or is not set
    // completely). Not about lookups through the proxy.
    virtual bool isEncryptedDnsFailing() const;
    // Why the config cannot be used although a node is selected: kNoError; kHostnameNotAllowed (a name where only
    // OpenVPN itself could look it up); kRouteLookupFailed or kEncryptedDnsFailed (a route's name was not found).
    ConnectError routingNamesError() const;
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
    // when no resolved node uses that protocol. Through a proxy a hostname not looked up yet counts too:
    // resolveHostnamesThroughProxy() comes before it is dialed.
    bool selectNodeWithProtocol(const QString &protocol);


signals:
    void hostnamesResolved();

protected:
    // Starts one lookup. encryptedServerUrl: empty for a direct lookup by the app's own DNS settings, else
    // the DNS-over-HTTPS server to ask through the proxy. Virtual for the tests.
    virtual std::shared_ptr<wsnet::WSNetCancelableCallback> startLookup(const QString &hostname, const QString &encryptedServerUrl,
                                                                        wsnet::WSNetDnsResolverCallback callback);
    // wsnet's: other DNS servers are asked than at an earlier number.
    virtual std::uint64_t dnsConfigurationNumber() const;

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
    enum class LookupFor { kRemote, kRoute };
    void lookUp(const QString &hostname, const QString &encryptedServerUrl, LookupFor lookupFor = LookupFor::kRemote);
    // The remotes are done: the routes' names, then hostnamesResolved().
    void finishResolving();
    void onRouteLookupFinished(const QString &hostname, std::shared_ptr<wsnet::WSNetDnsRequestResult> result);
    bool areNamesProtected() const;
    customconfigs::OvpnRoutingNames routingNames() const;
    void onDnsRequestFinished(const QString &hostname, std::shared_ptr<wsnet::WSNetDnsRequestResult> result);
    void resolveSelectedNodeThroughProxy();
    void dropAnswersOfAnotherSetting();
    bool isSelectedNodeResolved() const;
    int nodeCount() const;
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

    std::vector<std::shared_ptr<wsnet::WSNetCancelableCallback>> lookups_;
    int lookupGeneration_ = 0;   // answers queued before cancelLookups() are of an earlier one
    QString dnsSetting_;         // DnsServersConfiguration::settingId() of the answers and the lookups under way
    QString onlyProtocol_;
    bool isThroughProxy_ = false;
    QStringList failedProxiedLookups_;  // of this attempt
    bool isProxiedLookupActive_ = false;
    QMap<QString, QStringList> routeAddresses_;  // the names of the route lines, their last answers
    QStringList pendingRouteNames_;
    QStringList failedRouteNames_;               // of this attempt
};

} //namespace locationsmodel
