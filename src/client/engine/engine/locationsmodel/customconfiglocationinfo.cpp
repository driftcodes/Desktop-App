#include "customconfiglocationinfo.h"

#include <algorithm>
#include <QSet>
#include "engine/customconfigs/ovpncustomconfig.h"
#include "engine/customconfigs/ovpnroutingpolicy.h"
#include "engine/customconfigs/wireguardcustomconfig.h"
#include "utils/dns_utils/dnsserversconfiguration.h"
#include "utils/log/categories.h"
#include "utils/networkingvalidation.h"
#include "utils/ws_assert.h"

using namespace wsnet;


namespace locationsmodel {

CustomConfigLocationInfo::CustomConfigLocationInfo(const LocationID &locationId, QSharedPointer<const customconfigs::ICustomConfig> config) :
    BaseLocationInfo(locationId, config->filename()), config_(config), globalPort_(0), bAllResolved_(false), selected_(0), selectedHostname_(0)
{
}

CustomConfigLocationInfo::~CustomConfigLocationInfo()
{
    cancelLookups();
}

bool CustomConfigLocationInfo::isExistSelectedNode() const
{
    if (!config_->isCorrect())
    {
        return false;
    }

    return !bAllResolved_ || isSelectedNodeResolved();
}

bool CustomConfigLocationInfo::isSelectedNodeResolved() const
{
    if (selected_ < 0 || selected_ >= remotes_.count()) {
        return false;
    }
    return !remotes_[selected_].isHostname ||
           (selectedHostname_ >= 0 && selectedHostname_ < remotes_[selected_].ipsForHostname_.count());
}

bool CustomConfigLocationInfo::hasRemoteWithProtocol(const QString &protocol) const
{
    auto *config = dynamic_cast<customconfigs::OvpnCustomConfig const *>(config_.data());
    if (!config) {
        return false;
    }
    for (const auto &remote : config->remotes()) {
        if (remote.protocol.compare(protocol, Qt::CaseInsensitive) == 0 && !NetworkingValidation::isIpv6(remote.hostname)) {
            return true;
        }
    }
    return false;
}

bool CustomConfigLocationInfo::needsHostnameLookup(const QString &onlyProtocol) const
{
    if (!routingNames().routeNames.isEmpty()) {
        return true;
    }
    if (bAllResolved_ && dnsSetting_ == DnsServersConfiguration::instance().settingId()) {
        return false;
    }
    if (auto *config = dynamic_cast<customconfigs::OvpnCustomConfig const *>(config_.data())) {
        for (const auto &remote : config->remotes()) {
            if ((onlyProtocol.isEmpty() || remote.protocol.compare(onlyProtocol, Qt::CaseInsensitive) == 0) &&
                !NetworkingValidation::isIp(remote.hostname) && !NetworkingValidation::isIpv6(remote.hostname)) {
                return true;
            }
        }
    } else if (auto *config = dynamic_cast<customconfigs::WireguardCustomConfig const *>(config_.data())) {
        for (const auto &remote : config->hostnames()) {
            if (!NetworkingValidation::isIp(remote) && !NetworkingValidation::isIpv6(remote)) {
                return true;
            }
        }
    }
    return false;
}

void CustomConfigLocationInfo::dropAnswersOfAnotherSetting()
{
    const QString setting = DnsServersConfiguration::instance().settingId();
    if (dnsSetting_ == setting) {
        return;
    }
    dnsSetting_ = setting;
    cancelLookups();
    routeAddresses_.clear();
    if (std::none_of(remotes_.cbegin(), remotes_.cend(), [](const RemoteDescr &rd) { return rd.isHostname; })) {
        return;
    }
    if (isThroughProxy_) {
        for (RemoteDescr &rd : remotes_) {
            rd.ipsForHostname_.clear();
            rd.isResolved = false;
        }
    } else {
        remotes_.clear();  // resolveHostnames() starts from the beginning
        bAllResolved_ = false;
        selected_ = 0;
    }
    selectedHostname_ = 0;
}

void CustomConfigLocationInfo::resolveHostnames(const QString &onlyProtocol)
{
    dropAnswersOfAnotherSetting();
    onlyProtocol_ = onlyProtocol;
    if (!pendingRouteNames_.isEmpty()) {
        return;  // their answers are for this attempt too
    }
    if (bAllResolved_)
    {
        finishResolving();
        return;
    }

    // A resolve is already in flight: a second pass would append duplicate remotes_ entries and
    // issue duplicate lookups. The in-flight completion emits for this attempt too.
    if (!remotes_.isEmpty())
    {
        return;
    }

    switch (config_->type()) {
    case CUSTOM_CONFIG_OPENVPN:
        resolveHostnamesForOVPNConfig(onlyProtocol);
        break;
    case CUSTOM_CONFIG_WIREGUARD:
        resolveHostnamesForWireGuardConfig();
        break;
    default:
        WS_ASSERT(false);
        break;
    }
}

void CustomConfigLocationInfo::cancelLookups()
{
    ++lookupGeneration_;
    const auto lookups = std::move(lookups_);
    lookups_.clear();
    for (const auto &lookup : lookups) {
        if (lookup) {
            lookup->cancel();
        }
    }
    isProxiedLookupActive_ = false;
    pendingRouteNames_.clear();
    if (!bAllResolved_) {
        remotes_.clear();  // the next resolveHostnames() starts from the beginning
    }
}

std::shared_ptr<WSNetCancelableCallback> CustomConfigLocationInfo::startLookup(const QString &hostname, const QString &encryptedServerUrl,
                                                                              WSNetDnsResolverCallback callback)
{
    auto resolver = WSNet::instance()->dnsResolver();
    if (!encryptedServerUrl.isEmpty()) {
        return resolver->lookupThroughProxy(hostname.toStdString(), 0, IpFamily::kIpv4, encryptedServerUrl.toStdString(), callback);
    }
    // Custom configs may legitimately point at v6-only or dual-stack hostnames. We must ask for both
    // families so we can see when the resolver returns only IPv6 and warn the user clearly instead of
    // silently failing the firewall path. The actual connection still uses IPv4 only (see
    // onDnsRequestFinished()).
    return resolver->lookup(hostname.toStdString(), 0, IpFamily::kBoth, callback);
}

std::uint64_t CustomConfigLocationInfo::dnsConfigurationNumber() const
{
    return WSNet::instance()->dnsResolver()->configurationNumber();
}

void CustomConfigLocationInfo::lookUp(const QString &hostname, const QString &encryptedServerUrl, LookupFor lookupFor)
{
    const int generation = lookupGeneration_;
    const std::uint64_t configurationNumber = dnsConfigurationNumber();
    // The callback runs on wsnet's thread. `this` is valid there: the destructor cancels it first.
    lookups_.push_back(startLookup(hostname, encryptedServerUrl,
        [this, hostname, encryptedServerUrl, lookupFor, generation, configurationNumber](std::uint64_t, const std::string &, std::shared_ptr<WSNetDnsRequestResult> result) {
            QMetaObject::invokeMethod(this, [this, hostname, encryptedServerUrl, lookupFor, generation, configurationNumber, result] { // NOLINT: false positive for memory leak
                if (generation != lookupGeneration_) {
                    return;
                }
                if (dnsSetting_ != DnsServersConfiguration::instance().settingId()) {
                    qCInfo(LOG_CONNECTION) << "App Internal DNS was changed during the lookup; it is repeated";
                    isThroughProxy_ ? resolveHostnamesThroughProxy(onlyProtocol_) : resolveHostnames(onlyProtocol_);
                } else if (!isThroughProxy_ && configurationNumber != dnsConfigurationNumber()) {
                    lookUp(hostname, encryptedServerUrl, lookupFor);  // the tunnel's DNS came or went
                } else if (lookupFor == LookupFor::kRoute) {
                    onRouteLookupFinished(hostname, result);
                } else {
                    onDnsRequestFinished(hostname, result);
                }
            }, Qt::QueuedConnection);
        }));
}

void CustomConfigLocationInfo::resolveHostnamesThroughProxy(const QString &onlyProtocol)
{
    auto *config = dynamic_cast<customconfigs::OvpnCustomConfig const *>(config_.data());
    if (!config) {
        WS_ASSERT(false);  // only OpenVPN goes through a proxy
        return;
    }
    dropAnswersOfAnotherSetting();
    onlyProtocol_ = onlyProtocol;
    if (isProxiedLookupActive_ || (isThroughProxy_ && !pendingRouteNames_.isEmpty())) {
        return;  // its answer is for this attempt too
    }
    if (!isThroughProxy_) {
        // Nothing found out without the proxy is used with it.
        cancelLookups();
        remotes_.clear();
        routeAddresses_.clear();
        selected_ = selectedHostname_ = 0;
        isThroughProxy_ = true;
        bAllResolved_ = true;
        globalPort_ = config->globalPort();
        globalProtocol_ = config->globalProtocol();
        for (const auto &remote : config->remotes()) {
            if (NetworkingValidation::isIpv6(remote.hostname) ||
                (!onlyProtocol.isEmpty() && remote.protocol.compare(onlyProtocol, Qt::CaseInsensitive) != 0)) {
                continue;
            }
            RemoteDescr rd;
            rd.ipOrHostname_ = remote.hostname;
            rd.isHostname = !NetworkingValidation::isIp(remote.hostname);
            rd.isResolved = false;
            rd.port = remote.port;
            rd.protocol = remote.protocol;
            rd.remoteCmdLine = remote.originalRemoteCommand;
            remotes_ << rd;
        }
    }
    failedProxiedLookups_.clear();
    resolveSelectedNodeThroughProxy();
}

void CustomConfigLocationInfo::resolveSelectedNodeThroughProxy()
{
    for (int i = nodeCount(); i > 0; --i) {
        const bool isWanted = onlyProtocol_.isEmpty() || getSelectedProtocol().compare(onlyProtocol_, Qt::CaseInsensitive) == 0;
        if (isWanted && isSelectedNodeResolved()) {
            finishResolving();
            return;
        }
        if (isWanted && !failedProxiedLookups_.contains(remotes_[selected_].ipOrHostname_)) {
            const auto server = DnsServersConfiguration::instance().serverForProxiedLookups();
            if (server.url.isEmpty()) {
                qCWarning(LOG_CONNECTION) << "The custom encrypted DNS server is not set completely, no lookup through the proxy";
                failedProxiedLookups_ << remotes_[selected_].ipOrHostname_;
                selectNextNode();
                continue;
            }
            isProxiedLookupActive_ = true;
            qCInfo(LOG_CONNECTION) << "Looking up" << remotes_[selected_].ipOrHostname_ << "over HTTPS, through the proxy, with" << server.name;
            lookUp(remotes_[selected_].ipOrHostname_, server.url);
            return;
        }
        selectNextNode();
    }
    finishResolving();
}

bool CustomConfigLocationInfo::areNamesProtected() const
{
    return config_->type() == CUSTOM_CONFIG_OPENVPN && (isThroughProxy_ || DnsServersConfiguration::instance().isEncryptedSelected());
}

customconfigs::OvpnRoutingNames CustomConfigLocationInfo::routingNames() const
{
    if (!areNamesProtected()) {
        return customconfigs::OvpnRoutingNames();
    }
    return customconfigs::routingNames(isThroughProxy_ ? customconfigs::removeRoutesTo(getOvpnData(), config_->hostnames()) : getOvpnData());
}

void CustomConfigLocationInfo::finishResolving()
{
    failedRouteNames_.clear();
    const customconfigs::OvpnRoutingNames names = routingNames();
    if (isExistSelectedNode() && names.unsupportedLine.isEmpty()) {
        const auto server = isThroughProxy_ ? DnsServersConfiguration::instance().serverForProxiedLookups() : encrypted_dns::Server();
        for (const QString &name : names.routeNames) {
            if (isThroughProxy_ && server.url.isEmpty()) {
                qCWarning(LOG_CONNECTION) << "The custom encrypted DNS server is not set completely, no lookup of a route's name";
                failedRouteNames_ << name;
                continue;
            }
            pendingRouteNames_ << name;
        }
        const QStringList pending = pendingRouteNames_;
        for (const QString &name : pending) {
            qCInfo(LOG_CONNECTION) << "Looking up" << name << "of a route in the custom config over HTTPS";
            lookUp(name, server.url, LookupFor::kRoute);
        }
        if (!pending.isEmpty()) {
            return;
        }
    }
    emit hostnamesResolved();
}

void CustomConfigLocationInfo::onRouteLookupFinished(const QString &hostname, std::shared_ptr<WSNetDnsRequestResult> result)
{
    pendingRouteNames_.removeAll(hostname);
    QStringList addresses;
    for (const auto &ip : result->ips()) {
        if (NetworkingValidation::isIpv4(QString::fromStdString(ip))) {
            addresses << QString::fromStdString(ip);
        }
    }
    if (addresses.isEmpty() && routeAddresses_.contains(hostname)) {
        // A short DNS outage must not end a connection that restores itself.
        qCWarning(LOG_CONNECTION) << "No new address was found for" << hostname << "in a route of the custom config; the last one of this connection is used";
    } else if (addresses.isEmpty()) {
        qCWarning(LOG_CONNECTION) << "No IPv4 address was found for" << hostname << "in a route of the custom config; it is not looked up elsewhere";
        failedRouteNames_ << hostname;
    } else {
        routeAddresses_[hostname] = addresses;
    }
    if (pendingRouteNames_.isEmpty()) {
        emit hostnamesResolved();
    }
}

ConnectError CustomConfigLocationInfo::routingNamesError() const
{
    const QString unsupportedLine = routingNames().unsupportedLine;
    if (!unsupportedLine.isEmpty()) {
        qCWarning(LOG_CONNECTION) << "The custom config has a hostname where only OpenVPN could look it up, in plain DNS:" << unsupportedLine;
        return ConnectError::kHostnameNotAllowed;
    }
    if (failedRouteNames_.isEmpty()) {
        return ConnectError::kNoError;
    }
    return !isThroughProxy_ && isEncryptedDnsFailing() ? ConnectError::kEncryptedDnsFailed : ConnectError::kRouteLookupFailed;
}

bool CustomConfigLocationInfo::isEncryptedDnsFailing() const
{
    return !DnsServersConfiguration::instance().getCurrentEncryptedServer().url.isEmpty() &&
           (DnsServersConfiguration::instance().getCurrentEncryptedServer().ips.isEmpty() ||
            WSNet::instance()->dnsResolver()->isEncryptedServerFailing());
}

int CustomConfigLocationInfo::nodeCount() const
{
    // selectNextNode() visits every IP of every remote; a hostname without one still takes one step.
    int count = 0;
    for (const auto &remote : remotes_) {
        count += remote.isHostname ? std::max(1, static_cast<int>(remote.ipsForHostname_.count())) : 1;
    }
    return count;
}

void CustomConfigLocationInfo::resolveHostnamesForWireGuardConfig()
{
    auto *config = dynamic_cast<customconfigs::WireguardCustomConfig const *>(config_.data());
    if (!config)
    {
        WS_ASSERT(false);
        return;
    }

    globalPort_ = config->getEndpointPort();
    globalProtocol_ = "WireGuard";

    bool isExistsHostnames = false;
    const auto remotes = config->hostnames();
    for (const auto &remote : remotes)
    {
        // IPv6 endpoint connections are not implemented yet (see also onDnsRequestFinished).
        // Skip literal v6 endpoints with a clear warning so they don't silently break the
        // firewall path.
        if (NetworkingValidation::isIpv6(remote))
        {
            qCWarning(LOG_CONNECTION) << "Custom WireGuard config endpoint" << remote
                                      << "is an IPv6 literal, skipping. IPv6 endpoint connections are not implemented yet.";
            continue;
        }
        RemoteDescr rd;
        rd.ipOrHostname_ = remote;
        rd.isHostname = false;
        rd.port = globalPort_;
        if (!NetworkingValidation::isIp(remote))
        {
            rd.isHostname = true;
            rd.isResolved = false;
            isExistsHostnames = true;

            lookUp(remote, QString());
        }
        remotes_ << rd;
    }
    if (!isExistsHostnames)
    {
        bAllResolved_ = true;
        finishResolving();
    }
}

void CustomConfigLocationInfo::resolveHostnamesForOVPNConfig(const QString &onlyProtocol)
{
    auto *config = dynamic_cast<customconfigs::OvpnCustomConfig const *>(config_.data());
    if (!config)
    {
        WS_ASSERT(false);
        return;
    }

    globalPort_ = config->globalPort();
    globalProtocol_ = config->globalProtocol();

    bool isExistsHostnames = false;
    QSet<QString> requestedHostnames;
    const QVector<customconfigs::RemoteCommandLine> remotes = config->remotes();
    for (const auto &remote : remotes)
    {
        if (!onlyProtocol.isEmpty() && remote.protocol.compare(onlyProtocol, Qt::CaseInsensitive) != 0)
        {
            continue;
        }
        // IPv6 endpoint connections are not implemented yet (see also onDnsRequestFinished).
        if (NetworkingValidation::isIpv6(remote.hostname))
        {
            qCWarning(LOG_CONNECTION) << "Custom OpenVPN config remote" << remote.hostname
                                      << "is an IPv6 literal, skipping. IPv6 endpoint connections are not implemented yet.";
            continue;
        }
        if (NetworkingValidation::isIp(remote.hostname))
        {
            RemoteDescr rd;
            rd.ipOrHostname_ = remote.hostname;
            rd.isHostname = false;

            rd.port = remote.port;
            rd.protocol = remote.protocol;
            rd.remoteCmdLine = remote.originalRemoteCommand;

            remotes_ << rd;
        }
        else
        {
            RemoteDescr rd;
            rd.ipOrHostname_ = remote.hostname;
            rd.isHostname = true;
            rd.isResolved = false;

            rd.port = remote.port;
            rd.protocol = remote.protocol;
            rd.remoteCmdLine = remote.originalRemoteCommand;

            remotes_ << rd;

            isExistsHostnames = true;

            // One lookup per hostname: its answer resolves every remote that uses it.
            if (requestedHostnames.contains(remote.hostname))
            {
                continue;
            }
            requestedHostnames.insert(remote.hostname);

            lookUp(remote.hostname, QString());
        }
    }
    if (!isExistsHostnames)
    {
        bAllResolved_ = true;
        finishResolving();
    }
}

QString CustomConfigLocationInfo::getSelectedIp() const
{
    WS_ASSERT(selected_ >= 0 && selected_ < remotes_.count());

    if (!remotes_[selected_].isHostname)
    {
        return remotes_[selected_].ipOrHostname_;
    }
    else
    {
        return remotes_[selected_].ipsForHostname_[selectedHostname_];
    }
}

QString CustomConfigLocationInfo::getSelectedRemoteCommand() const
{
    WS_ASSERT(selected_ >= 0 && selected_ < remotes_.count());
    return remotes_[selected_].remoteCmdLine;
}

uint CustomConfigLocationInfo::getSelectedPort() const
{
    WS_ASSERT(selected_ >= 0 && selected_ < remotes_.count());
    if (remotes_[selected_].port != 0)
    {
        return remotes_[selected_].port;
    }
    else
    {
        return globalPort_;
    }
}

QString CustomConfigLocationInfo::getSelectedProtocol() const
{
    WS_ASSERT(selected_ >= 0 && selected_ < remotes_.count());
    if (!remotes_[selected_].protocol.isEmpty())
    {
        return remotes_[selected_].protocol;
    }
    else
    {
        return globalProtocol_;
    }
}

QString CustomConfigLocationInfo::getOvpnData() const
{
    if (config_->type() == CUSTOM_CONFIG_OPENVPN) {
        auto *config = dynamic_cast<customconfigs::OvpnCustomConfig const *>(config_.data());
        if (config)
            return config->getOvpnData();
        WS_ASSERT(false);
    }
    return QString();
}

QString CustomConfigLocationInfo::getOvpnConfigForSelectedEndpoint() const
{
    QString line = getSelectedRemoteCommand();
    line.replace(remotes_[selected_].ipOrHostname_, getSelectedIp());
    QString data = getOvpnData();
    if (isThroughProxy_) {
        // OpenVPN looks up a hostname in a route by itself. A route around the tunnel to the server is not
        // needed with a proxy, which is what is dialed.
        data = customconfigs::removeRoutesTo(data, config_->hostnames());
    }
    if (areNamesProtected()) {
        data = customconfigs::withRouteAddresses(data, routeAddresses_);
    }
    return data + line + "\r\n";
}

QString CustomConfigLocationInfo::getFilename() const
{
    return config_->filename();
}

QSharedPointer<WireGuardConfig> CustomConfigLocationInfo::getWireguardCustomConfig(
    const QString &endpointIp) const
{
    if (config_->type() == CUSTOM_CONFIG_WIREGUARD) {
        auto *config = dynamic_cast<customconfigs::WireguardCustomConfig const *>(config_.data());
        if ( config )
            return config->getWireGuardConfig(endpointIp);
        WS_ASSERT(false);
    }
    return nullptr;
}

bool CustomConfigLocationInfo::isAllowFirewallAfterConnection() const
{
    return config_->isAllowFirewallAfterConnection();
}

void CustomConfigLocationInfo::selectNextNode()
{
    if (remotes_.isEmpty()) {
        return;  // a lookup was given up (cancelLookups)
    }
    if (remotes_[selected_].isHostname)
    {
        if (selectedHostname_ < (remotes_[selected_].ipsForHostname_.count() - 1))
        {
            selectedHostname_++;
        }
        else
        {
            if (selected_ < (remotes_.count() - 1))
            {
                selected_++;
            }
            else
            {
                selected_ = 0;
            }
            selectedHostname_ = 0;
        }
    }
    else
    {
        if (selected_ < (remotes_.count() - 1))
        {
            selected_++;
        }
        else
        {
            selected_ = 0;
        }
    }
}

bool CustomConfigLocationInfo::selectNodeWithProtocol(const QString &protocol)
{
    if (!bAllResolved_ || remotes_.isEmpty()) {
        return false;
    }

    const int startSelected = selected_;
    const int startSelectedHostname = selectedHostname_;
    for (int i = nodeCount(); i > 0; --i) {
        const bool isToBeLookedUp = isThroughProxy_ && remotes_[selected_].isHostname && remotes_[selected_].ipsForHostname_.isEmpty();
        if ((isSelectedNodeResolved() || isToBeLookedUp) && getSelectedProtocol().compare(protocol, Qt::CaseInsensitive) == 0) {
            return true;
        }
        selectNextNode();
    }

    selected_ = startSelected;
    selectedHostname_ = startSelectedHostname;
    return false;
}

QString CustomConfigLocationInfo::getLogString() const
{
    QString ret = "Remotes: ";
    QStringList hostnames = config_->hostnames();
    for (int i = 0; i < hostnames.count(); ++i)
    {
        ret += hostnames[i];
        if (i < (hostnames.count() - 1))
        {
            ret += "; ";
        }
    }
    return ret;
}

void CustomConfigLocationInfo::onDnsRequestFinished(const QString &qHostname, std::shared_ptr<WSNetDnsRequestResult> result)
{
    // Several remote lines can share a hostname (e.g. "remote vpn.example.com 1194 udp" and
    // "remote vpn.example.com 443 tcp"); every one of them takes this answer. Stopping at the first
    // match left the others unresolved, so hostnamesResolved() was never emitted and the connect hung.
    bool logged = false;
    for (int i = 0; i < remotes_.count(); ++i) {
        if (remotes_[i].isHostname && remotes_[i].ipOrHostname_ == qHostname) {
            // We requested kBoth so we can detect v6-only / dual-stack cases explicitly. The
            // VPN data path is still v4-only today, so we filter to v4 here. When v6 was the
            // only answer, log a clear warning and leave ipsForHostname_ empty — that drives
            // isExistSelectedNode()=false on this remote so doConnect() reports a real error
            // instead of silently being killed by the firewall.
            QStringList ipv4List;
            QStringList ipv6List;
            for (const auto &ip : result->ips()) {
                const QString qip = QString::fromStdString(ip);
                if (NetworkingValidation::isIpv4(qip)) {
                    ipv4List << qip;
                } else if (NetworkingValidation::isIpv6(qip)) {
                    ipv6List << qip;
                }
            }
            remotes_[i].ipsForHostname_ = ipv4List;
            remotes_[i].isResolved = true;
            if (logged) {
                continue;
            }
            logged = true;

            if (!ipv4List.isEmpty()) {
                qCInfo(LOG_CONNECTION) << "Hostname:" << qHostname << "resolved (IPv4) ->" << ipv4List.join("; ");
                if (!ipv6List.isEmpty()) {
                    qCInfo(LOG_CONNECTION) << "Hostname:" << qHostname
                                           << "also has IPv6 addresses, ignored (IPv6 endpoints are not supported yet):"
                                           << ipv6List.join("; ");
                }
            } else if (!ipv6List.isEmpty()) {
                qCWarning(LOG_CONNECTION) << "Hostname:" << qHostname
                                          << "resolved only to IPv6 addresses, skipping. IPv6 endpoint connections are not implemented yet. Addresses:"
                                          << ipv6List.join("; ");
            } else {
                qCWarning(LOG_CONNECTION) << "Hostname:" << qHostname << "did not resolve to any IP";
            }
        }
    }

    if (isThroughProxy_) {
        isProxiedLookupActive_ = false;
        if (!isSelectedNodeResolved()) {
            qCWarning(LOG_CONNECTION) << "The lookup through the proxy failed; it is not repeated outside the proxy";
            failedProxiedLookups_ << qHostname;
        }
        resolveSelectedNodeThroughProxy();
        return;
    }

    // Emit once, on the answer that completes the set; a late duplicate answer must not start the
    // attempt's preparation a second time.
    if (!bAllResolved_ && isAllResolved()) {
        bAllResolved_ = true;
        finishResolving();
    }
}

bool CustomConfigLocationInfo::isAllResolved() const
{
    for (int i = 0; i < remotes_.count(); ++i)
    {
        if (remotes_[i].isHostname && !remotes_[i].isResolved)
        {
            return false;
        }
    }
    return true;
}


} //namespace locationsmodel
