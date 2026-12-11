// Link stand-ins for production classes ConnectionManager references but these tests never use.
#include <cstdlib>
#include "engine/connectionmanager/connectors/connectionfactory.h"
#include "engine/connectionmanager/connectors/connectionplatformpolicy.h"
#include "engine/crossplatformobjectfactory.h"
IConnection *ConnectionFactory::createConnection(types::Protocol, QObject *, const ConnectRequest &) { abort(); }
bool ConnectionFactory::hasUsableStoredConfig() const { abort(); }
void ConnectionFactory::removeStoredConfig() { abort(); }
ConnectionPlatformPolicy::ConnectionPlatformPolicy(Helper *) { abort(); }
void ConnectionFactory::removeIkev2ConnectionFromOS() { abort(); }
ICtrldManager *CrossPlatformObjectFactory::createCtrldManager(QObject *, Helper *, bool) { abort(); }
#include "utils/network_utils/network_utils.h"
#include "utils/network_utils/network_utils_linux.h"
bool NetworkUtils::isSystemIpv6Enabled() { return true; }
void NetworkUtils_linux::getDefaultRoute(QString &, QString &, QString &, bool) {}
void NetworkUtils_linux::getDefaultRouteV6(QString &, QString &, QString &, bool) {}
namespace Utils { QString toBase64(const QString &s) { return s; } QString fromBase64(const QString &s) { return s; } }
#include "engine/wireguardconfig/wireguardconfig.h"
AmneziawgConfig WireGuardConfig::amneziawgParamToHelperConfig() const { abort(); }
bool WireGuardConfig::hasValidAmneziawgParams() const { abort(); }
#include "utils/dnsscripts_linux.h"
DnsScripts_linux::DnsScripts_linux() {}
DnsScripts_linux::SCRIPT_TYPE DnsScripts_linux::dnsManager() { return SCRIPT_TYPE::SYSTEMD_RESOLVED; }
#include "utils/log/paths.h"
void log_utils::paths::deleteOldUnusedLogs() {}
void ws_assert_failed(const char *, const char *, int) {}
bool ConnectionPlatformPolicy::isLockdownMode() const { abort(); }
bool ConnectionPlatformPolicy::needsSleepEventAwareDisconnect() const { abort(); }
bool ConnectionPlatformPolicy::shouldReconnectOnOnlineStateChange() const { abort(); }
void ConnectionPlatformPolicy::disableDohIfNeeded() { abort(); }
void ConnectionPlatformPolicy::setGaiIpv4PriorityEnabled(bool) { abort(); }
AdapterGatewayInfo ConnectionPlatformPolicy::detectDefaultAdapter() { abort(); }
