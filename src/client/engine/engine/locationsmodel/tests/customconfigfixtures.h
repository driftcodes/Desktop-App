#pragma once

#include <QDir>
#include <QTemporaryFile>
#include <QTextStream>
#include <algorithm>
#include <memory>
#include <vector>

#include "engine/customconfigs/ovpncustomconfig.h"
#include "engine/customconfigs/wireguardcustomconfig.h"
#include "engine/locationsmodel/customconfiglocationinfo.h"
#include "types/locationid.h"

// Shared test fixtures: a custom-config body is written to a temp file, parsed through the real
// makeFromFile/isCorrect pipeline, and wrapped in a CustomConfigLocationInfo. Used by both the
// locationsmodel and connectionmanager test suites so the two never drift on config shape.
namespace customconfig_fixtures {

inline QSharedPointer<const customconfigs::ICustomConfig> loadOvpnConfig(const QString &body)
{
    QTemporaryFile tmp(QDir::tempPath() + "/ovpntest_XXXXXX.ovpn");
    if (!tmp.open()) {
        return nullptr;
    }
    QTextStream ts(&tmp);
    ts << body;
    ts.flush();
    const QString path = tmp.fileName();
    tmp.close();
    QSharedPointer<const customconfigs::ICustomConfig> config(customconfigs::OvpnCustomConfig::makeFromFile(path));
    return (config && config->isCorrect()) ? config : nullptr;
}

inline QSharedPointer<locationsmodel::CustomConfigLocationInfo> makeOvpnCustomConfigLocationInfo(
    const QString &body = "dev tun\nauth-user-pass\nremote 1.2.3.4 443\n")
{
    auto config = loadOvpnConfig(body);
    if (!config) {
        return nullptr;
    }
    return QSharedPointer<locationsmodel::CustomConfigLocationInfo>::create(
        LocationID::createCustomConfigLocationId(config->filename()), config);
}

inline QSharedPointer<locationsmodel::CustomConfigLocationInfo> makeWireGuardCustomConfigLocationInfo(
    const QString &endpoint = "1.2.3.4:51820")
{
    QTemporaryFile tmp(QDir::tempPath() + "/wgtest_XXXXXX.conf");
    if (!tmp.open()) {
        return nullptr;
    }
    QTextStream ts(&tmp);
    ts << "[Interface]\n"
          "PrivateKey = YAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\n"
          "Address = 10.0.0.2/32\n"
          "DNS = 10.255.255.1\n"
          "\n"
          "[Peer]\n"
          "PublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\n"
          "AllowedIPs = 0.0.0.0/0\n"
          "Endpoint = " << endpoint << "\n";
    ts.flush();
    const QString path = tmp.fileName();
    tmp.close();
    QSharedPointer<const customconfigs::ICustomConfig> config(customconfigs::WireguardCustomConfig::makeFromFile(path));
    if (config.isNull() || !config->isCorrect()) {
        return nullptr;
    }
    return QSharedPointer<locationsmodel::CustomConfigLocationInfo>::create(
        LocationID::createCustomConfigLocationId(config->filename()), config);
}

class FakeDnsResult : public wsnet::WSNetDnsRequestResult
{
public:
    explicit FakeDnsResult(std::vector<std::string> ips) : ips_(std::move(ips)) {}
    std::vector<std::string> ips() const override { return ips_; }
    std::uint32_t elapsedMs() const override { return 0; }
    std::shared_ptr<wsnet::WSNetRequestError> error() const override { return nullptr; }

private:
    std::vector<std::string> ips_;
};

// Records the lookups an imported profile asks for instead of sending them; the test answers.
class RecordedLookupsLocationInfo : public locationsmodel::CustomConfigLocationInfo
{
public:
    using CustomConfigLocationInfo::CustomConfigLocationInfo;

    struct Lookup : wsnet::WSNetCancelableCallback
    {
        QString hostname;
        QString encryptedServerUrl;  // empty: a direct lookup
        wsnet::WSNetDnsResolverCallback callback;
        bool isCanceled = false;
        void cancel() override { isCanceled = true; }
        // ips empty: the lookup failed. Delivered from the event loop, as in the app.
        void answer(const std::vector<std::string> &ips) const { callback(0, hostname.toStdString(), std::make_shared<FakeDnsResult>(ips)); }
    };
    QVector<std::shared_ptr<Lookup>> lookups;

    bool isEncryptedDnsFailingNow = false;
    bool isEncryptedDnsFailing() const override { return isEncryptedDnsFailingNow; }

    int directLookups() const
    {
        return static_cast<int>(std::count_if(lookups.begin(), lookups.end(), [](const auto &l) { return l->encryptedServerUrl.isEmpty(); }));
    }

    std::uint64_t configurationNumberNow = 0;

protected:
    std::uint64_t dnsConfigurationNumber() const override { return configurationNumberNow; }
    std::shared_ptr<wsnet::WSNetCancelableCallback> startLookup(const QString &hostname, const QString &encryptedServerUrl,
                                                                wsnet::WSNetDnsResolverCallback callback) override
    {
        auto lookup = std::make_shared<Lookup>();
        lookup->hostname = hostname;
        lookup->encryptedServerUrl = encryptedServerUrl;
        lookup->callback = callback;
        lookups << lookup;
        return lookup;
    }
};

inline QSharedPointer<RecordedLookupsLocationInfo> makeRecordedLookupsLocationInfo(const QString &body)
{
    auto config = loadOvpnConfig(body);
    return config ? QSharedPointer<RecordedLookupsLocationInfo>::create(LocationID::createCustomConfigLocationId(config->filename()), config)
                  : nullptr;
}

} // namespace customconfig_fixtures
