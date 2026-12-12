#pragma once

#include <optional>
#include <QJsonObject>
#include <QNetworkProxy>
#include <QSettings>
#include <QString>
#include "enums.h"

namespace types {

class ProxySettings
{
public:
    ProxySettings();
    ProxySettings(PROXY_OPTION option, const QString &address, uint port, const QString &password, const QString &username);
    ProxySettings(const QJsonObject &json);

    PROXY_OPTION option() const;
    void setOption(PROXY_OPTION option);

    // address example: http://1.2.3.4:8083 or socks5h://1.2.3.4:1080 (SOCKS: the proxy resolves names),
    // details: https://curl.se/libcurl/c/CURLOPT_PROXY.html. Empty without a proxy;
    // kBlockedCurlAddress for an enabled proxy whose settings are invalid.
    QString curlAddress() const;

    QString address() const;
    void setAddress(const QString &address);

    uint getPort() const;
    void setPort(const uint &value);

    QString getUsername() const;
    void setUsername(const QString &username);

    QString getPassword() const;
    void setPassword(const QString &password);

    QNetworkProxy getNetworkProxy() const;
    // HTTP or SOCKS is selected. An enabled proxy whose settings are invalid stays enabled: it is
    // never treated as "no proxy" (no direct connection), it blocks connections and API requests.
    bool isProxyEnabled() const;

    // Whether an enabled proxy can be used: an IP address, a port 1-65535 and credentials without NUL of
    // at most 255 characters (HTTP) or 255 UTF-8 bytes (SOCKS5). A disabled proxy is always valid.
    enum class Validity { kValid, kInvalidAddress, kInvalidPort, kInvalidCredentials };
    Validity validity() const;
    bool isValid() const { return validity() == Validity::kValid; }
    // What wsnet gets for an enabled proxy whose settings are invalid: refused, never sent direct.
    static inline const QString kBlockedCurlAddress = "blocked:invalid-proxy-settings";

    bool operator==(const ProxySettings &other) const {
        return option_ == other.option_ && address_ == other.address_ && port_ == other.port_
               && username_ == other.username_ && password_ == other.password_;
    }

    bool operator!=(const ProxySettings &other) const {
        return !(*this == other);
    }

#ifdef CLI_ONLY
    // ProxyMode accepts None, Auto-detect, HTTP, SOCKS and SOCKS5 (any case); empty or missing = None.
    static std::optional<PROXY_OPTION> proxyModeFromIni(const QString &text);
    void fromIni(const QSettings &settings);
    void toIni(QSettings &settings) const;
#endif
    QJsonObject toJson(bool isForDebugLog) const;

    // Resets auto-detect and unknown options to none and clears the fields of a disabled proxy. An
    // enabled proxy (HTTP/SOCKS) keeps its settings even when they are invalid (see isValid()).
    void validate();

    friend QDataStream& operator <<(QDataStream &stream, const ProxySettings &o);
    friend QDataStream& operator >>(QDataStream &stream, ProxySettings &o);

private:
    PROXY_OPTION option_ = PROXY_OPTION_NONE;
    QString address_;
    uint port_ = 0;
    QString username_;
    QString password_;

    static const inline QString kIniOptionProp = "ProxyMode";
    static const inline QString kIniAddressProp = "ProxyAddress";
    static const inline QString kIniPortProp = "ProxyPort";
    static const inline QString kIniUsernameProp = "ProxyUsername";
    static const inline QString kIniPasswordProp = "ProxyPassword";

    static const inline QString kJsonOptionProp = "option";
    static const inline QString kJsonAddressProp = "address";
    static const inline QString kJsonPortProp = "port";
    static const inline QString kJsonUsernameProp = "username";
    static const inline QString kJsonPasswordProp = "password";

    static constexpr quint32 versionForSerialization_ = 1;  // should increment the version if the data format is changed
};

} //namespace types
