#include "proxysettings.h"
#include "utils/log/categories.h"
#include "utils/networkingvalidation.h"
#include "utils/utils.h"
#include "utils/ws_assert.h"

const int typeIdProxySettings = qRegisterMetaType<types::ProxySettings>("types::ProxySettings");

namespace types {

ProxySettings::ProxySettings()
{
}

ProxySettings::ProxySettings(PROXY_OPTION option, const QString &address, uint port, const QString &password, const QString &username)
{
    option_ = option;
    address_ = address;
    port_ = port;
    password_ = password;
    username_ = username;
}

ProxySettings::ProxySettings(const QJsonObject &json) : option_(PROXY_OPTION_NONE), port_(0)
{
    if (json.contains(kJsonOptionProp) && json[kJsonOptionProp].isDouble()) {
        option_ = enumFromInt<PROXY_OPTION>(json[kJsonOptionProp].toInt());
    }

    if (json.contains(kJsonAddressProp) && json[kJsonAddressProp].isString()) {
        address_ = json[kJsonAddressProp].toString();
    }

    if (json.contains(kJsonPortProp) && json[kJsonPortProp].isDouble()) {
        port_ = static_cast<uint>(json[kJsonPortProp].toInt());
    }

    if (json.contains(kJsonUsernameProp) && json[kJsonUsernameProp].isString()) {
        username_ = json[kJsonUsernameProp].toString();
    }

    if (json.contains(kJsonPasswordProp) && json[kJsonPasswordProp].isString()) {
        password_ = Utils::fromBase64(json[kJsonPasswordProp].toString());
    }
}

#ifdef CLI_ONLY
std::optional<PROXY_OPTION> ProxySettings::proxyModeFromIni(const QString &text)
{
    const QString mode = text.trimmed().toLower();
    if (mode.isEmpty() || mode == "none")
        return PROXY_OPTION_NONE;
    if (mode == "auto-detect" || mode == "autodetect")
        return PROXY_OPTION_AUTODETECT;
    if (mode == "http")
        return PROXY_OPTION_HTTP;
    if (mode == "socks" || mode == "socks5")
        return PROXY_OPTION_SOCKS;
    return std::nullopt;
}

void ProxySettings::fromIni(const QSettings &settings)
{
    ProxySettings edited;
    const QString modeText = settings.value(kIniOptionProp).toString();
    const std::optional<PROXY_OPTION> mode = proxyModeFromIni(modeText);
    edited.address_ = settings.value(kIniAddressProp).toString();
    edited.port_ = settings.value(kIniPortProp, 0).toUInt();
    edited.username_ = settings.value(kIniUsernameProp).toString();
    edited.password_ = settings.value(kIniPasswordProp).toString();
    if (mode.has_value()) {
        edited.option_ = mode.value();
    } else {
        // A ProxyMode nobody knows still says a proxy is wanted: fail closed with a selected proxy whose
        // address is unusable (blocked), never "no proxy".
        qCWarning(LOG_BASIC) << "ProxySettings: unknown ProxyMode in the INI file:" << modeText;
        edited.option_ = PROXY_OPTION_HTTP;
        edited.address_.clear();
    }

    // An edit that selects a proxy with invalid settings never becomes a direct connection: a valid
    // proxy already in place stays; otherwise the invalid selection is kept, which blocks connections
    // and API requests until it is corrected (also on the first start, and when it was "none").
    if (edited.isProxyEnabled() && !edited.isValid()) {
        if (isProxyEnabled() && isValid()) {
            qCWarning(LOG_BASIC) << "ProxySettings: the proxy settings in the INI file are invalid; keeping the previous proxy";
            return;
        }
        qCWarning(LOG_BASIC) << "ProxySettings: the proxy settings in the INI file are invalid; connections stay blocked until they are corrected";
    }
    *this = edited;
}

void ProxySettings::toIni(QSettings &settings) const
{
    settings.setValue(kIniOptionProp, enumToString(option_));
    settings.setValue(kIniAddressProp, address_);
    settings.setValue(kIniPortProp, static_cast<int>(port_));
    settings.setValue(kIniUsernameProp, username_);
    settings.setValue(kIniPasswordProp, password_);
}
#endif

QJsonObject ProxySettings::toJson(bool isForDebugLog) const
{
    QJsonObject json;
    json[kJsonOptionProp] = static_cast<int>(option_);
    json[kJsonAddressProp] = address_;
    json[kJsonPortProp] = static_cast<int>(port_);
    if (isForDebugLog) {
        json["optionDesc"] = enumToString(option_);
    } else {
        json[kJsonUsernameProp] = username_;
        json[kJsonPasswordProp] = Utils::toBase64(password_);
    }
    return json;
}

PROXY_OPTION ProxySettings::option() const
{
    return option_;
}

void ProxySettings::setOption(PROXY_OPTION option)
{
    option_ = option;
}

QString ProxySettings::curlAddress() const
{
    if (isProxyEnabled() && !isValid())
        return kBlockedCurlAddress;
    // An IPv6 literal goes in brackets in a URL ("http://[::1]:2080").
    const QString host = address_.contains(':') ? "[" + address_ + "]" : address_;
    if (option_ == PROXY_OPTION_HTTP)
        return "http://" + host + ":" + QString::number(port_);
    else if (option_ == PROXY_OPTION_SOCKS)
        // socks5h: the proxy resolves the target name; curl must not look it up locally
        return "socks5h://" + host + ":" + QString::number(port_);
    else
        return "";
}

QString ProxySettings::address() const
{
    return address_;
}

void ProxySettings::setAddress(const QString &address)
{
    address_ = address;
}

uint ProxySettings::getPort() const
{
    return port_;
}

void ProxySettings::setPort(const uint &value)
{
    port_ = value;
}

QString ProxySettings::getUsername() const
{
    return username_;
}

void ProxySettings::setUsername(const QString &username)
{
    username_ = username;
}

QString ProxySettings::getPassword() const
{
    return password_;
}

void ProxySettings::setPassword(const QString &password)
{
    password_ = password;
}

QNetworkProxy ProxySettings::getNetworkProxy() const
{
    QNetworkProxy proxy;
    if (option_ == PROXY_OPTION_NONE)
    {
        proxy.setType(QNetworkProxy::NoProxy);
        proxy.setHostName(address_);
        proxy.setPort(port_);
        proxy.setUser(username_);
        proxy.setPassword(password_);
    }
    else if (option_ == PROXY_OPTION_AUTODETECT)
    {
        WS_ASSERT(false);
    }
    else if (option_ == PROXY_OPTION_HTTP)
    {
        proxy.setType(QNetworkProxy::HttpProxy);
        proxy.setHostName(address_);
        proxy.setPort(port_);
        proxy.setUser(username_);
        proxy.setPassword(password_);
    }
    else if (option_ == PROXY_OPTION_SOCKS)
    {
        proxy.setType(QNetworkProxy::Socks5Proxy);
        proxy.setHostName(address_);
        proxy.setPort(port_);
        proxy.setUser(username_);
        proxy.setPassword(password_);
    }
    else
    {
        WS_ASSERT(false);
    }
    return proxy;
}

bool ProxySettings::isProxyEnabled() const
{
    return (option_ == PROXY_OPTION_HTTP || option_ == PROXY_OPTION_SOCKS);
}

ProxySettings::Validity ProxySettings::validity() const
{
    if (!isProxyEnabled())
        return Validity::kValid;
    if (!NetworkingValidation::isIp(address_))
        return Validity::kInvalidAddress;
    if (!NetworkingValidation::isValidPort(static_cast<int>(port_)))
        return Validity::kInvalidPort;
    constexpr int kMaxCredentialLen = 255;
    if (username_.contains(QChar(0)) || password_.contains(QChar(0)))
        return Validity::kInvalidCredentials;
    // SOCKS5 (RFC 1929, and OpenVPN) carries each in at most 255 bytes, sent as UTF-8. HTTP keeps
    // upstream's limit of 255 characters.
    const auto length = [this](const QString &s) {
        return option_ == PROXY_OPTION_SOCKS ? static_cast<int>(s.toUtf8().size()) : static_cast<int>(s.size());
    };
    if (length(username_) > kMaxCredentialLen || length(password_) > kMaxCredentialLen)
        return Validity::kInvalidCredentials;
    return Validity::kValid;
}

void ProxySettings::validate()
{
    option_ = enumFromInt<PROXY_OPTION>(static_cast<int>(option_));
    if (option_ == PROXY_OPTION_AUTODETECT) {
        qCWarning(LOG_BASIC) << "ProxySettings: unsupported proxy option, resetting";
        option_ = PROXY_OPTION_NONE;
    }

    if (!isProxyEnabled()) {
        address_.clear();
        port_ = 0;
        username_.clear();
        password_.clear();
        return;
    }

    // An invalid selected proxy is kept, never turned into "no proxy": a direct connection is exactly
    // what a user who selected a proxy does not want. Connections and API requests are blocked with
    // a clear error until the settings are corrected.
    switch (validity()) {
    case Validity::kValid:
        break;
    case Validity::kInvalidAddress:
        qCWarning(LOG_BASIC) << "ProxySettings: invalid address; the proxy stays selected and blocks connections until corrected";
        break;
    case Validity::kInvalidPort:
        qCWarning(LOG_BASIC) << "ProxySettings: invalid port; the proxy stays selected and blocks connections until corrected";
        break;
    case Validity::kInvalidCredentials:
        qCWarning(LOG_BASIC) << "ProxySettings: credentials out of bounds; the proxy stays selected and blocks connections until corrected";
        break;
    }
}

QDataStream& operator <<(QDataStream &stream, const ProxySettings &o)
{
    stream << o.versionForSerialization_;
    stream << o.option_ << o.address_ << o.port_ << o.username_ << o.password_;
    return stream;
}

QDataStream& operator >>(QDataStream &stream, ProxySettings &o)
{
    quint32 version;
    stream >> version;
    if (version > o.versionForSerialization_)
    {
        stream.setStatus(QDataStream::ReadCorruptData);
        return stream;
    }
    stream >> o.option_ >> o.address_ >> o.port_ >> o.username_ >> o.password_;
    return stream;
}

} //namespace types
