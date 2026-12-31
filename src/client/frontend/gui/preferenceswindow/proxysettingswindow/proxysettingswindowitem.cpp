#include "proxysettingswindowitem.h"

#include <QPainter>
#include "languagecontroller.h"
#include "utils/hardcodedsettings.h"

namespace PreferencesWindow {

ProxySettingsWindowItem::ProxySettingsWindowItem(ScalableGraphicsObject *parent, Preferences *preferences) : CommonGraphics::BasePage(parent),
    preferences_(preferences)
{
    setFlag(QGraphicsItem::ItemIsFocusable);
    setSpacerHeight(PREFERENCES_MARGIN_Y);

    connect(preferences, &Preferences::proxySettingsChanged, this, &ProxySettingsWindowItem::onProxySettingsPreferencesChanged);

    desc_ = new PreferenceGroup(this,
                                "",
                                QString("https://%1/features/proxy-settings").arg(HardcodedSettings::instance().windscribeServerUrl()));
    addItem(desc_);

    proxySettingsGroup_ = new ProxySettingsGroup(this);
    proxySettingsGroup_->setProxySettings(preferences->proxySettings());
    connect(proxySettingsGroup_, &ProxySettingsGroup::proxySettingsChanged, this, &ProxySettingsWindowItem::onProxySettingsChanged);
    addItem(proxySettingsGroup_);

    connect(&LanguageController::instance(), &LanguageController::languageChanged, this, &ProxySettingsWindowItem::onLanguageChanged);
    onLanguageChanged();
}

QString ProxySettingsWindowItem::caption() const
{
    return tr("Proxy Settings");
}

void ProxySettingsWindowItem::onProxySettingsPreferencesChanged(const types::ProxySettings &ps)
{
    proxySettingsGroup_->setProxySettings(ps);
}

void ProxySettingsWindowItem::onProxySettingsChanged(const types::ProxySettings &ps)
{
    preferences_->setProxySettings(ps);
}

void ProxySettingsWindowItem::onLanguageChanged()
{
    desc_->setDescription(
        tr("Windscribe uses this proxy to log in, for its other requests before the VPN connects, and for the OpenVPN connection itself. "
           "An HTTP proxy works with OpenVPN over TCP. A SOCKS5 proxy works with OpenVPN over TCP and, if the proxy can relay it, over UDP."));
}

} // namespace PreferencesWindow
