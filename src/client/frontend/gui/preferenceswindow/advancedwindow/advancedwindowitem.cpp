#include "advancedwindowitem.h"

#include <QPainter>
#include <QGraphicsScene>
#include <QGraphicsView>
#include "generalmessagecontroller.h"
#include "languagecontroller.h"
#include "graphicresources/imageresourcessvg.h"
#include "preferenceswindow/preferencegroup.h"
#include "utils/dns_utils/encrypteddns.h"

extern QWidget *g_mainWindow;

namespace PreferencesWindow {

AdvancedWindowItem::AdvancedWindowItem(ScalableGraphicsObject *parent, Preferences *preferences, PreferencesHelper *preferencesHelper)
  : CommonGraphics::BasePage(parent), preferences_(preferences), preferencesHelper_(preferencesHelper),
    currentScreen_(ADVANCED_SCREEN_HOME)
{
    setFlag(QGraphicsItem::ItemIsFocusable);
    setSpacerHeight(PREFERENCES_MARGIN_Y);

    connect(preferences, &Preferences::dnsPolicyChanged, this, &AdvancedWindowItem::onDnsPolicyPreferencesChanged);
    connect(preferences, &Preferences::customEncryptedDnsChanged, this, &AdvancedWindowItem::onCustomEncryptedDnsPreferencesChanged);
#ifdef Q_OS_LINUX
    connect(preferences, &Preferences::dnsManagerChanged, this, &AdvancedWindowItem::onDnsManagerPreferencesChanged);
#endif
    connect(preferences, &Preferences::keepAliveChanged, this, &AdvancedWindowItem::onKeepAlivePreferencesChanged);

    advParametersGroup_ = new PreferenceGroup(this);
    advParametersItem_ = new LinkItem(advParametersGroup_, LinkItem::LinkType::SUBPAGE_LINK);
    connect(advParametersItem_, &LinkItem::clicked, this, &AdvancedWindowItem::advParametersClick);
    advParametersGroup_->addItem(advParametersItem_);
    addItem(advParametersGroup_);

    keepAliveGroup_ = new PreferenceGroup(this);
    cbKeepAlive_ = new ToggleItem(keepAliveGroup_);
    cbKeepAlive_->setIcon(ImageResourcesSvg::instance().getIndependentPixmap("preferences/KEEPALIVE"));
    cbKeepAlive_->setState(preferences->keepAlive());
    connect(cbKeepAlive_, &ToggleItem::stateChanged, this, &AdvancedWindowItem::onKeepAliveStateChanged);
    keepAliveGroup_->addItem(cbKeepAlive_);
    addItem(keepAliveGroup_);

    internalDnsGroup_ = new PreferenceGroup(this);
    comboBoxAppInternalDns_ = new ComboBoxItem(internalDnsGroup_);
    comboBoxAppInternalDns_->setIcon(ImageResourcesSvg::instance().getIndependentPixmap("preferences/INTERNAL_DNS"));
    connect(comboBoxAppInternalDns_, &ComboBoxItem::currentItemChanged, this, &AdvancedWindowItem::onAppInternalDnsItemChanged);
    internalDnsGroup_->addItem(comboBoxAppInternalDns_);
    editBoxCustomDnsUrl_ = new VerticalEditBoxItem(internalDnsGroup_);
    editBoxCustomDnsUrl_->setText(preferences->customEncryptedDnsUrl());
    connect(editBoxCustomDnsUrl_, &VerticalEditBoxItem::textChanged, this, &AdvancedWindowItem::onCustomEncryptedDnsUrlChangedByUser);
    internalDnsGroup_->addItem(editBoxCustomDnsUrl_);
    editBoxCustomDnsIp_ = new VerticalEditBoxItem(internalDnsGroup_);
    editBoxCustomDnsIp_->setText(preferences->customEncryptedDnsIp());
    connect(editBoxCustomDnsIp_, &VerticalEditBoxItem::textChanged, this, &AdvancedWindowItem::onCustomEncryptedDnsIpChangedByUser);
    internalDnsGroup_->addItem(editBoxCustomDnsIp_);
    if (preferences->dnsPolicy() != DNS_TYPE_CUSTOM_ENCRYPTED) {
        internalDnsGroup_->hideItems(internalDnsGroup_->indexOf(editBoxCustomDnsUrl_), internalDnsGroup_->indexOf(editBoxCustomDnsIp_),
                                     PreferenceGroup::FLAG_NO_ANIMATION);
    }
    addItem(internalDnsGroup_);

#ifdef Q_OS_LINUX
    dnsManagerGroup_ = new PreferenceGroup(this);
    comboBoxDnsManager_ = new ComboBoxItem(dnsManagerGroup_);
    comboBoxDnsManager_->setIcon(ImageResourcesSvg::instance().getIndependentPixmap("preferences/DNS_MANAGER"));
    connect(comboBoxDnsManager_, &ComboBoxItem::currentItemChanged, this, &AdvancedWindowItem::onDnsManagerItemChanged);
    dnsManagerGroup_->addItem(comboBoxDnsManager_);
    addItem(dnsManagerGroup_);
#endif

    appPreferencesGroup_ = new PreferenceGroup(this);
    appPreferencesItem_ = new LinkItem(appPreferencesGroup_, LinkItem::LinkType::TEXT_ONLY);
    appPreferencesItem_->setIcon(ImageResourcesSvg::instance().getIndependentPixmap("preferences/APP_PREFERENCES"));
    appPreferencesGroup_->addItem(appPreferencesItem_);

    exportSettingsItem_ = new LinkItem(appPreferencesGroup_, LinkItem::LinkType::SUBPAGE_LINK);
    connect(exportSettingsItem_, &LinkItem::clicked, this, &AdvancedWindowItem::exportSettingsClick);
    appPreferencesGroup_->addItem(exportSettingsItem_);

    importSettingsItem_ = new LinkItem(appPreferencesGroup_, LinkItem::LinkType::SUBPAGE_LINK);
    connect(importSettingsItem_, &LinkItem::clicked, this, &AdvancedWindowItem::importSettingsClick);
    appPreferencesGroup_->addItem(importSettingsItem_);

    addItem(appPreferencesGroup_);

    connect(&LanguageController::instance(), &LanguageController::languageChanged, this, &AdvancedWindowItem::onLanguageChanged);
    onLanguageChanged();
}

QString AdvancedWindowItem::caption() const
{
    return tr("Advanced Options");
}

ADVANCED_SCREEN AdvancedWindowItem::getScreen()
{
    return currentScreen_;
}

void AdvancedWindowItem::setScreen(ADVANCED_SCREEN screen)
{
    currentScreen_ = screen;
}

void AdvancedWindowItem::updateScaling()
{
    CommonGraphics::BasePage::updateScaling();
}

void AdvancedWindowItem::onKeepAliveStateChanged(bool isChecked)
{
    preferences_->setKeepAlive(isChecked);
}

void AdvancedWindowItem::onAppInternalDnsItemChanged(QVariant dns)
{
    preferences_->setDnsPolicy((DNS_POLICY_TYPE)dns.toInt());
    updateInternalDnsGroup();
}

void AdvancedWindowItem::onCustomEncryptedDnsUrlChangedByUser(const QString &text)
{
    const QString url = text.trimmed();
    if (url.isEmpty() || encrypted_dns::isValidCustomUrl(url)) {
        preferences_->setCustomEncryptedDns(url, preferences_->customEncryptedDnsIp());
    } else {
        GeneralMessageController::instance().showMessage(
            "WARNING_WHITE",
            tr("Invalid server address"),
            tr("Please enter the DNS service's address as https://name/path, for example https://dns.example.com/dns-query."),
            GeneralMessageController::tr(GeneralMessageController::kOk),
            "",
            "",
            std::function<void(bool b)>(nullptr),
            std::function<void(bool b)>(nullptr),
            std::function<void(bool b)>(nullptr),
            GeneralMessage::kFromPreferences);
    }
    editBoxCustomDnsUrl_->setText(preferences_->customEncryptedDnsUrl());  // what is stored
}

void AdvancedWindowItem::onCustomEncryptedDnsIpChangedByUser(const QString &text)
{
    const QString ip = text.trimmed();
    if (ip.isEmpty() || encrypted_dns::isValidCustomIp(ip)) {
        preferences_->setCustomEncryptedDns(preferences_->customEncryptedDnsUrl(), ip);
    } else {
        GeneralMessageController::instance().showMessage(
            "WARNING_WHITE",
            tr("Invalid server IP"),
            tr("Please enter the IPv4 address of the DNS service's server. Windscribe asks for it because looking up the server's name would need plain DNS."),
            GeneralMessageController::tr(GeneralMessageController::kOk),
            "",
            "",
            std::function<void(bool b)>(nullptr),
            std::function<void(bool b)>(nullptr),
            std::function<void(bool b)>(nullptr),
            GeneralMessage::kFromPreferences);
    }
    editBoxCustomDnsIp_->setText(preferences_->customEncryptedDnsIp());  // what is stored
}

#ifdef Q_OS_LINUX
void AdvancedWindowItem::onDnsManagerItemChanged(QVariant dns)
{
    preferences_->setDnsManager((DNS_MANAGER_TYPE)dns.toInt());
}
#endif

void AdvancedWindowItem::onKeepAlivePreferencesChanged(bool b)
{
    cbKeepAlive_->setState(b);
}

void AdvancedWindowItem::onDnsPolicyPreferencesChanged(DNS_POLICY_TYPE d)
{
    comboBoxAppInternalDns_->setCurrentItem((int)d);
    updateInternalDnsGroup();
}

void AdvancedWindowItem::onCustomEncryptedDnsPreferencesChanged()
{
    editBoxCustomDnsUrl_->setText(preferences_->customEncryptedDnsUrl());
    editBoxCustomDnsIp_->setText(preferences_->customEncryptedDnsIp());
    updateInternalDnsGroup();
}

void AdvancedWindowItem::updateInternalDnsGroup()
{
    const int first = internalDnsGroup_->indexOf(editBoxCustomDnsUrl_);
    const int last = internalDnsGroup_->indexOf(editBoxCustomDnsIp_);
    if (preferences_->dnsPolicy() == DNS_TYPE_CUSTOM_ENCRYPTED) {
        internalDnsGroup_->showItems(first, last);
    } else {
        internalDnsGroup_->hideItems(first, last);
    }
    comboBoxAppInternalDns_->setDescription(internalDnsDescription());
}

QString AdvancedWindowItem::internalDnsDescription() const
{
    const DNS_POLICY_TYPE policy = preferences_->dnsPolicy();
    const QString url = preferences_->customEncryptedDnsUrl();
    const QString ip = preferences_->customEncryptedDnsIp();
    const encrypted_dns::Server server = encrypted_dns::forSetting(policy, url, ip);
    const encrypted_dns::Server proxied = encrypted_dns::forProxiedLookups(policy, url, ip);

    QString text = tr("Windscribe uses this setting for its own lookups outside the VPN.");
    if (!encrypted_dns::isEncrypted(policy)) {
        text += " " + tr("Plain DNS can expose hostnames to your network, including during reconnects.");
        if (policy == DNS_TYPE_OS_DEFAULT) {
            text += " " + tr("OS Default uses your system's DNS servers.");
        }
    } else if (server.url.isEmpty()) {
        text += " " + tr("Enter the server's https address and its IP address. Until then these lookups fail; plain DNS is not used instead.");
    } else {
        text += " " + tr("They go encrypted to %1 (%2). If it is blocked or does not answer, they fail with an error and plain DNS is not used"
                         " instead: choose another option here.").arg(server.name, server.ips.join(", "));
    }
    text += "\n" + tr("When a proxy is active before login, the proxy handles API hostnames.");
    if (!proxied.url.isEmpty()) {
        text += " " + tr("A custom config's server name that OpenVPN UDP needs is looked up through the proxy, always encrypted, by %1.").arg(proxied.name);
    }
    return text;
}

#ifdef Q_OS_LINUX
void AdvancedWindowItem::onDnsManagerPreferencesChanged(DNS_MANAGER_TYPE d)
{
    comboBoxDnsManager_->setCurrentItem((int)d);
}
#endif

void AdvancedWindowItem::onLanguageChanged()
{
    advParametersItem_->setDescription(tr("Make advanced tweaks to the way the app functions."));
    advParametersItem_->setTitle(tr("Advanced Parameters"));
    cbKeepAlive_->setDescription(tr("Prevents connections from dying (by time-out) by periodically pinging the server."));
    cbKeepAlive_->setCaption(tr("Client-Side Keepalive"));
    comboBoxAppInternalDns_->setDescription(internalDnsDescription());
    comboBoxAppInternalDns_->setLabelCaption(tr("App Internal DNS"));
    comboBoxAppInternalDns_->setItems(enumToList<DNS_POLICY_TYPE>(), preferences_->dnsPolicy());
    editBoxCustomDnsUrl_->setCaption(tr("Server Address"));
    editBoxCustomDnsUrl_->setPrompt("https://dns.example.com/dns-query");
    editBoxCustomDnsIp_->setCaption(tr("Server IP"));
    editBoxCustomDnsIp_->setPrompt("192.0.2.1");

#ifdef Q_OS_LINUX
    comboBoxDnsManager_->setDescription(tr("Select the DNS system service Windscribe enforces. Experienced users only."));
    comboBoxDnsManager_->setLabelCaption(tr("DNS Manager"));
    comboBoxDnsManager_->setItems(enumToList<DNS_MANAGER_TYPE>(), preferences_->dnsManager());
#endif

    appPreferencesItem_->setTitle(tr("App Preferences"));
    exportSettingsItem_->setTitle(tr("Export"));
    importSettingsItem_->setTitle(tr("Import"));
}

void AdvancedWindowItem::hideOpenPopups()
{
    CommonGraphics::BasePage::hideOpenPopups();
}

void AdvancedWindowItem::setPreferencesImportCompleted()
{
    importSettingsItem_->setLinkIcon(ImageResourcesSvg::instance().getIndependentPixmap("CHECKMARK"));

    // Revert to old icon after 5 seconds
    QTimer::singleShot(5000, [this](){
        importSettingsItem_->setLinkIcon(nullptr);
    });
}

} // namespace PreferencesWindow
