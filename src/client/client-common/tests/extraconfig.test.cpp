#include "extraconfig.test.h"

#include <QCoreApplication>
#include <QDir>
#include <QStandardPaths>

#include "utils/extraconfig.h"

void TestExtraConfig::initTestCase()
{
    // Never the installed app's file: ExtraConfig reads the location once, when it is first used.
    QStandardPaths::setTestModeEnabled(true);
    QCoreApplication::setOrganizationName("windscribe-tests");
    QCoreApplication::setApplicationName(QString("extraconfig-%1").arg(QCoreApplication::applicationPid()));
    const QString dir = QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation);
    QVERIFY2(dir.contains("qttest"), qPrintable(dir));
    QVERIFY(QDir().mkpath(dir));
}

void TestExtraConfig::cleanupTestCase()
{
    const QString dir = QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation);
    QVERIFY(dir.contains("qttest") && dir.contains(QString("extraconfig-%1").arg(QCoreApplication::applicationPid())));
    QDir(dir).removeRecursively();
}

void TestExtraConfig::testOpenVpnUdpOverSocks_data()
{
    QTest::addColumn<QString>("config");
    QTest::addColumn<bool>("isEnabled");
    // On by default (the owner's decision, 2026-12-27).
    QTest::newRow("no file") << QString() << true;
    QTest::newRow("other parameters") << QString("mssfix 1300\nws-no-pings\n") << true;
    // The flag that turned it on while it was off by default: a line left in the file changes nothing.
    QTest::newRow("old flag") << QString("ws-openvpn-udp-over-socks\n") << true;
    QTest::newRow("old flag, false") << QString("ws-openvpn-udp-over-socks=false\n") << true;
    // The opt-out, also beside the old flag, in either order.
    QTest::newRow("opt-out") << QString("ws-no-openvpn-udp-over-socks") << false;
    QTest::newRow("opt-out, capitals and spaces") << QString("  WS-No-OpenVPN-UDP-over-SOCKS \r\n") << false;
    QTest::newRow("opt-out after the old flag") << QString("ws-openvpn-udp-over-socks\nws-no-openvpn-udp-over-socks\n") << false;
    QTest::newRow("opt-out before the old flag") << QString("ws-no-openvpn-udp-over-socks\nws-openvpn-udp-over-socks\n") << false;
    QTest::newRow("opt-out as a comment") << QString("# ws-no-openvpn-udp-over-socks\n") << true;
}

void TestExtraConfig::testOpenVpnUdpOverSocks()
{
    QFETCH(QString, config);
    QFETCH(bool, isEnabled);
    ExtraConfig::instance().writeConfig(config, false);
#ifdef Q_OS_WIN
    QCOMPARE(ExtraConfig::instance().isOpenVpnUdpOverSocksEnabled(), isEnabled);
#else
    QVERIFY(!ExtraConfig::instance().isOpenVpnUdpOverSocksEnabled());  // Windows only
    Q_UNUSED(isEnabled);
#endif
    // Neither flag reaches OpenVPN (a comment does, and is one there too).
    const QStringList lines = ExtraConfig::instance().getExtraConfigForOpenVpn().split('\n');
    for (const QString &line : lines) {
        QVERIFY2(!line.trimmed().startsWith("ws-", Qt::CaseInsensitive), qPrintable(line));
    }
}

QTEST_MAIN(TestExtraConfig)
