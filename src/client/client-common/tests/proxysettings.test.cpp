#include "proxysettings.test.h"

#include <QJsonObject>
#include <QSettings>
#include <QTemporaryDir>
#include <QtTest>

#include "types/proxysettings.h"

namespace {

types::ProxySettings make(PROXY_OPTION option, const QString &address, uint port, const QString &username = QString(),
                          const QString &password = QString())
{
    return types::ProxySettings(option, address, port, password, username);
}

void verifyKeptAndBlocked(const types::ProxySettings &ps, PROXY_OPTION option, types::ProxySettings::Validity validity)
{
    QCOMPARE(ps.option(), option);
    QVERIFY(ps.isProxyEnabled());
    QVERIFY(!ps.isValid());
    QCOMPARE(ps.validity(), validity);
    // wsnet refuses this address: API requests are blocked, never sent direct
    QCOMPARE(ps.curlAddress(), types::ProxySettings::kBlockedCurlAddress);
}

} // namespace

void TestProxySettings::testValidHttpKept()
{
    types::ProxySettings ps = make(PROXY_OPTION_HTTP, "127.0.0.1", 2080, "user", "pass");
    ps.validate();
    QCOMPARE(ps.option(), PROXY_OPTION_HTTP);
    QCOMPARE(ps.address(), QString("127.0.0.1"));
    QCOMPARE(ps.getPort(), 2080u);
    QCOMPARE(ps.getUsername(), QString("user"));
    QCOMPARE(ps.getPassword(), QString("pass"));
    QVERIFY(ps.isValid());
    QCOMPARE(ps.curlAddress(), QString("http://127.0.0.1:2080"));
}

void TestProxySettings::testValidSocksKeptAndResolvesRemotely()
{
    types::ProxySettings ps = make(PROXY_OPTION_SOCKS, "127.0.0.1", 2080, "user", "pass");
    ps.validate();
    QCOMPARE(ps.option(), PROXY_OPTION_SOCKS);
    QCOMPARE(ps.address(), QString("127.0.0.1"));
    QCOMPARE(ps.getPort(), 2080u);
    QCOMPARE(ps.getUsername(), QString("user"));
    QCOMPARE(ps.getPassword(), QString("pass"));
    QVERIFY(ps.isValid());
    QVERIFY(ps.isProxyEnabled());
    // the proxy resolves host names (socks5h), not local DNS
    QCOMPARE(ps.curlAddress(), QString("socks5h://127.0.0.1:2080"));
}

void TestProxySettings::testInvalidAddressKeptAndBlocked_data()
{
    QTest::addColumn<int>("option");
    QTest::addColumn<QString>("address");
    for (PROXY_OPTION option : {PROXY_OPTION_HTTP, PROXY_OPTION_SOCKS}) {
        const QByteArray tag = option == PROXY_OPTION_HTTP ? "http " : "socks ";
        QTest::newRow(tag + "shell") << int(option) << QString("abc;rm -rf");
        QTest::newRow(tag + "domain") << int(option) << QString("proxy.example.com");
        QTest::newRow(tag + "empty") << int(option) << QString();
    }
}

void TestProxySettings::testInvalidAddressKeptAndBlocked()
{
    QFETCH(int, option);
    QFETCH(QString, address);
    types::ProxySettings ps = make(static_cast<PROXY_OPTION>(option), address, 8080, "user", "pass");
    ps.validate();
    verifyKeptAndBlocked(ps, static_cast<PROXY_OPTION>(option), types::ProxySettings::Validity::kInvalidAddress);
    QCOMPARE(ps.address(), address);
    QCOMPARE(ps.getPort(), 8080u);
    QCOMPARE(ps.getUsername(), QString("user"));
}

void TestProxySettings::testInvalidPortKeptAndBlocked()
{
    for (PROXY_OPTION option : {PROXY_OPTION_HTTP, PROXY_OPTION_SOCKS}) {
        for (uint port : {0u, 65536u}) {
            types::ProxySettings ps = make(option, "1.2.3.4", port);
            ps.validate();
            verifyKeptAndBlocked(ps, option, types::ProxySettings::Validity::kInvalidPort);
            QCOMPARE(ps.address(), QString("1.2.3.4"));
            QCOMPARE(ps.getPort(), port);
        }
    }
}

void TestProxySettings::testCredentialOverflowKeptAndBlocked()
{
    for (PROXY_OPTION option : {PROXY_OPTION_HTTP, PROXY_OPTION_SOCKS}) {
        types::ProxySettings ps = make(option, "1.2.3.4", 8080, "user", QString(300, 'x'));
        ps.validate();
        verifyKeptAndBlocked(ps, option, types::ProxySettings::Validity::kInvalidCredentials);
        QCOMPARE(ps.getPassword(), QString(300, 'x'));

        types::ProxySettings longUser = make(option, "1.2.3.4", 8080, QString(256, 'u'), "pw");
        longUser.validate();
        verifyKeptAndBlocked(longUser, option, types::ProxySettings::Validity::kInvalidCredentials);

        // 255 is the limit (RFC 1929 lengths are one byte)
        types::ProxySettings atLimit = make(option, "1.2.3.4", 8080, QString(255, 'u'), QString(255, 'p'));
        atLimit.validate();
        QVERIFY(atLimit.isValid());
    }
}

void TestProxySettings::testCredentialNulKeptAndBlocked()
{
    types::ProxySettings ps = make(PROXY_OPTION_SOCKS, "1.2.3.4", 8080, QString("us") + QChar(0) + "er", "pw");
    ps.validate();
    verifyKeptAndBlocked(ps, PROXY_OPTION_SOCKS, types::ProxySettings::Validity::kInvalidCredentials);
}

void TestProxySettings::testOutOfRangeOptionReset()
{
    types::ProxySettings ps;
    // NOLINTNEXTLINE(clang-analyzer-optin.core.EnumCastOutOfRange)
    ps.setOption(static_cast<PROXY_OPTION>(999));
    ps.setAddress("proxy.example.com");
    ps.setPort(8080);
    ps.validate();
    QCOMPARE(ps.option(), PROXY_OPTION_NONE);
    QVERIFY(ps.address().isEmpty());
    QCOMPARE(ps.getPort(), 0u);
}

void TestProxySettings::testAutodetectReset()
{
    types::ProxySettings ps = make(PROXY_OPTION_AUTODETECT, "1.2.3.4", 8080, "user", "pass");
    ps.validate();
    QCOMPARE(ps.option(), PROXY_OPTION_NONE);
    QVERIFY(ps.address().isEmpty());
    QCOMPARE(ps.getPort(), 0u);
    QVERIFY(ps.getUsername().isEmpty());
    QVERIFY(ps.getPassword().isEmpty());
}

void TestProxySettings::testClearedWhenOptionNone()
{
    types::ProxySettings ps = make(PROXY_OPTION_NONE, "proxy.example.com", 8080, "user", "pass");
    ps.validate();
    QCOMPARE(ps.option(), PROXY_OPTION_NONE);
    QVERIFY(ps.address().isEmpty());
    QCOMPARE(ps.getPort(), 0u);
    QVERIFY(ps.getUsername().isEmpty());
    QVERIFY(ps.getPassword().isEmpty());
}

void TestProxySettings::testDisabledProxyIsValid()
{
    types::ProxySettings ps;
    QVERIFY(ps.isValid());
    QVERIFY(!ps.isProxyEnabled());
    QVERIFY(ps.curlAddress().isEmpty());
}

void TestProxySettings::testJsonRoundTripKeepsInvalidSocks()
{
    // settings saved while invalid load back invalid (and blocked), not as "no proxy"
    const types::ProxySettings saved = make(PROXY_OPTION_SOCKS, "not-an-ip", 2080, "user", "pass");
    types::ProxySettings loaded(saved.toJson(false));
    loaded.validate();
    verifyKeptAndBlocked(loaded, PROXY_OPTION_SOCKS, types::ProxySettings::Validity::kInvalidAddress);
    QCOMPARE(loaded.address(), QString("not-an-ip"));
    QCOMPARE(loaded.getPassword(), QString("pass"));
}

#ifdef CLI_ONLY
namespace {
void writeProxyIni(QSettings &ini, const QString &mode, const QString &address, int port)
{
    ini.setValue("ProxyMode", mode);
    ini.setValue("ProxyAddress", address);
    ini.setValue("ProxyPort", port);
    ini.setValue("ProxyUsername", "");
    ini.setValue("ProxyPassword", "");
}
} // namespace

void TestProxySettings::testIniValidEditApplied()
{
    QTemporaryDir dir;
    QSettings ini(dir.filePath("cli.conf"), QSettings::IniFormat);
    writeProxyIni(ini, "SOCKS", "127.0.0.1", 2080);
    types::ProxySettings ps = make(PROXY_OPTION_HTTP, "10.0.0.1", 3128);
    ps.fromIni(ini);
    QCOMPARE(ps.option(), PROXY_OPTION_SOCKS);
    QCOMPARE(ps.address(), QString("127.0.0.1"));
    QCOMPARE(ps.getPort(), 2080u);
}

void TestProxySettings::testIniInvalidEditKeepsPrevious()
{
    QTemporaryDir dir;
    QSettings ini(dir.filePath("cli.conf"), QSettings::IniFormat);
    const types::ProxySettings previous = make(PROXY_OPTION_HTTP, "10.0.0.1", 3128);

    writeProxyIni(ini, "SOCKS", "proxy.example.com", 2080);
    types::ProxySettings badAddress = previous;
    badAddress.fromIni(ini);
    QVERIFY(badAddress == previous);

    writeProxyIni(ini, "HTTP", "127.0.0.1", 70000);
    types::ProxySettings badPort = previous;
    badPort.fromIni(ini);
    QVERIFY(badPort == previous);
}

void TestProxySettings::testIniRoundTrip()
{
    QTemporaryDir dir;
    QSettings ini(dir.filePath("cli.conf"), QSettings::IniFormat);
    const types::ProxySettings saved = make(PROXY_OPTION_SOCKS, "127.0.0.1", 2080, "user", "pass");
    saved.toIni(ini);
    types::ProxySettings loaded;
    loaded.fromIni(ini);
    QVERIFY(loaded == saved);
}
#endif

QTEST_MAIN(TestProxySettings)
