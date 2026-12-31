#include <QLocalServer>
#include <QLocalSocket>
#include <QMutex>
#include <QSemaphore>
#include <QSignalSpy>
#include <QTcpServer>
#include <QTemporaryDir>
#include <QtTest>

#include "openvpnconnection.test.h"

#include <algorithm>
#include <memory>
#include <optional>
#include <thread>

#include "api_responses/servercredentials.h"
#include "engine/connectionmanager/attemptstrategy/manualconnectionattemptstrategy.h"
#include "engine/connectionmanager/connectionmanager.h"
#include "engine/connectionmanager/connectors/openvpn/makeovpnfile.h"
#include "engine/connectionmanager/connectors/openvpn/openvpnconnection.h"
#include "engine/connectionmanager/connectors/openvpn/proxycredentialprompt.h"
#include "engine/customconfigs/ovpnroutingpolicy.h"
#include "engine/dns/dnsconfigurator.h"
#include "engine/firewall/firewallpolicy.h"
#include "engine/locationsmodel/mutablelocationinfo.h"
#include "extraconfig_mock.h"
#include "fakes.h"
#include "types/enums.h"
#include "utils/dns_utils/dnsserversconfiguration.h"
#include "utils/log/logger.h"

namespace {

api_responses::ServerCredentials makeCredentials(const QString &username, const QString &password)
{
    const QString json = QString("{\"data\":{\"username\":\"%1\",\"password\":\"%2\"}}")
                             .arg(QString(username.toUtf8().toBase64()), QString(password.toUtf8().toBase64()));
    return api_responses::ServerCredentials(json.toStdString());
}

OpenVpnSessionParams makeSessionParams()
{
    OpenVpnSessionParams params;
    params.ovpnConfig = "dev tun";
    params.serverCredentials = makeCredentials("session-user", "session-pass");
    return params;
}

CurrentConnectionDescr makeUdpDescr()
{
    CurrentConnectionDescr d;
    d.connectionNodeType = CONNECTION_NODE_DEFAULT;
    d.protocol = types::Protocol::OPENVPN_UDP;
    d.ip = "10.1.2.3";
    d.hostname = "ovpn.example.com";
    d.port = 443;
    d.verifyX509name = "x509.example.com";
    return d;
}

} // namespace

void TestOpenVPNConnection::initTestCase()
{
    QCoreApplication::setOrganizationName("WindscribeTest");
    QCoreApplication::setApplicationName("openvpnconnection.test");
    qRegisterMetaType<ConnectError>("ConnectError");
}

void TestOpenVPNConnection::init()
{
    helper_ = new Helper(std::unique_ptr<IHelperBackend>(new FakeHelperBackend()),
                         log_utils::Logger::instance().getSpdLogger("basic"));
    ExtraConfigMock::reset();
}

void TestOpenVPNConnection::cleanup()
{
    delete helper_;
    helper_ = nullptr;
}

AttemptEnvironment TestOpenVPNConnection::makeEnv()
{
    AttemptEnvironment env;
    env.packetSize.isAutomatic = true;
    env.defaultAdapterInfo.setAdapterName("fake0");
    env.defaultAdapterInfo.addGatewayIp(types::IpAddress("192.168.1.1"));
    env.primaryDnsServer = "10.255.255.2";
    return env;
}

void TestOpenVPNConnection::testPrepareUdpUsesSessionCredentials()
{
    OpenVPNConnection conn(nullptr, helper_, types::Protocol::OPENVPN_UDP, makeSessionParams());
    QSignalSpy preparedSpy(&conn, &IConnection::prepared);
    QSignalSpy failedSpy(&conn, &IConnection::prepareFailed);

    conn.prepare(makeUdpDescr(), makeEnv());

    QCOMPARE(preparedSpy.count(), 1);
    QCOMPARE(failedSpy.count(), 0);
    QVERIFY(conn.config_.startsWith("dev tun"));
    QVERIFY(conn.config_.contains("remote 10.1.2.3"));
    QVERIFY(conn.config_.contains("port 443"));
    QVERIFY(conn.config_.contains("proto udp"));
    QVERIFY(conn.config_.contains("verify-x509-name x509.example.com name"));
    QVERIFY(conn.config_.contains("dhcp-option DNS 10.255.255.2"));
    // Automatic packet size: no explicit MSS clamp.
    QVERIFY(!conn.config_.contains("mssfix"));
    QCOMPARE(conn.username_, QString("session-user"));
    QCOMPARE(conn.password_, QString("session-pass"));
    QVERIFY(!conn.isCustomConfig_);
}

void TestOpenVPNConnection::testPrepareRefinesProtocolToDialedVariant()
{
    // A connector built with the pre-resolve family representative (emergency, custom) takes the
    // attempt's dialed variant at prepare().
    OpenVPNConnection conn(nullptr, helper_, types::Protocol::OPENVPN_UDP, makeSessionParams());
    QSignalSpy preparedSpy(&conn, &IConnection::prepared);

    CurrentConnectionDescr descr = makeUdpDescr();
    descr.protocol = types::Protocol::OPENVPN_TCP;
    conn.prepare(descr, makeEnv());

    QCOMPARE(preparedSpy.count(), 1);
    QCOMPARE(conn.protocol_, types::Protocol::OPENVPN_TCP);
    QVERIFY(conn.config_.contains("proto tcp-client"));
}

void TestOpenVPNConnection::testPrepareStaticIpUsesDescrCredentials()
{
    OpenVPNConnection conn(nullptr, helper_, types::Protocol::OPENVPN_UDP, makeSessionParams());
    CurrentConnectionDescr descr = makeUdpDescr();
    descr.connectionNodeType = CONNECTION_NODE_STATIC_IPS;
    descr.staticIps.credentials = api_responses::ServerCredentials("static-user", "static-pass");

    conn.prepare(descr, makeEnv());

    QCOMPARE(conn.username_, QString("static-user"));
    QCOMPARE(conn.password_, QString("static-pass"));
}

void TestOpenVPNConnection::testPrepareManualPacketSizeAddsMss()
{
    OpenVPNConnection conn(nullptr, helper_, types::Protocol::OPENVPN_UDP, makeSessionParams());
    AttemptEnvironment env = makeEnv();
    env.packetSize.isAutomatic = false;
    env.packetSize.mtu = 1500;

    conn.prepare(makeUdpDescr(), env);

    // Default OpenVPN MTU offset is 40.
    QVERIFY(conn.config_.contains("mssfix 1460"));
}

void TestOpenVPNConnection::testPrepareManualPacketSizeHonorsExtraConfigOffset()
{
    OpenVPNConnection conn(nullptr, helper_, types::Protocol::OPENVPN_UDP, makeSessionParams());
    ExtraConfigMock::hasMtuOffsetOpenVpn = true;
    ExtraConfigMock::mtuOffsetOpenVpn = 100;
    AttemptEnvironment env = makeEnv();
    env.packetSize.isAutomatic = false;
    env.packetSize.mtu = 1500;

    conn.prepare(makeUdpDescr(), env);

    QVERIFY(conn.config_.contains("mssfix 1400"));
}

void TestOpenVPNConnection::testPrepareMssTooLowOmitsMssfix()
{
    OpenVPNConnection conn(nullptr, helper_, types::Protocol::OPENVPN_UDP, makeSessionParams());
    AttemptEnvironment env = makeEnv();
    env.packetSize.isAutomatic = false;
    env.packetSize.mtu = 30;

    conn.prepare(makeUdpDescr(), env);

    QVERIFY(!conn.config_.contains("mssfix"));
}

void TestOpenVPNConnection::testPrepareAntiCensorshipAddsStuffing()
{
    // The emergency session carries the user's anti-censorship setting without an amnezia preset.
    OpenVpnSessionParams params = makeSessionParams();
    params.isAntiCensorship = true;
    OpenVPNConnection conn(nullptr, helper_, types::Protocol::OPENVPN_UDP, params);

    conn.prepare(makeUdpDescr(), makeEnv());

    QVERIFY(conn.config_.contains("udp-stuffing"));
    QVERIFY(conn.config_.contains("tcp-split-reset"));
}

void TestOpenVPNConnection::testPrepareCustomConfigInjectsDnsAndClearsCredentials()
{
    OpenVPNConnection conn(nullptr, helper_, types::Protocol::OPENVPN_UDP, makeSessionParams());
    QSignalSpy preparedSpy(&conn, &IConnection::prepared);
    CurrentConnectionDescr descr;
    descr.connectionNodeType = CONNECTION_NODE_CUSTOM_CONFIG;
    descr.protocol = types::Protocol::OPENVPN_UDP;
    descr.ip = "5.6.7.8";
    // The descriptor carries the finished .ovpn text, assembled upstream with the resolved node ip.
    descr.openVpn.customConfig = "dev tun\r\nauth-user-pass\r\nremote 5.6.7.8 443\r\n";

    conn.prepare(descr, makeEnv());

    QCOMPARE(preparedSpy.count(), 1);
    QVERIFY(conn.config_.contains("remote 5.6.7.8 443"));
    // The override is a pair: the pull-filter drops the server-pushed DNS, the dhcp-option sets ours.
    QVERIFY(conn.config_.contains("pull-filter ignore \"dhcp-option DNS\""));
    QVERIFY(conn.config_.contains("dhcp-option DNS 10.255.255.2"));
    QVERIFY(conn.isCustomConfig_);
    // Custom-config credentials arrive via the user-input path, never from the session.
    QVERIFY(conn.username_.isEmpty());
    QVERIFY(conn.password_.isEmpty());
}

void TestOpenVPNConnection::testRunOpenVpnCustomConfigDetailEmitsCustomConfigInvalid()
{
    OpenVPNConnection conn(nullptr, helper_, types::Protocol::OPENVPN_UDP, makeSessionParams());
    conn.isCustomConfig_ = true;
    conn.connectErrorDetail_ = "Windscribe: directive not permitted in config: up (config.ovpn:12)";

    QCOMPARE(conn.launchFailureError(), ConnectError::kCustomConfigInvalid);
    QCOMPARE(conn.takeConnectErrorDetail(), QString("Windscribe: directive not permitted in config: up (config.ovpn:12)"));
    // Consumed once, so a later error cannot reuse the line.
    QVERIFY(conn.takeConnectErrorDetail().isEmpty());
    // The detail is gone, so a repeat of the same failure is a plain launch failure.
    QCOMPARE(conn.launchFailureError(), ConnectError::kLocalProcessLaunchFailure);
}

void TestOpenVPNConnection::testRunOpenVpnEmptyDetailEmitsLaunchFailure()
{
    OpenVPNConnection conn(nullptr, helper_, types::Protocol::OPENVPN_UDP, makeSessionParams());
    conn.isCustomConfig_ = true;
    QCOMPARE(conn.launchFailureError(), ConnectError::kLocalProcessLaunchFailure);

    // An official config keeps the launch-failure code even when the daemon left a fatal line.
    // The custom-config dialog switches the selected location, which must not happen here.
    conn.isCustomConfig_ = false;
    conn.connectErrorDetail_ = "Windscribe: directive not permitted in config: up (config.ovpn:12)";
    QCOMPARE(conn.launchFailureError(), ConnectError::kLocalProcessLaunchFailure);
}

void TestOpenVPNConnection::testPrepareInvalidNodeIpFails()
{
    OpenVPNConnection conn(nullptr, helper_, types::Protocol::OPENVPN_UDP, makeSessionParams());
    QSignalSpy preparedSpy(&conn, &IConnection::prepared);
    QSignalSpy failedSpy(&conn, &IConnection::prepareFailed);
    CurrentConnectionDescr descr = makeUdpDescr();
    descr.ip = "not-an-ip";

    conn.prepare(descr, makeEnv());

    QCOMPARE(preparedSpy.count(), 0);
    QCOMPARE(failedSpy.count(), 1);
    QCOMPARE(qvariant_cast<ConnectError>(failedSpy.at(0).at(0)), ConnectError::kLocalProcessLaunchFailure);
}

void TestOpenVPNConnection::testParsePushReplyRedirectGateway()
{
    OpenVPNConnection conn(nullptr, helper_, types::Protocol::OPENVPN_UDP, makeSessionParams());
    const QString reply = ">LOG:1602589553,,PUSH: Received control message: 'PUSH_REPLY,redirect-gateway def1,"
                          "route-gateway 10.255.255.1,topology subnet,ping 10,ping-restart 60,"
                          "ifconfig 10.255.255.6 255.255.255.0,dhcp-option DNS 10.255.255.3,dhcp-option DNS 10.255.255.4,peer-id 0'";
    AdapterGatewayInfo info;
    bool redirect = false;

    QVERIFY(conn.parsePushReply(reply, info, redirect));

    QVERIFY(redirect);
    QCOMPARE(QString::fromStdString(info.adapterIpV4().toString()), QString("10.255.255.6"));
    QCOMPARE(QString::fromStdString(info.gatewayV4().toString()), QString("10.255.255.1"));
    QCOMPARE(info.dnsServersAsStringList(), QStringList({"10.255.255.3", "10.255.255.4"}));
}

void TestOpenVPNConnection::testParsePushReplyNoRedirectGateway()
{
    OpenVPNConnection conn(nullptr, helper_, types::Protocol::OPENVPN_UDP, makeSessionParams());
    const QString reply = ">LOG:1602589553,,PUSH: Received control message: 'PUSH_REPLY,route-gateway 10.255.255.1,"
                          "ifconfig 10.255.255.6 255.255.255.0,dhcp-option DNS 10.255.255.3'";
    AdapterGatewayInfo info;
    bool redirect = true;

    QVERIFY(conn.parsePushReply(reply, info, redirect));

    QVERIFY(!redirect);
    QCOMPARE(QString::fromStdString(info.adapterIpV4().toString()), QString("10.255.255.6"));

    // An IPv6-only redirect does not redirect IPv4; a plain redirect-gateway (no def1) does.
    QVERIFY(conn.parsePushReply(">LOG:1,,PUSH: Received control message: 'PUSH_REPLY,redirect-gateway def1 ipv6 !ipv4,"
                                "ifconfig 10.255.255.6 255.255.255.0'", info, redirect));
    QVERIFY(!redirect);
    QVERIFY(conn.parsePushReply(">LOG:1,,PUSH: Received control message: 'PUSH_REPLY,redirect-gateway,"
                                "ifconfig 10.255.255.6 255.255.255.0'", info, redirect));
    QVERIFY(redirect);
}

void TestOpenVPNConnection::testParsePushReplyIpv6Options()
{
    OpenVPNConnection conn(nullptr, helper_, types::Protocol::OPENVPN_UDP, makeSessionParams());
    // Verbatim from a user report: ifconfig-ipv6 precedes the IPv4 ifconfig, and redirect-gateway
    // appears twice.
    const QString reply = ">LOG:1788931456,,PUSH: Received control message: 'PUSH_REPLY,"
                          "dhcp-option DNS 192.168.101.1,route-ipv6 2000::/3,"
                          "redirect-gateway def1 bypass-dhcp,redirect-gateway ipv6,tun-ipv6,"
                          "route-gateway 192.168.101.1,topology subnet,ping 35,ping-restart 180,"
                          "ifconfig-ipv6 2002:5fd7:2da8:1::29/112 2002:5fd7:2da8:1::1,"
                          "ifconfig 192.168.101.41 255.255.255.0,peer-id 1,cipher CHACHA20-POLY1305'";
    AdapterGatewayInfo info;
    bool redirect = false;

    QVERIFY(conn.parsePushReply(reply, info, redirect));

    QVERIFY(redirect);
    QCOMPARE(QString::fromStdString(info.adapterIpV4().toString()), QString("192.168.101.41"));
    QCOMPARE(QString::fromStdString(info.gatewayV4().toString()), QString("192.168.101.1"));
    QCOMPARE(info.dnsServersAsStringList(), QStringList({"192.168.101.1"}));
}

void TestOpenVPNConnection::testParsePushReplyMalformed()
{
    OpenVPNConnection conn(nullptr, helper_, types::Protocol::OPENVPN_UDP, makeSessionParams());
    const QStringList malformed = {
        // No quoted payload.
        ">LOG:1602589553,,PUSH: Received control message: PUSH_REPLY,route-gateway 10.255.255.1",
        // route-gateway missing its address.
        ">LOG:1602589553,,PUSH: Received control message: 'PUSH_REPLY,route-gateway'",
        // route-gateway with a non-IP address.
        ">LOG:1602589553,,PUSH: Received control message: 'PUSH_REPLY,route-gateway not-an-ip'",
        // ifconfig missing the netmask.
        ">LOG:1602589553,,PUSH: Received control message: 'PUSH_REPLY,ifconfig 10.255.255.6'",
        // ifconfig with a non-IP address.
        ">LOG:1602589553,,PUSH: Received control message: 'PUSH_REPLY,ifconfig not-an-ip 255.255.255.0'",
        // dhcp-option DNS with a non-IP address.
        ">LOG:1602589553,,PUSH: Received control message: 'PUSH_REPLY,dhcp-option DNS not-an-ip'",
        // dhcp-option truncated.
        ">LOG:1602589553,,PUSH: Received control message: 'PUSH_REPLY,dhcp-option DNS'",
    };

    for (const QString &reply : malformed) {
        AdapterGatewayInfo info;
        bool redirect = true;
        QVERIFY2(!conn.parsePushReply(reply, info, redirect), qPrintable(reply));
    }
}

void TestOpenVPNConnection::testParseDeviceOpenedReply()
{
    OpenVPNConnection conn(nullptr, helper_, types::Protocol::OPENVPN_UDP, makeSessionParams());
    struct Row {
        QString reply;
        QString device;
    };
    const QVector<Row> rows = {
        // mac utun form.
        {">LOG:1602589552,,Opened utun device utun3", "utun3"},
        // mac capital-D variant.
        {">LOG:1602589552,,Opened utun Device utun5", "utun5"},
        // linux tun/tap form.
        {">LOG:1602589552,I,TUN/TAP device tun0 opened", "tun0"},
        // linux DCO form.
        {">LOG:1602589552,I,DCO device tun0 opened", "tun0"},
    };

    for (const Row &row : rows) {
        QString device;
        QVERIFY2(conn.parseDeviceOpenedReply(row.reply, device), qPrintable(row.reply));
        QCOMPARE(device, row.device);
    }
}

void TestOpenVPNConnection::testParseDeviceOpenedReplyMalformed()
{
    OpenVPNConnection conn(nullptr, helper_, types::Protocol::OPENVPN_UDP, makeSessionParams());
    const QStringList malformed = {
        // Fewer than three comma fields.
        ">LOG:1602589552,Opened utun device utun3",
        // No 'device' keyword.
        ">LOG:1602589552,,Opened utun utun3",
        // 'device' is the last word.
        ">LOG:1602589552,,Opened utun device",
    };

    for (const QString &reply : malformed) {
        QString device;
        QVERIFY2(!conn.parseDeviceOpenedReply(reply, device), qPrintable(reply));
    }
}

void TestOpenVPNConnection::testParseConnectedSuccessReply()
{
    OpenVPNConnection conn(nullptr, helper_, types::Protocol::OPENVPN_UDP, makeSessionParams());
    QString remoteIp;

    QVERIFY(conn.parseConnectedSuccessReply(">STATE:1602589554,CONNECTED,SUCCESS,10.255.255.6,185.204.1.174,1194,,", remoteIp));

    QCOMPARE(remoteIp, QString("185.204.1.174"));
}

void TestOpenVPNConnection::testParseConnectedSuccessReplyMalformed()
{
    OpenVPNConnection conn(nullptr, helper_, types::Protocol::OPENVPN_UDP, makeSessionParams());
    const QStringList malformed = {
        // Fewer than five comma fields.
        ">STATE:1602589554,CONNECTED,SUCCESS,10.255.255.6",
        // Remote ip field present but empty.
        ">STATE:1602589554,CONNECTED,SUCCESS,10.255.255.6,,1194",
    };

    for (const QString &reply : malformed) {
        QString remoteIp;
        QVERIFY2(!conn.parseConnectedSuccessReply(reply, remoteIp), qPrintable(reply));
    }
}

void TestOpenVPNConnection::testSanitizeString()
{
    // Credentials are embedded in a quoted management command: CR/LF would inject a second command,
    // so they are stripped; backslash, quote and tab are escaped per management-notes.txt.
    struct Row {
        QString in;
        QString out;
    };
    const QVector<Row> rows = {
        {"plain-pass", "plain-pass"},
        {"pa\"ss", "pa\\\"ss"},
        {"a\\b", "a\\\\b"},
        {"a\tb", "a\\tb"},
        {"a\rb\nc", "abc"},
        // Backslash is escaped before the quote so the pair stays two escapes, not a re-escape.
        {"\\\"", "\\\\\\\""},
        {"user\nsignal SIGTERM\n", "usersignal SIGTERM"},
    };

    for (const Row &row : rows) {
        QCOMPARE(OpenVPNConnection::sanitizeString(row.in), row.out);
    }
}

void TestOpenVPNConnection::testRedactManagementLine()
{
    struct Row {
        QString in;
        QString out;
    };
    const QVector<Row> rows = {
        {">LOG:1792769252,D,MANAGEMENT: CMD 'username \"Auth\" \"xq7example-user1\"'",
         ">LOG:1792769252,D,MANAGEMENT: CMD 'username \"Auth\" \"xq***\"'"},
        {">LOG:1792769252,D,MANAGEMENT: CMD 'username \"Auth\" \"a\\\"b\\\\c\"'",
         ">LOG:1792769252,D,MANAGEMENT: CMD 'username \"Auth\" \"a\\***\"'"},
        {">LOG:1792769252,D,MANAGEMENT: CMD 'username \"Auth\" \"\"'",
         ">LOG:1792769252,D,MANAGEMENT: CMD 'username \"Auth\" \"\"'"},
        {">LOG:1792769252,D,MANAGEMENT: CMD 'password [...]'", ">LOG:1792769252,D,MANAGEMENT: CMD 'password [...]'"},
        {">LOG:1792769252,D,MANAGEMENT: CMD 'username \"HTTP Proxy\" \"proxyuser\"'",
         ">LOG:1792769252,D,MANAGEMENT: CMD 'username \"HTTP Proxy\" \"proxyuser\"'"},
        {">PASSWORD:Need 'Auth' username/password", ">PASSWORD:Need 'Auth' username/password"},
    };
    for (const auto &row : rows) {
        QCOMPARE(OpenVPNConnection::redactManagementLine(row.in), row.out);
    }
}

void TestOpenVPNConnection::testMakeOvpnFileStunnelUsesLocalWrapper()
{
    for (types::Protocol protocol : {types::Protocol::STUNNEL, types::Protocol::WSTUNNEL}) {
        MakeOVPNFile file;
        QVERIFY(file.generate("dev tun", "10.1.2.3", protocol, 443, 15501, 0, "192.168.1.1", "", "", false, ""));

        const QString config = file.config();
        QVERIFY(config.contains("remote 127.0.0.1"));
        QVERIFY(config.contains("port 15501"));
        QVERIFY(config.contains("proto tcp-client"));
        QVERIFY(!config.contains("remote 10.1.2.3"));
#if defined(Q_OS_MACOS) || defined(Q_OS_LINUX)
        // The wrapper dials the node itself; the direct host route keeps that traffic off the tunnel.
        QVERIFY(config.contains("route 10.1.2.3 255.255.255.255 192.168.1.1"));
#endif
    }
}

void TestOpenVPNConnection::testMakeOvpnFileRemoteIpSuppression()
{
    // When the advanced params carry their own remote, the generated config must not add one; the
    // override line itself comes from the extra-config text (empty in the mock), so none appears.
    ExtraConfigMock::remoteIp = "104.20.20.20";
    MakeOVPNFile file;

    QVERIFY(file.generate("dev tun", "10.1.2.3", types::Protocol::OPENVPN_UDP, 443, 0, 0, "", "", "", false, ""));

    QVERIFY(!file.config().contains("remote "));
    QVERIFY(file.config().contains("port 443"));
    QVERIFY(file.config().contains("proto udp"));

    // With the override remote carried in the extra-config text, that remote is the only one emitted.
    ExtraConfigMock::extraConfigForOpenVpn = "remote 104.20.20.20\r\n";
    MakeOVPNFile overrideFile;
    QVERIFY(overrideFile.generate("dev tun", "10.1.2.3", types::Protocol::OPENVPN_UDP, 443, 0, 0, "", "", "", false, ""));
    QVERIFY(!overrideFile.config().contains("remote 10.1.2.3"));
    QVERIFY(overrideFile.config().contains("remote 104.20.20.20"));
}

void TestOpenVPNConnection::testMakeOvpnFileExtraConfigAppend()
{
    ExtraConfigMock::extraConfigForOpenVpn = "verb 4\r\n";
    MakeOVPNFile file;

    QVERIFY(file.generate("dev tun", "10.1.2.3", types::Protocol::OPENVPN_UDP, 443, 0, 0, "", "", "", false, ""));

    QVERIFY(file.config().contains("verb 4"));
}

void TestOpenVPNConnection::testMakeOvpnFileTcpBranch()
{
    MakeOVPNFile file;

    QVERIFY(file.generate("dev tun", "10.1.2.3", types::Protocol::OPENVPN_TCP, 443, 0, 1460, "", "", "", false, ""));

    const QString config = file.config();
    QVERIFY(config.contains("remote 10.1.2.3"));
    QVERIFY(config.contains("port 443"));
    QVERIFY(config.contains("proto tcp-client"));
    // TCP handles segmentation itself; the MSS clamp is a UDP-only directive.
    QVERIFY(!config.contains("mssfix"));
}

void TestOpenVPNConnection::testMakeOvpnFileStunnelNoGatewayNoRoute()
{
    MakeOVPNFile file;

    QVERIFY(file.generate("dev tun", "10.1.2.3", types::Protocol::STUNNEL, 443, 15501, 0, "", "", "", false, ""));

    QVERIFY(file.config().contains("remote 127.0.0.1"));
    QVERIFY(!file.config().contains("route "));
}

void TestOpenVPNConnection::testPrepareCustomConfigEmptyDnsNoInjection()
{
    OpenVPNConnection conn(nullptr, helper_, types::Protocol::OPENVPN_UDP, makeSessionParams());
    QSignalSpy preparedSpy(&conn, &IConnection::prepared);
    CurrentConnectionDescr descr;
    descr.connectionNodeType = CONNECTION_NODE_CUSTOM_CONFIG;
    descr.protocol = types::Protocol::OPENVPN_UDP;
    descr.ip = "5.6.7.8";
    descr.openVpn.customConfig = "dev tun\r\nauth-user-pass\r\nremote 5.6.7.8 443\r\n";
    AttemptEnvironment env = makeEnv();
    env.primaryDnsServer = "";

    conn.prepare(descr, env);

    QCOMPARE(preparedSpy.count(), 1);
    // No connected-DNS override: the custom config is used verbatim, its own DNS untouched.
    QCOMPARE(conn.config_, descr.openVpn.customConfig);
    QVERIFY(!conn.config_.contains("pull-filter"));
    QVERIFY(!conn.config_.contains("dhcp-option DNS"));
}

void TestOpenVPNConnection::testOpenVpnCapabilities()
{
    OpenVPNConnection conn(nullptr, helper_, types::Protocol::OPENVPN_UDP, makeSessionParams());
    QCOMPARE(conn.capabilities().connectTimeoutMs, 30 * 1000);
    QVERIFY(!conn.capabilities().supportsCachedConfig);
    QVERIFY(conn.capabilities().needsSystemDnsRestore);
}

namespace {

OpenVpnSessionParams makeProxySessionParams(quint16 port)
{
    OpenVpnSessionParams params = makeSessionParams();
    params.proxySettings = types::ProxySettings(PROXY_OPTION_HTTP, "127.0.0.1", port, "", "");
    return params;
}

CurrentConnectionDescr makeCustomDescr(types::Protocol::TYPE protocol, const QString &body)
{
    CurrentConnectionDescr descr;
    descr.connectionNodeType = CONNECTION_NODE_CUSTOM_CONFIG;
    descr.protocol = protocol;
    descr.ip = "5.6.7.8";
    descr.openVpn.customConfig = body;
    return descr;
}

} // namespace

void TestOpenVPNConnection::testFirewallStaysOnWithLocalPrivateRoute()
{
    // An imported TCP profile goes through the decision the engine takes once connected
    // (firewall_policy::afterConnected), fed with the connector's own answer, starting from
    // Automatic / Before Connection with the firewall on.
    struct Case
    {
        QString routes;
        firewall_policy::AutomaticAction expected;
    };
    const QVector<Case> cases = {
        // Local 10.0.0.0/8: private, allowed off the tunnel for custom configs -> firewall stays on.
        {"route 10.0.0.0 255.0.0.0 net_gateway\r\n", firewall_policy::AutomaticAction::None},
        // Only Windscribe's in-tunnel DNS range routed locally: the firewall keeps blocking it -> stays on.
        {"route 10.255.255.0 255.255.255.0 net_gateway\r\n", firewall_policy::AutomaticAction::None},
        // A public /24 routed directly: the profile wants traffic the firewall would block -> turned off.
        {"route 203.0.113.0 255.255.255.0 net_gateway\r\n", firewall_policy::AutomaticAction::TurnOff},
    };
    for (const Case &c : cases) {
        OpenVPNConnection conn(nullptr, helper_, types::Protocol::OPENVPN_TCP, makeSessionParams());
        conn.prepare(makeCustomDescr(types::Protocol::OPENVPN_TCP,
                                     "dev tun\r\nredirect-gateway def1\r\n" + c.routes + "remote 5.6.7.8 443 tcp\r\n"),
                     makeEnv());
        // The engine combines the imported config's own flag (always true for OpenVPN) with this.
        const bool tunnelCarriesAllTraffic = conn.isAllowFirewallAfterConnectionRuntime();
        QCOMPARE(firewall_policy::afterConnected(FIREWALL_MODE_AUTOMATIC, FIREWALL_WHEN_BEFORE_CONNECTION, true,
                                                 tunnelCarriesAllTraffic),
                 c.expected);
    }
}

void TestOpenVPNConnection::testLoopbackProxyRouteFixKeepsRoutingPolicy()
{
    // The route fix itself is "--redirect-private local" on the helper's command line (the patched
    // OpenVPN rejects redirect-private in a config file). The engine never adds lines to the config.
    const QStringList bodies = {
        "client\r\nroute 10.20.0.0 255.255.0.0\r\nremote 5.6.7.8 443 tcp\r\n",
        "client\r\nredirect-gateway ipv6 !ipv4\r\nremote 5.6.7.8 443 tcp\r\n",
        "client\r\nredirect-gateway def1 bypass-dhcp\r\n<ca>\r\nkey data\r\n</ca>\r\nremote 5.6.7.8 443 tcp\r\n",
    };
    for (const QString &body : bodies) {
        QString config = body;
        MakeOVPNFile::removeAutolocalForLoopbackProxy(config);
        QCOMPARE(config, body);
    }
}

void TestOpenVPNConnection::testLoopbackProxyRouteFixDropsAutolocal()
{
    QString config = "client\r\nredirect-gateway def1 autolocal\r\nremote 5.6.7.8 443 tcp\r\n";
    MakeOVPNFile::removeAutolocalForLoopbackProxy(config);
    QCOMPARE(config, QString("client\r\nredirect-gateway def1\r\nremote 5.6.7.8 443 tcp\r\n"));
}

void TestOpenVPNConnection::testFirewallAfterConnectionFollowsConfigRouting()
{
    using customconfigs::analyzeOvpnRouting;
    const QStringList noPush;
    const QStringList pushDef1 = {"redirect-gateway def1 bypass-dhcp"};

    // Pushed redirect only, as with most providers; plain redirect-gateway (no def1) counts too.
    QVERIFY(analyzeOvpnRouting("client\n").sendsAllIpv4ThroughTunnel(pushDef1));
    QVERIFY(analyzeOvpnRouting("client\n").sendsAllIpv4ThroughTunnel({"redirect-gateway"}));
    QVERIFY(!analyzeOvpnRouting("client\n").sendsAllIpv4ThroughTunnel(noPush));
    // "!ipv4" in a push turns IPv4 redirection off, even after an earlier redirect.
    QVERIFY(!analyzeOvpnRouting("client\n").sendsAllIpv4ThroughTunnel({"redirect-gateway def1 ipv6 !ipv4"}));
    QVERIFY(!analyzeOvpnRouting("redirect-gateway def1\n").sendsAllIpv4ThroughTunnel({"redirect-gateway ipv6 !ipv4"}));
    // A second, IPv6-only push adds IPv6 but keeps IPv4.
    QVERIFY(analyzeOvpnRouting("client\n").sendsAllIpv4ThroughTunnel({"redirect-gateway def1", "redirect-gateway ipv6"}));

    // The config's own redirect-gateway counts even when the server pushes none.
    QVERIFY(analyzeOvpnRouting("redirect-gateway def1\n").sendsAllIpv4ThroughTunnel(noPush));
    QVERIFY(!analyzeOvpnRouting("redirect-gateway ipv6 !ipv4\n").sendsAllIpv4ThroughTunnel(noPush));

    // The earlier manual workaround: pushed redirect ignored, both halves routed into the tunnel.
    const QString workaround = "pull-filter ignore redirect-gateway\nroute 0.0.0.0 128.0.0.0 vpn_gateway\n"
                               "route 128.0.0.0 128.0.0.0 vpn_gateway\n";
    QVERIFY(analyzeOvpnRouting(workaround).sendsAllIpv4ThroughTunnel(pushDef1));
    QVERIFY(analyzeOvpnRouting(workaround).sendsAllIpv4ThroughTunnel(noPush));
    // "default" as the gateway means the VPN gateway too.
    QVERIFY(analyzeOvpnRouting("route 0.0.0.0 128.0.0.0 default\nroute 128.0.0.0 128.0.0.0 default\n").sendsAllIpv4ThroughTunnel(noPush));
    // The profile ignores pushed redirect-gateway, but the server pushes both halves as routes, which
    // the filter lets through: a full tunnel.
    QVERIFY(analyzeOvpnRouting("pull-filter ignore redirect-gateway\n")
                .sendsAllIpv4ThroughTunnel({"redirect-gateway def1", "route 0.0.0.0 128.0.0.0 vpn_gateway",
                                            "route 128.0.0.0 128.0.0.0 vpn_gateway"}));
    // Only one half, or the halves via the physical gateway, is not a full tunnel.
    QVERIFY(!analyzeOvpnRouting("route-nopull\nroute 0.0.0.0 128.0.0.0\n").sendsAllIpv4ThroughTunnel(pushDef1));
    QVERIFY(!analyzeOvpnRouting("route-nopull\nroute 0.0.0.0 128.0.0.0 net_gateway\nroute 128.0.0.0 128.0.0.0 net_gateway\n")
                 .sendsAllIpv4ThroughTunnel(pushDef1));
    // Pushed halves count, unless route-nopull drops them.
    const QStringList pushedHalves = {"route 0.0.0.0 128.0.0.0", "route 128.0.0.0 128.0.0.0"};
    QVERIFY(analyzeOvpnRouting("client\n").sendsAllIpv4ThroughTunnel(pushedHalves));
    QVERIFY(!analyzeOvpnRouting("route-nopull\n").sendsAllIpv4ThroughTunnel(pushedHalves));

    // pull-filter is a case-sensitive prefix match on the pushed line, quotes grouping one pattern:
    // ignoring "redirect-gateway ipv6" leaves a pushed "redirect-gateway def1" in place.
    QVERIFY(analyzeOvpnRouting("pull-filter ignore \"redirect-gateway ipv6\"\n").sendsAllIpv4ThroughTunnel(pushDef1));
    QVERIFY(!analyzeOvpnRouting("pull-filter ignore \"redirect-gateway ipv6\"\n")
                 .sendsAllIpv4ThroughTunnel({"redirect-gateway ipv6 def1"}));
    QVERIFY(!analyzeOvpnRouting("pull-filter ignore redirect\n").sendsAllIpv4ThroughTunnel(pushDef1));
    QVERIFY(analyzeOvpnRouting("pull-filter ignore Redirect-gateway\n").sendsAllIpv4ThroughTunnel(pushDef1));
    // The first matching rule wins.
    QVERIFY(analyzeOvpnRouting("pull-filter accept redirect-gateway\npull-filter ignore redirect-gateway\n")
                .sendsAllIpv4ThroughTunnel(pushDef1));
    QVERIFY(!analyzeOvpnRouting("pull-filter ignore redirect-gateway\npull-filter accept redirect-gateway\n")
                 .sendsAllIpv4ThroughTunnel(pushDef1));
    // A filter on "redirect-gateway def1" leaves a plain "redirect-gateway" push in place.
    QVERIFY(analyzeOvpnRouting("pull-filter ignore \"redirect-gateway def1\"\n").sendsAllIpv4ThroughTunnel({"redirect-gateway"}));

    // Split-tunnel profiles that drop every pushed redirect.
    QVERIFY(!analyzeOvpnRouting("pull-filter ignore \"redirect-gateway\"\nroute 10.0.0.0 255.0.0.0\n").sendsAllIpv4ThroughTunnel(pushDef1));
    QVERIFY(!analyzeOvpnRouting("route-nopull\n").sendsAllIpv4ThroughTunnel(pushDef1));
    // The helper strips route-noexec from the file, so it does not stop the profile's own redirect.
    QVERIFY(analyzeOvpnRouting("route-noexec\nredirect-gateway def1\n").sendsAllIpv4ThroughTunnel(noPush));
    // redirect-private in the file is stripped too; pushed, it enables no redirection.
    QVERIFY(!analyzeOvpnRouting("redirect-private local\n").sendsAllIpv4ThroughTunnel(noPush));
    QVERIFY(!analyzeOvpnRouting("client\n").sendsAllIpv4ThroughTunnel({"redirect-private local"}));

    // Routes through the negotiated tunnel gateway (route-gateway) count like vpn_gateway.
    const QString ignoreRedirect = "pull-filter ignore redirect-gateway\n";
    QVERIFY(analyzeOvpnRouting(ignoreRedirect)
                .sendsAllIpv4ThroughTunnel({"route-gateway 10.8.0.1", "route 0.0.0.0 128.0.0.0 10.8.0.1",
                                            "route 128.0.0.0 128.0.0.0 10.8.0.1"}));
    // ...and through an address on the tunnel's own subnet (topology subnet).
    QVERIFY(analyzeOvpnRouting(ignoreRedirect)
                .sendsAllIpv4ThroughTunnel({"topology subnet", "ifconfig 10.8.0.6 255.255.255.0",
                                            "route 0.0.0.0 128.0.0.0 10.8.0.1", "route 128.0.0.0 128.0.0.0 10.8.0.1"}));
    // ...and through the net30 peer when no route-gateway is pushed.
    QVERIFY(analyzeOvpnRouting(ignoreRedirect)
                .sendsAllIpv4ThroughTunnel({"topology net30", "ifconfig 10.8.0.6 10.8.0.5",
                                            "route 0.0.0.0 128.0.0.0 10.8.0.5", "route 128.0.0.0 128.0.0.0 10.8.0.5"}));
    // A gateway outside the tunnel (the LAN router) is not the tunnel.
    QVERIFY(!analyzeOvpnRouting(ignoreRedirect)
                 .sendsAllIpv4ThroughTunnel({"route-gateway 10.8.0.1", "route 0.0.0.0 128.0.0.0 192.168.1.1",
                                             "route 128.0.0.0 128.0.0.0 192.168.1.1"}));
    // Coverage is computed over the address space, whatever the split.
    QVERIFY(analyzeOvpnRouting("route 0.0.0.0 192.0.0.0\nroute 64.0.0.0 192.0.0.0\nroute 128.0.0.0 192.0.0.0 vpn_gateway\n"
                               "route 192.0.0.0 192.0.0.0 default\n").sendsAllIpv4ThroughTunnel(noPush));
    QVERIFY(!analyzeOvpnRouting("route 0.0.0.0 192.0.0.0\nroute 64.0.0.0 192.0.0.0\nroute 192.0.0.0 192.0.0.0\n")
                 .sendsAllIpv4ThroughTunnel(noPush));
    QVERIFY(analyzeOvpnRouting("route 0.0.0.0 0.0.0.0\n").sendsAllIpv4ThroughTunnel(noPush));
    // A non-contiguous netmask is not a route OpenVPN would install as such.
    QVERIFY(!analyzeOvpnRouting("route 0.0.0.0 128.0.0.0\nroute 128.0.0.0 255.0.255.0\n").sendsAllIpv4ThroughTunnel(noPush));

    // The point-to-point peer is a tunnel next hop even when a separate route-gateway is pushed.
    QVERIFY(analyzeOvpnRouting(ignoreRedirect)
                .sendsAllIpv4ThroughTunnel({"topology net30", "ifconfig 10.8.0.6 10.8.0.5", "route-gateway 10.8.0.1",
                                            "route 0.0.0.0 128.0.0.0 10.8.0.5", "route 128.0.0.0 128.0.0.0 10.8.0.5"}));

    // A more specific direct route wins over the tunnel for its addresses (longest prefix).
    QVERIFY(!analyzeOvpnRouting("route 0.0.0.0 128.0.0.0 vpn_gateway\nroute 128.0.0.0 128.0.0.0 vpn_gateway\n"
                                "route 203.0.113.0 255.255.255.0 net_gateway\n").sendsAllIpv4ThroughTunnel(noPush));
    QVERIFY(!analyzeOvpnRouting("redirect-gateway def1\nroute 8.8.8.8 255.255.255.255 net_gateway\n").sendsAllIpv4ThroughTunnel(noPush));
    // ...unless the firewall lets those addresses through anyway: LAN ranges and the VPN server itself.
    QVERIFY(analyzeOvpnRouting("redirect-gateway def1\nroute 192.168.0.0 255.255.0.0 net_gateway\n").sendsAllIpv4ThroughTunnel(noPush));
    QVERIFY(analyzeOvpnRouting("redirect-gateway def1\nroute 5.6.7.8 255.255.255.255 net_gateway\nremote 5.6.7.8 443\n")
                .sendsAllIpv4ThroughTunnel(noPush));
    // A direct /1 next to def1's /1 ties; a tie counts as the tunnel (OpenVPN installs both).
    QVERIFY(analyzeOvpnRouting("redirect-gateway def1\n").sendsAllIpv4ThroughTunnel({"route 0.0.0.0 128.0.0.0 net_gateway"}));
#ifdef Q_OS_WIN
    // On Windows the helper's --msg-channel makes OpenVPN add def1 to every redirect-gateway, so the
    // plain spelling installs the same two /1 routes and ties the same way.
    QVERIFY(analyzeOvpnRouting("redirect-gateway\n").sendsAllIpv4ThroughTunnel({"route 0.0.0.0 128.0.0.0 net_gateway"}));
#else
    // Without def1 the default route itself is replaced, so a direct /1 is more specific and wins.
    QVERIFY(!analyzeOvpnRouting("redirect-gateway\n").sendsAllIpv4ThroughTunnel({"route 0.0.0.0 128.0.0.0 net_gateway"}));
#endif
    // Private ranges routed locally keep the firewall on, including any overlap with Windscribe's
    // in-tunnel DNS range: the firewall blocks 10.255.255.0/24 off the tunnel on its own, and turning
    // the whole firewall off over it would remove far more protection than it keeps.
    QVERIFY(analyzeOvpnRouting("redirect-gateway def1\nroute 10.20.0.0 255.255.0.0 net_gateway\n").sendsAllIpv4ThroughTunnel(noPush));
    QVERIFY(analyzeOvpnRouting("redirect-gateway def1\nroute 10.0.0.0 255.0.0.0 net_gateway\n").sendsAllIpv4ThroughTunnel(noPush));
    QVERIFY(analyzeOvpnRouting("redirect-gateway def1\nroute 10.255.255.0 255.255.255.0 net_gateway\n").sendsAllIpv4ThroughTunnel(noPush));
    // Inline data never holds routing directives.
    QVERIFY(!analyzeOvpnRouting("<auth-user-pass>\nredirect-gateway def1\n</auth-user-pass>\n").sendsAllIpv4ThroughTunnel(noPush));

    // Only an actual "remote 127.0.0.1" directive marks a local-wrapper config, not a comment.
    QVERIFY(customconfigs::hasLoopbackWrapperRemote("client\nremote 127.0.0.1\nport 1194\n"));
    QVERIFY(!customconfigs::hasLoopbackWrapperRemote("# via remote 127.0.0.1\nremote 5.6.7.8 443\n"));
    QVERIFY(!customconfigs::hasLoopbackWrapperRemote("remote 5.6.7.8 443 # not remote 127.0.0.1\n"));
    QVERIFY(!customconfigs::hasLoopbackWrapperRemote("remote 127.0.0.10 443\n"));
    // Same cases as the helper's hasLoopbackWrapperRemote test: inline data is not directives, a
    // <connection> block is.
    QVERIFY(!customconfigs::hasLoopbackWrapperRemote("remote 5.6.7.8 443\n<auth-user-pass>\nremote 127.0.0.1\nsecret\n</auth-user-pass>\n"));
    QVERIFY(!customconfigs::hasLoopbackWrapperRemote("<ca>\nremote 127.0.0.1\n</ca>\nremote 5.6.7.8 443\n"));
    QVERIFY(customconfigs::hasLoopbackWrapperRemote("<connection>\nremote 127.0.0.1 1194\n</connection>\n"));
    QVERIFY(!analyzeOvpnRouting("# remote 127.0.0.1\nroute 10.20.0.0 255.255.0.0\nremote 5.6.7.8 443\n")
                 .sendsAllIpv4ThroughTunnel(noPush));

    // Tokenizer: quotes group, escapes, comments.
    QCOMPARE(customconfigs::tokenizeOvpnLine("pull-filter ignore \"redirect-gateway ipv6\" # note"),
             QStringList({"pull-filter", "ignore", "redirect-gateway ipv6"}));
    QCOMPARE(customconfigs::tokenizeOvpnLine("  ; route 0.0.0.0 0.0.0.0"), QStringList());
    QCOMPARE(customconfigs::pushReplyOptions(">LOG:1,,PUSH: Received control message: 'PUSH_REPLY,redirect-gateway def1,ping 10'"),
             QStringList({"redirect-gateway def1", "ping 10"}));
}

void TestOpenVPNConnection::testPrepareCustomTcpWithLoopbackProxyProbesAndAppliesFix()
{
    QTcpServer proxy;
    QVERIFY(proxy.listen(QHostAddress::LocalHost, 0));

    OpenVPNConnection conn(nullptr, helper_, types::Protocol::OPENVPN_UDP, makeProxySessionParams(proxy.serverPort()));
    QSignalSpy preparedSpy(&conn, &IConnection::prepared);
    QSignalSpy failedSpy(&conn, &IConnection::prepareFailed);

    conn.prepare(makeCustomDescr(types::Protocol::OPENVPN_TCP,
                                 "dev tun\r\nredirect-gateway def1\r\nremote 5.6.7.8 443 tcp\r\n"),
                 makeEnv());

    // The probe is asynchronous: nothing is emitted until the proxy answers.
    QCOMPARE(preparedSpy.count(), 0);
    QVERIFY(preparedSpy.wait(5000));
    QCOMPARE(failedSpy.count(), 0);
    QVERIFY(conn.isProxyForwarded());
    // The config's routing is kept, and nothing the patched OpenVPN would reject is added to it.
    QVERIFY(conn.config_.contains("redirect-gateway def1"));
    QVERIFY(!conn.config_.contains("redirect-private"));
    // The profile's own redirect-gateway makes the tunnel full even without a pushed one.
    QVERIFY(conn.routingPolicy_.sendsAllIpv4ThroughTunnel(QStringList()));
}

void TestOpenVPNConnection::testPrepareTcpWithUnreachableProxyFails()
{
    // Take a free port and release it, so nothing listens there.
    quint16 port = 0;
    {
        QTcpServer server;
        QVERIFY(server.listen(QHostAddress::LocalHost, 0));
        port = server.serverPort();
    }

    OpenVPNConnection conn(nullptr, helper_, types::Protocol::OPENVPN_TCP, makeProxySessionParams(port));
    QSignalSpy preparedSpy(&conn, &IConnection::prepared);
    QSignalSpy failedSpy(&conn, &IConnection::prepareFailed);

    CurrentConnectionDescr descr = makeUdpDescr();
    descr.protocol = types::Protocol::OPENVPN_TCP;
    conn.prepare(descr, makeEnv());

    QVERIFY(failedSpy.wait(5000));
    QCOMPARE(failedSpy.first().first().value<ConnectError>(), ConnectError::kProxyUnreachable);
    QCOMPARE(preparedSpy.count(), 0);
}

void TestOpenVPNConnection::testPrepareCustomUdpWithProxyDoesNotUseIt()
{
    OpenVPNConnection conn(nullptr, helper_, types::Protocol::OPENVPN_UDP, makeProxySessionParams(9));
    QSignalSpy preparedSpy(&conn, &IConnection::prepared);

    conn.prepare(makeCustomDescr(types::Protocol::OPENVPN_UDP,
                                 "dev tun\r\nredirect-gateway def1\r\nremote 5.6.7.8 1194 udp\r\n"),
                 makeEnv());

    // No probe and no rewrite: ConnectionManager refuses non-TCP attempts under a proxy before this point.
    QCOMPARE(preparedSpy.count(), 1);
    QVERIFY(!conn.isProxyForwarded());
    QVERIFY(!conn.config_.contains("redirect-private"));
    QVERIFY(conn.config_.contains("redirect-gateway def1"));
}

void TestOpenVPNConnection::testPrepareEmergencyTcpIgnoresProxy()
{
    OpenVpnSessionParams params = makeProxySessionParams(9);
    params.isEmergencyConnect = true;
    OpenVPNConnection conn(nullptr, helper_, types::Protocol::OPENVPN_TCP, params);
    QSignalSpy preparedSpy(&conn, &IConnection::prepared);

    CurrentConnectionDescr descr = makeUdpDescr();
    descr.protocol = types::Protocol::OPENVPN_TCP;
    conn.prepare(descr, makeEnv());

    QCOMPARE(preparedSpy.count(), 1);
    QVERIFY(!conn.isProxyForwarded());
    QVERIFY(!conn.config_.contains("redirect-private"));
}

namespace {

// A SOCKS5 proxy on 127.0.0.1 that answers with fixed replies: after it has received `waitFor[i]`
// bytes in total it sends `replies[i]`. An empty reply closes the connection. Records what it got.
class ScriptedSocksServer
{
public:
    ScriptedSocksServer(QList<int> waitFor, QList<QByteArray> replies) : waitFor_(waitFor), replies_(replies)
    {
        QObject::connect(&server_, &QTcpServer::newConnection, &server_, [this]() {
            QTcpSocket *socket = server_.nextPendingConnection();
            QObject::connect(socket, &QTcpSocket::readyRead, socket, [this, socket]() {
                received_ += socket->readAll();
                while (step_ < waitFor_.size() && received_.size() >= waitFor_[step_]) {
                    const QByteArray reply = replies_[step_++];
                    if (reply.isEmpty()) {
                        socket->close();
                        return;
                    }
                    socket->write(reply);
                }
            });
        });
    }
    bool listen() { return server_.listen(QHostAddress::LocalHost, 0); }
    quint16 port() const { return server_.serverPort(); }
    QByteArray received() const { return received_; }

private:
    QTcpServer server_;
    QList<int> waitFor_;
    QList<QByteArray> replies_;
    QByteArray received_;
    int step_ = 0;
};

OpenVpnSessionParams makeSocksSessionParams(quint16 port, const QString &username, const QString &password)
{
    OpenVpnSessionParams params = makeSessionParams();
    params.proxySettings = types::ProxySettings(PROXY_OPTION_SOCKS, "127.0.0.1", port, password, username);
    return params;
}

CurrentConnectionDescr makeTcpDescr()
{
    CurrentConnectionDescr descr = makeUdpDescr();
    descr.protocol = types::Protocol::OPENVPN_TCP;
    return descr;
}

} // namespace

void TestOpenVPNConnection::testPrepareTcpWithSocksProxyNoAuth()
{
    // Only "no authentication" is offered without a username, as OpenVPN will do.
    ScriptedSocksServer proxy({3}, {QByteArray::fromHex("0500")});
    QVERIFY(proxy.listen());
    OpenVPNConnection conn(nullptr, helper_, types::Protocol::OPENVPN_TCP, makeSocksSessionParams(proxy.port(), "", ""));
    QSignalSpy preparedSpy(&conn, &IConnection::prepared);
    QSignalSpy failedSpy(&conn, &IConnection::prepareFailed);

    conn.prepare(makeTcpDescr(), makeEnv());

    QVERIFY(preparedSpy.wait(5000));
    QCOMPARE(failedSpy.count(), 0);
    QCOMPARE(proxy.received(), QByteArray::fromHex("050100"));
    QVERIFY(conn.isProxyForwarded());
}

void TestOpenVPNConnection::testPrepareTcpWithSocksProxyUserPass()
{
    // With a username only "username/password" is offered, then RFC 1929 authentication.
    ScriptedSocksServer proxy({3, 3 + 11}, {QByteArray::fromHex("0502"), QByteArray::fromHex("0100")});
    QVERIFY(proxy.listen());
    OpenVPNConnection conn(nullptr, helper_, types::Protocol::OPENVPN_TCP, makeSocksSessionParams(proxy.port(), "user", "pass"));
    QSignalSpy preparedSpy(&conn, &IConnection::prepared);
    QSignalSpy failedSpy(&conn, &IConnection::prepareFailed);

    conn.prepare(makeTcpDescr(), makeEnv());

    QVERIFY(preparedSpy.wait(5000));
    QCOMPARE(failedSpy.count(), 0);
    QCOMPARE(proxy.received(), QByteArray::fromHex("050102") + QByteArray::fromHex("0104") + "user" +
                                   QByteArray::fromHex("04") + "pass");
}

void TestOpenVPNConnection::testPrepareTcpWithSocksProxyRefusals_data()
{
    QTest::addColumn<QString>("username");
    QTest::addColumn<QList<int>>("waitFor");
    QTest::addColumn<QList<QByteArray>>("replies");

    QTest::newRow("no acceptable method") << QString() << QList<int>{3} << QList<QByteArray>{QByteArray::fromHex("05ff")};
    QTest::newRow("login wanted, none set") << QString() << QList<int>{3} << QList<QByteArray>{QByteArray::fromHex("0502")};
    QTest::newRow("wrong credentials") << QString("user") << QList<int>{3, 14}
                                       << QList<QByteArray>{QByteArray::fromHex("0502"), QByteArray::fromHex("0101")};
    QTest::newRow("HTTP-only port") << QString() << QList<int>{3}
                                    << QList<QByteArray>{QByteArray("HTTP/1.1 400 Bad Request\r\n\r\n")};
    QTest::newRow("closed during handshake") << QString() << QList<int>{3} << QList<QByteArray>{QByteArray()};
}

void TestOpenVPNConnection::testPrepareTcpWithSocksProxyRefusals()
{
    QFETCH(QString, username);
    QFETCH(QList<int>, waitFor);
    QFETCH(QList<QByteArray>, replies);

    ScriptedSocksServer proxy(waitFor, replies);
    QVERIFY(proxy.listen());
    OpenVPNConnection conn(nullptr, helper_, types::Protocol::OPENVPN_TCP, makeSocksSessionParams(proxy.port(), username, "pass"));
    QSignalSpy preparedSpy(&conn, &IConnection::prepared);
    QSignalSpy failedSpy(&conn, &IConnection::prepareFailed);

    conn.prepare(makeTcpDescr(), makeEnv());

    QVERIFY(failedSpy.wait(5000));
    QCOMPARE(failedSpy.first().first().value<ConnectError>(), ConnectError::kProxyHandshakeFailed);
    QCOMPARE(preparedSpy.count(), 0);
}

void TestOpenVPNConnection::testSocksCredentialPromptAnswered()
{
    // The management prompt OpenVPN sends when the helper passed "stdin" (a username is set).
    QCOMPARE(proxy_credential_prompt::reply(">PASSWORD:Need 'SOCKS Proxy' username/password", "user", "p\"w"),
             QString("username \"SOCKS Proxy\" \"user\"\n"));
    QCOMPARE(proxy_credential_prompt::reply("SUCCESS: 'SOCKS Proxy' username entered, but not yet verified", "user", "p\"w"),
             QString("password \"SOCKS Proxy\" \"p\\\"w\"\n"));
    // the password is never logged: the management echo masks it, and the username of the Auth realm is redacted
    QCOMPARE(OpenVPNConnection::sanitizeString("a\"b"), proxy_credential_prompt::sanitize("a\"b"));
}

void TestOpenVPNConnection::testPrepareUdpWithSocksFlagOffDoesNotUseIt()
{
    // Off (the default): OpenVPN UDP is not forwarded through SOCKS5 (ConnectionManager refuses it first).
    OpenVPNConnection conn(nullptr, helper_, types::Protocol::OPENVPN_UDP, makeSocksSessionParams(9, "", ""));
    QSignalSpy preparedSpy(&conn, &IConnection::prepared);
    conn.prepare(makeUdpDescr(), makeEnv());
    QCOMPARE(preparedSpy.count(), 1);
    QVERIFY(!conn.isProxyForwarded());
}

void TestOpenVPNConnection::testPrepareUdpWithSocksProbesUdpAssociate()
{
    // greeting (3 bytes) -> 05 00; UDP ASSOCIATE (10 bytes) -> success with an IPv4 relay
    ScriptedSocksServer proxy({3, 13}, {QByteArray::fromHex("0500"), QByteArray::fromHex("05000001c0a81f9b1f90")});
    QVERIFY(proxy.listen());
    OpenVpnSessionParams params = makeSocksSessionParams(proxy.port(), "", "");
    params.isSocksUdpEnabled = true;
    OpenVPNConnection conn(nullptr, helper_, types::Protocol::OPENVPN_UDP, params);
    QSignalSpy preparedSpy(&conn, &IConnection::prepared);
    QSignalSpy failedSpy(&conn, &IConnection::prepareFailed);

    conn.prepare(makeUdpDescr(), makeEnv());

    QVERIFY(preparedSpy.wait(5000));
    QCOMPARE(failedSpy.count(), 0);
    QVERIFY(conn.isProxyForwarded());
    QCOMPARE(proxy.received(), QByteArray::fromHex("050100") + QByteArray::fromHex("05030001000000000000"));
}

void TestOpenVPNConnection::testPrepareUdpWithSocksUdpRefused_data()
{
    QTest::addColumn<QByteArray>("reply");
    QTest::newRow("command not supported") << QByteArray::fromHex("05070001000000000000");
    QTest::newRow("relay 0.0.0.0") << QByteArray::fromHex("05000001000000001f90");
    QTest::newRow("IPv6 relay") << QByteArray::fromHex("0500000400000000000000000000000000000001" "1f90");
    // after the method step the proxy closes instead of answering UDP ASSOCIATE
    QTest::newRow("closed while awaiting the relay") << QByteArray();
}

void TestOpenVPNConnection::testPrepareUdpWithSocksUdpRefused()
{
    QFETCH(QByteArray, reply);
    ScriptedSocksServer proxy({3, 13}, {QByteArray::fromHex("0500"), reply});
    QVERIFY(proxy.listen());
    OpenVpnSessionParams params = makeSocksSessionParams(proxy.port(), "", "");
    params.isSocksUdpEnabled = true;
    OpenVPNConnection conn(nullptr, helper_, types::Protocol::OPENVPN_UDP, params);
    QSignalSpy preparedSpy(&conn, &IConnection::prepared);
    QSignalSpy failedSpy(&conn, &IConnection::prepareFailed);

    conn.prepare(makeUdpDescr(), makeEnv());

    QVERIFY(failedSpy.wait(5000));
    QCOMPARE(failedSpy.first().first().value<ConnectError>(), ConnectError::kSocksUdpUnavailable);
    QCOMPARE(preparedSpy.count(), 0);
}

void TestOpenVPNConnection::testPrepareUdpWithSocksUdpRefusesHostname()
{
    // For UDP OpenVPN would look the name up itself, outside the proxy; for TCP the proxy would, and nobody would know
    // which address it dials. Refused before the proxy is even asked.
    ScriptedSocksServer proxy({3, 13}, {QByteArray::fromHex("0500"), QByteArray::fromHex("050000017f0000011f90")});
    QVERIFY(proxy.listen());
    OpenVpnSessionParams params = makeSocksSessionParams(proxy.port(), "", "");
    params.isSocksUdpEnabled = true;
    CurrentConnectionDescr descr = makeUdpDescr();
    descr.connectionNodeType = CONNECTION_NODE_CUSTOM_CONFIG;
    for (const bool isTcp : {false, true}) {
        descr.protocol = isTcp ? types::Protocol::OPENVPN_TCP : types::Protocol::OPENVPN_UDP;
        descr.openVpn.customConfig = QString("dev tun\nremote vpn.example.com 443 %1\r\n").arg(isTcp ? "tcp" : "udp");
        OpenVPNConnection conn(nullptr, helper_, descr.protocol, params);
        QSignalSpy preparedSpy(&conn, &IConnection::prepared);
        QSignalSpy failedSpy(&conn, &IConnection::prepareFailed);
        conn.prepare(descr, makeEnv());
        QTRY_COMPARE(failedSpy.count(), 1);
        QCOMPARE(failedSpy.first().first().value<ConnectError>(), ConnectError::kHostnameNotAllowed);
        QCOMPARE(preparedSpy.count(), 0);
        QVERIFY(proxy.received().isEmpty());
    }
}

void TestOpenVPNConnection::testPrepareUdpWithSocksUdpTimeout()
{
    // method accepted, then no answer to UDP ASSOCIATE within the probe timeout: UDP unavailable (the
    // walk may move on to TCP), not a handshake failure
    ScriptedSocksServer proxy({3}, {QByteArray::fromHex("0500")});
    QVERIFY(proxy.listen());
    OpenVpnSessionParams params = makeSocksSessionParams(proxy.port(), "", "");
    params.isSocksUdpEnabled = true;
    OpenVPNConnection conn(nullptr, helper_, types::Protocol::OPENVPN_UDP, params);
    QSignalSpy failedSpy(&conn, &IConnection::prepareFailed);
    conn.prepare(makeUdpDescr(), makeEnv());
    QVERIFY(failedSpy.wait(OpenVPNConnection::kProxyProbeTimeoutMs + 3000));
    QCOMPARE(failedSpy.first().first().value<ConnectError>(), ConnectError::kSocksUdpUnavailable);
}

void TestOpenVPNConnection::testPrepareUdpWithSocksLoginSilenceIsHandshakeFailure()
{
    // no answer to the login (before the UDP stage): still a terminal handshake failure
    ScriptedSocksServer proxy({3}, {QByteArray::fromHex("0502")});
    QVERIFY(proxy.listen());
    OpenVpnSessionParams params = makeSocksSessionParams(proxy.port(), "user", "pass");
    params.isSocksUdpEnabled = true;
    OpenVPNConnection conn(nullptr, helper_, types::Protocol::OPENVPN_UDP, params);
    QSignalSpy failedSpy(&conn, &IConnection::prepareFailed);
    conn.prepare(makeUdpDescr(), makeEnv());
    QVERIFY(failedSpy.wait(OpenVPNConnection::kProxyProbeTimeoutMs + 3000));
    QCOMPARE(failedSpy.first().first().value<ConnectError>(), ConnectError::kProxyHandshakeFailed);
}

void TestOpenVPNConnection::testSocksUdpNoResponseLine()
{
    QVERIFY(OpenVPNConnection::isSocksUdpNoResponseLine(
        ">LOG:1792769252,,TLS Error: TLS key negotiation failed to occur within 60 seconds (check your network connectivity)"));
    // generic TLS failures (certificates, plaintext errors) are not "no UDP"
    QVERIFY(!OpenVPNConnection::isSocksUdpNoResponseLine(">LOG:1792769252,,TLS Error: TLS handshake failed"));
    QVERIFY(!OpenVPNConnection::isSocksUdpNoResponseLine(">LOG:1792769252,,VERIFY ERROR: depth=0, error=certificate has expired"));
    QVERIFY(!OpenVPNConnection::isSocksUdpNoResponseLine(">LOG:1792769252,,TLS Error: TLS object -> incoming plaintext read error"));
}

void TestOpenVPNConnection::testSocksUdpRelayLine()
{
    QString ip;
    uint port = 0;
    QVERIFY(OpenVPNConnection::parseSocksUdpRelayLine(
        ">LOG:1797084236,I,SOCKS proxy wants us to send UDP to [AF_INET]192.168.1.20:50123", ip, port));
    QCOMPARE(ip, QString("192.168.1.20"));
    QCOMPARE(port, 50123u);
    QVERIFY(OpenVPNConnection::parseSocksUdpRelayLine(
        ">LOG:1797084236,,SOCKS proxy wants us to send UDP to [AF_INET]192.168.1.20:1", ip, port));
    // Anything else opens nothing: another message that carries the text, or no usable address.
    for (const char *line : {
             ">LOG:1797084236,,PUSH: Received control message: 'SOCKS proxy wants us to send UDP to [AF_INET]192.168.1.20:53'",
             ">LOG:1797084236,I,SOCKS proxy wants us to send UDP to [AF_INET]192.168.1.20:53 x",
             ">LOG:1797084236,I,SOCKS proxy wants us to send UDP to [AF_INET]192.168.1.20:0",
             ">LOG:1797084236,I,SOCKS proxy wants us to send UDP to [AF_INET]192.168.1.20:65536",
             ">LOG:1797084236,I,SOCKS proxy wants us to send UDP to [AF_INET]192.168.1.256:53",
             ">STATE:1797084236,I,SOCKS proxy wants us to send UDP to [AF_INET]192.168.1.20:53", ""}) {
        QVERIFY2(!OpenVPNConnection::parseSocksUdpRelayLine(line, ip, port), line);
    }
}

// ---------------------------------------------------------------------------------------------------------
// OpenVPN UDP over SOCKS never restarts within one process (OpenVPN issue 379). These run the real connector
// (its thread, timers and launch path) against a scripted helper and a scripted OpenVPN management interface.
// ---------------------------------------------------------------------------------------------------------

namespace {

constexpr char kHoldLine[] = ">HOLD:Waiting for hold release:0";
constexpr char kReconnectingLine[] = ">STATE:1798231476,RECONNECTING,ping-restart,,,,,";
constexpr char kBytecountAnswer[] = "SUCCESS: bytecount interval changed";
constexpr char kRelease[] = "hold release";
constexpr char kSigTerm[] = "signal SIGTERM";

// OpenVPN's end of the management interface: a loopback TCP port, or (POSIX) the unix socket. Answers the
// connector's commands as OpenVPN does, except where a test turns that off.
class FakeOpenVpn : public QObject
{
public:
    FakeOpenVpn()
    {
        connect(&server_, &Server::newConnection, this, [this]() {
            socket_ = server_.nextPendingConnection();
            connectionCount_++;
            buffer_.clear();
            connect(socket_.data(), &QIODevice::readyRead, this, &FakeOpenVpn::onReadyRead);
            say(">INFO:OpenVPN Management Interface Version 6 -- type 'help' for more info");
            say(kHoldLine);
        });
    }
    ~FakeOpenVpn() override { disconnect(&server_, nullptr, this, nullptr); }

    // A launched process whose management socket cannot be reached: dial without listen().
    bool makeUnreachable()
    {
#ifdef Q_OS_WIN
        // Reserved and not listening, so that no other program answers there.
        return reserved_.bind(QHostAddress::LocalHost, 0);
#else
        return dir_.isValid();
#endif
    }
    bool listen()
    {
#ifdef Q_OS_WIN
        return server_.listen(QHostAddress::LocalHost, 0);
#else
        // Nothing is removed first: the directory is new.
        return dir_.isValid() && server_.listen(socketPath());
#endif
    }
    QString errorString() const { return server_.errorString(); }
#ifndef Q_OS_WIN
    // In a private temporary directory, never WS_OVPN_MGMT_SOCKET: that one may belong to an installed app's
    // running OpenVPN. Kept short (a unix socket's path is limited to about 100 characters).
    QString socketPath() const { return dir_.filePath("m.sock"); }
#endif
    unsigned int port() const
    {
#ifdef Q_OS_WIN
        return server_.isListening() ? server_.serverPort() : reserved_.localPort();
#else
        return 0;
#endif
    }

    void say(const QByteArray &line)
    {
        if (socket_) {
            socket_->write(line + "\r\n");
            socket_->flush();
        }
    }
    // The process ends: the management connection closes.
    void end()
    {
        if (socket_) {
            socket_->close();
            socket_->deleteLater();
            socket_ = nullptr;
        }
    }
    int count(const QByteArray &command) const { return commands_.count(command); }
    int commandCount() const { return commands_.count(); }
    int connectionCount() const { return connectionCount_; }
    // false: end() was called, or the connector closed the management connection.
    bool isConnected() const { return socket_ && socket_->state() == Socket::ConnectedState; }
    bool hasCommandWith(const QByteArray &text) const
    {
        return std::any_of(commands_.begin(), commands_.end(), [&](const QByteArray &c) { return c.contains(text); });
    }
    void setAnswersBytecount(bool value) { answersBytecount_ = value; }
    void setEndsOnSigTerm(bool value) { endsOnSigTerm_ = value; }

    // Waits until the connector has handled everything said so far: the answer to "log on" makes it send
    // "bytecount 1" in every state, so one more of those is a barrier.
    bool sync()
    {
        const bool wasAnswering = answersBytecount_;
        answersBytecount_ = false;
        const int before = count("bytecount 1");
        say("SUCCESS: real-time log notification set to ON");
        const bool isDone = QTest::qWaitFor([&]() { return count("bytecount 1") > before; }, 5000);
        answersBytecount_ = wasAnswering;
        return isDone;
    }

private:
#ifdef Q_OS_WIN
    using Server = QTcpServer;
    using Socket = QTcpSocket;
#else
    using Server = QLocalServer;
    using Socket = QLocalSocket;
#endif

    void onReadyRead()
    {
        if (!socket_) {
            return;
        }
        // The connector sends its string literals with their terminating NUL; OpenVPN ignores it.
        buffer_ += socket_->readAll().replace('\0', QByteArray());
        for (int i = buffer_.indexOf('\n'); i >= 0; i = buffer_.indexOf('\n')) {
            const QByteArray command = buffer_.left(i).trimmed();
            buffer_.remove(0, i + 1);
            commands_ << command;
            if (command == "state on all") {
                say("SUCCESS: real-time state notification set to ON");
                say("END");
            } else if (command == "log on") {
                say("SUCCESS: real-time log notification set to ON");
            } else if (command == "bytecount 1" && answersBytecount_) {
                say(kBytecountAnswer);
            } else if (command == kRelease) {
                say("SUCCESS: hold release succeeded");
            } else if (command == kSigTerm) {
                say("SUCCESS: signal SIGTERM thrown");
                if (endsOnSigTerm_) {
                    end();
                    return;
                }
            }
        }
    }

#ifndef Q_OS_WIN
    QTemporaryDir dir_{QDir::tempPath() + "/ovc-XXXXXX"};
#else
    QTcpSocket reserved_;
#endif
    Server server_;
    QPointer<Socket> socket_;
    QByteArray buffer_;
    QList<QByteArray> commands_;
    int connectionCount_ = 0;
    bool answersBytecount_ = true;
    bool endsOnSigTerm_ = false;
};

// The helper: records the commands (they come from the connector's thread and from the owner's) and answers
// the ones a launch needs. kSilent answers nothing, as while the helper restarts. kOlderVersion does not
// know executeOpenVPNSocksUdp and answers that one with nothing.
class ScriptedHelperBackend : public FakeHelperBackend
{
public:
    // kPeerMismatch: another process than the launched one answers at the management port (Windows).
    // kRejected: OpenVPN refuses its config.
    enum class Mode { kNormal, kSilent, kOlderVersion, kPeerMismatch, kRejected };

    std::string sendCmd(int cmdId, const std::string & /*data*/) override
    {
        int held = cmdId;
        if (heldCommand_.compare_exchange_strong(held, -1)) {
            isHeldWaiting_ = true;
            gate_.acquire();
        }
        QMutexLocker locker(&mutex_);
        commands_ << cmdId;
        if (mode_ == Mode::kSilent) {
            return std::string();
        }
        switch (static_cast<HelperCommand>(cmdId)) {
        case HelperCommand::executeOpenVPNSocksUdp:
            if (mode_ == Mode::kOlderVersion) {
                return std::string();
            }
            return launched();
        case HelperCommand::executeOpenVPN:
            return launched();
        case HelperCommand::createOpenVpnAdapter:
            return serializeResult(true);
#ifdef Q_OS_WIN
        case HelperCommand::enableDnsLeaksProtection:
            return serializeResult(static_cast<int>(DnsLeakFilterResult::kApplied));
#endif
        case HelperCommand::getHelperInstanceId:
            return serializeResult(std::string("instance-1"), false);
        case HelperCommand::executeTaskKill:
            if (killReply_) {
                return *killReply_;
            }
#ifdef Q_OS_WIN
            return serializeResult(true, 0ul, std::wstring());
#else
            return serializeResult(true);
#endif
        default:
            return std::string();
        }
    }
    std::string restoredInstanceId() const override { return "instance-1"; }
    bool isRestoreRequired() const override { return isRestoreRequired_; }

    // The raw reply to every kill until it is reset (nullopt: done).
    void setKillReply(const std::optional<std::string> &reply) { QMutexLocker locker(&mutex_); killReply_ = reply; }
    // The next such command takes long: it waits, before it is recorded as sent, until released.
    void hold(HelperCommand command) { isHeld_ = true; heldCommand_ = static_cast<int>(command); }
    bool isHeldWaiting() const { return isHeldWaiting_; }
    void release()
    {
        heldCommand_ = -1;
        if (isHeld_.exchange(false)) {
            gate_.release();
        }
    }
    void setMode(Mode mode) { QMutexLocker locker(&mutex_); mode_ = mode; }
    void setRestoreRequired(bool value) { isRestoreRequired_ = value; }
    void setPort(unsigned int port) { QMutexLocker locker(&mutex_); port_ = port; }
    int count(HelperCommand command) const { QMutexLocker locker(&mutex_); return commands_.count(static_cast<int>(command)); }
    // The launches and the kills, in order.
    QList<HelperCommand> launchesAndKills() const
    {
        QMutexLocker locker(&mutex_);
        QList<HelperCommand> result;
        for (int id : commands_) {
            const auto command = static_cast<HelperCommand>(id);
            if (command == HelperCommand::executeOpenVPN || command == HelperCommand::executeOpenVPNSocksUdp ||
                command == HelperCommand::executeTaskKill) {
                result << command;
            }
        }
        return result;
    }

private:
    std::string launched() const
    {
#ifdef Q_OS_WIN
        if (mode_ == Mode::kRejected) {
            return serializeResult(false, 0u, 0ul, std::string("Options error"));
        }
        // The connector checks that the management peer is the launched process: this one.
        const auto pid = static_cast<unsigned long>(QCoreApplication::applicationPid());
        return serializeResult(true, port_, mode_ == Mode::kPeerMismatch ? pid + 1 : pid, std::string());
#else
        if (mode_ == Mode::kRejected) {
            return serializeResult(false, std::string("Options error"));
        }
        return serializeResult(true, std::string());
#endif
    }

    mutable QMutex mutex_;
    QList<int> commands_;
    Mode mode_ = Mode::kNormal;
    std::optional<std::string> killReply_;
    QSemaphore gate_;
    std::atomic<int> heldCommand_{-1};
    std::atomic<bool> isHeld_{false};
    std::atomic<bool> isHeldWaiting_{false};
    std::atomic<bool> isRestoreRequired_{false};
    unsigned int port_ = 0;
};

// A connector ready to dial through a SOCKS5 proxy (prepare() and its proxy probe are tested above).
struct RestartRig
{
    explicit RestartRig(types::Protocol protocol = types::Protocol::OPENVPN_UDP)
        : backend(new ScriptedHelperBackend()),
          helper(std::unique_ptr<IHelperBackend>(backend), log_utils::Logger::instance().getSpdLogger("basic")),
          protocol(protocol),
          conn(makeConnection())
    {
    }
    ~RestartRig()
    {
        backend->release();
        openVpn.end();
        // The connector's thread ends with the management connection; its destructor waits for it.
        (void)QTest::qWaitFor([this]() { return !conn || conn->isDisconnected(); }, 5000);
    }

    std::unique_ptr<OpenVPNConnection> makeConnection()
    {
        OpenVpnSessionParams params = makeSocksSessionParams(1080, "", "");
        params.isSocksUdpEnabled = true;
        auto connection = std::make_unique<OpenVPNConnection>(nullptr, &helper, protocol, params);
#ifndef Q_OS_WIN
        TestOpenVPNConnection::useManagementSocket(*connection, openVpn.socketPath());
#endif
        return connection;
    }

    ScriptedHelperBackend *backend;
    Helper helper;
    types::Protocol protocol;
    FakeOpenVpn openVpn;
    std::unique_ptr<OpenVPNConnection> conn;
};

#define START_RIG(rig)                                                             \
    do {                                                                           \
        QVERIFY2((rig).openVpn.listen(), qPrintable((rig).openVpn.errorString())); \
        (rig).backend->setPort((rig).openVpn.port());                              \
        dial(*(rig).conn, (rig).protocol);                                         \
    } while (0)

// The app's ConnectionManager with the real connector; the helper and OpenVPN are the rig's.
struct ManagerRig
{
    class Factory : public FakeConnectionFactory
    {
    public:
        explicit Factory(RestartRig &rig) : rig_(rig) {}
        IConnection *createConnection(types::Protocol protocol, QObject *parent, const ConnectRequest & /*request*/) override
        {
            ++count_;
            auto *connection = new OpenVPNConnection(parent, &rig_.helper, protocol, makeSessionParams());
#ifndef Q_OS_WIN
            TestOpenVPNConnection::useManagementSocket(*connection, rig_.openVpn.socketPath());
#endif
            return connection;
        }
        int count() const { return count_; }

    private:
        RestartRig &rig_;
        int count_ = 0;
    };

    ManagerRig()
        : factory(new Factory(rig)),
          strategyFactory(new FakeConnectionAttemptStrategyFactory()),
          dns(nullptr, &rig.helper, new FakePlatformPolicy(), new FakeCtrldManager()),
          manager(nullptr, &network, &dns, factory, new FakePlatformPolicy(), strategyFactory, new FakeSleepEvents())
    {
        strategyFactory->setCurrentConnectionSettings(makeUdpDescr());
        // A failed attempt is followed by the next one, so that a stop taken for a failure would redial.
        strategyFactory->setAutomaticMode(true);
        strategyFactory->setRetryOnAttemptFailure(true);
    }
    ~ManagerRig() { rig.backend->release(); }

    RestartRig rig;
    FakeNetworkDetectionManager network;
    Factory *factory;                                       // the manager's
    FakeConnectionAttemptStrategyFactory *strategyFactory;  // the manager's
    DnsConfigurator dns;
    ConnectionManager manager;
};

} // namespace

void TestOpenVPNConnection::dial(OpenVPNConnection &conn, types::Protocol protocol)
{
    conn.descr_ = makeUdpDescr();
    conn.descr_.protocol = protocol;
    conn.config_ = "dev tun\n";
    conn.startConnect();
}

#ifndef Q_OS_WIN
void TestOpenVPNConnection::useManagementSocket(OpenVPNConnection &conn, const QString &path)
{
    conn.managementSocketPath_ = QFile::encodeName(path).toStdString();
}

void TestOpenVPNConnection::testManagementSocketIsTheTestsOwn()
{
    // The app's connector uses the helper's path; the tests' listens and dials elsewhere, and leaves whatever is
    // at the app's path (an installed app's running OpenVPN) as it was.
    const QFileInfo production(QString::fromUtf8(WS_OVPN_MGMT_SOCKET));
    const bool existed = production.exists();
    const QDateTime changed = production.metadataChangeTime();
    {
        OpenVPNConnection conn(nullptr, helper_, types::Protocol::OPENVPN_UDP, makeSessionParams());
        QCOMPARE(conn.managementSocketPath_, std::string(WS_OVPN_MGMT_SOCKET));

        RestartRig rig;
        QVERIFY(QString::fromStdString(rig.conn->managementSocketPath_) != production.filePath());
        QVERIFY(rig.openVpn.socketPath() != production.absoluteFilePath());
        QVERIFY(rig.openVpn.socketPath().startsWith(QDir::tempPath()));
        START_RIG(rig);
        QTRY_COMPARE(rig.openVpn.count(kRelease), 1);
    }
    QFileInfo after(production.filePath());
    QCOMPARE(after.exists(), existed);
    QCOMPARE(after.metadataChangeTime(), changed);
}
#endif

void TestOpenVPNConnection::testSocksUdpIsOffByDefault()
{
    QVERIFY(!OpenVpnSessionParams().isSocksUdpEnabled);
    OpenVPNConnection conn(nullptr, helper_, types::Protocol::OPENVPN_UDP, makeSocksSessionParams(1080, "", ""));
    conn.descr_ = makeUdpDescr();
    QVERIFY(!conn.isSocksUdpForwarded());
}

void TestOpenVPNConnection::testSocksUdpLaunchHasItsOwnCommand()
{
    // The restart protection is the helper's; an older helper does not know this command (it launches nothing).
    {
        RestartRig rig;
        START_RIG(rig);
        QTRY_COMPARE(rig.openVpn.count(kRelease), 1);
        QCOMPARE(rig.backend->count(HelperCommand::executeOpenVPNSocksUdp), 1);
        QCOMPARE(rig.backend->count(HelperCommand::executeOpenVPN), 0);
    }
    {
        RestartRig rig(types::Protocol::OPENVPN_TCP);
        START_RIG(rig);
        QTRY_COMPARE(rig.openVpn.count(kRelease), 1);
        QCOMPARE(rig.backend->count(HelperCommand::executeOpenVPNSocksUdp), 0);
        QCOMPARE(rig.backend->count(HelperCommand::executeOpenVPN), 1);
    }
}

void TestOpenVPNConnection::testSocksUdpOneReleasePerProcess()
{
    RestartRig rig;
    rig.openVpn.setEndsOnSigTerm(false);
    START_RIG(rig);
    QTRY_COMPARE(rig.openVpn.count(kRelease), 1);

    // Repeated answers while it runs.
    rig.openVpn.say(kBytecountAnswer);
    rig.openVpn.say(kBytecountAnswer);
    QVERIFY(rig.openVpn.sync());
    QCOMPARE(rig.openVpn.count(kRelease), 1);

    // A late one between the restart and its pause, and one during the pause (the one that freed the
    // process, and led to a direct connection, in the loopback tests).
    rig.openVpn.say(kReconnectingLine);
    rig.openVpn.say(kBytecountAnswer);
    rig.openVpn.say(kHoldLine);
    rig.openVpn.say(kBytecountAnswer);
    QVERIFY(rig.openVpn.sync());
    QCOMPARE(rig.openVpn.count(kRelease), 1);
}

void TestOpenVPNConnection::testSocksUdpRelayIsReported()
{
    RestartRig rig;
    QSignalSpy relaySpy(rig.conn.get(), &IConnection::socksUdpRelayNegotiated);
    START_RIG(rig);
    QTRY_COMPARE(rig.openVpn.count(kRelease), 1);
    rig.openVpn.say(">LOG:1797084236,I,SOCKS proxy wants us to send UDP to [AF_INET]192.168.1.20:50123");
    QTRY_COMPARE(relaySpy.count(), 1);
    QCOMPARE(relaySpy.at(0).at(0).toString(), QString("192.168.1.20"));
    QCOMPARE(relaySpy.at(0).at(1).toUInt(), 50123u);
}

void TestOpenVPNConnection::testSocksUdpSecondPauseEndsProcess()
{
    RestartRig rig;
    QSignalSpy disconnectedSpy(rig.conn.get(), &IConnection::disconnected);
    QSignalSpy reconnectingSpy(rig.conn.get(), &IConnection::reconnecting);
    QSignalSpy errorSpy(rig.conn.get(), &IConnection::error);
    START_RIG(rig);
    QTRY_COMPARE(rig.openVpn.count(kRelease), 1);

    // No startDisconnect(): after a wake, ConnectionManager leaves the connector alone.
    rig.openVpn.say(kReconnectingLine);
    rig.openVpn.say(kHoldLine);
    rig.openVpn.say(kHoldLine);
    QVERIFY(rig.openVpn.sync());
    QCOMPARE(rig.openVpn.count(kSigTerm), 1);
    QCOMPARE(rig.openVpn.count("state on all"), 1);
    QCOMPARE(rig.openVpn.count(kRelease), 1);
    QCOMPARE(reconnectingSpy.count(), 1);
    QCOMPARE(disconnectedSpy.count(), 0);

    rig.openVpn.end();
    QTRY_COMPARE(disconnectedSpy.count(), 1);
    QTest::qWait(20);
    QCOMPARE(disconnectedSpy.count(), 1);
    QCOMPARE(errorSpy.count(), 0);
    QVERIFY(!rig.conn->killControllerTimer_.isActive());
    QCOMPARE(rig.backend->count(HelperCommand::executeTaskKill), 0);
}

void TestOpenVPNConnection::testOtherSessionsReleaseEveryPause()
{
    // OpenVPN TCP through the same proxy restarts within its process, as before.
    RestartRig rig(types::Protocol::OPENVPN_TCP);
    START_RIG(rig);
    QTRY_COMPARE(rig.openVpn.count(kRelease), 1);

    rig.openVpn.say(kReconnectingLine);
    QVERIFY(rig.openVpn.sync());
    QTest::qWait(20);
    QVERIFY(!rig.conn->killControllerTimer_.isActive());

    rig.openVpn.say(kHoldLine);
    QTRY_COMPARE(rig.openVpn.count(kRelease), 2);
    QCOMPARE(rig.openVpn.count("state on all"), 2);
    QCOMPARE(rig.openVpn.count(kSigTerm), 0);
}

void TestOpenVPNConnection::testSocksUdpNewProcessIsReleasedAgain()
{
    // Same connector, second process: its own release, and nothing of the first run's timer.
    RestartRig rig;
    QSignalSpy disconnectedSpy(rig.conn.get(), &IConnection::disconnected);
    START_RIG(rig);
    QTRY_COMPARE(rig.openVpn.count(kRelease), 1);
    rig.openVpn.say(kReconnectingLine);
    QTRY_VERIFY(rig.conn->killControllerTimer_.isActive());
    rig.openVpn.end();
    QTRY_COMPARE(disconnectedSpy.count(), 1);

    rig.conn->killControllerTimer_.start(30);  // as if the first run's were still counting
    dial(*rig.conn, rig.protocol);
    QTRY_COMPARE(rig.openVpn.connectionCount(), 2);
    QTRY_COMPARE(rig.openVpn.count(kRelease), 2);
    QTest::qWait(100);
    QCOMPARE(rig.backend->count(HelperCommand::executeTaskKill), 0);
    QCOMPARE(disconnectedSpy.count(), 1);
}

void TestOpenVPNConnection::testSocksUdpHangIsKilled_data()
{
    QTest::addColumn<bool>("reachesPause");
    QTest::newRow("hangs after RECONNECTING, before the pause") << false;
    QTest::newRow("pauses and ignores the stop") << true;
}

void TestOpenVPNConnection::testSocksUdpHangIsKilled()
{
    // Without a startDisconnect(), as after a wake: the connector bounds the process itself.
    QFETCH(bool, reachesPause);
#if QT_VERSION >= QT_VERSION_CHECK(6, 3, 0)
    // "Timers cannot be started from another thread" and the like.
    QTest::failOnWarning(QRegularExpression("[Tt]imers? cannot be"));
#endif
    RestartRig rig;
    QSignalSpy disconnectedSpy(rig.conn.get(), &IConnection::disconnected);
    START_RIG(rig);
    QTRY_COMPARE(rig.openVpn.count(kRelease), 1);
    QVERIFY(!rig.conn->killControllerTimer_.isActive());

    rig.openVpn.say(kReconnectingLine);
    if (reachesPause) {
        rig.openVpn.say(kHoldLine);
        QTRY_COMPARE(rig.openVpn.count(kSigTerm), 1);
    }
    QTRY_VERIFY(rig.conn->killControllerTimer_.isActive());
    QCOMPARE(rig.conn->killControllerTimer_.interval(), OpenVPNConnection::KILL_TIMEOUT);
    QCOMPARE(rig.conn->killControllerTimer_.thread(), QThread::currentThread());
    QCOMPARE(rig.backend->count(HelperCommand::executeTaskKill), 0);

    // Neither another pause nor ConnectionManager's own stop extends it.
    const int remaining = rig.conn->killControllerTimer_.remainingTime();
    QTest::qWait(30);
    rig.openVpn.say(kHoldLine);
    QVERIFY(rig.openVpn.sync());
    QCoreApplication::processEvents();
    rig.conn->startDisconnect();
    QVERIFY(rig.conn->killControllerTimer_.remainingTime() < remaining);

    rig.conn->killControllerTimer_.start(1);  // not the whole 10 s
    QTRY_COMPARE(disconnectedSpy.count(), 1);
    QCOMPARE(rig.backend->count(HelperCommand::executeTaskKill), 1);
    QCOMPARE(rig.openVpn.count(kRelease), 1);
    rig.openVpn.end();  // killed
    QTest::qWait(50);
    QCOMPARE(disconnectedSpy.count(), 1);
    QCOMPARE(rig.backend->count(HelperCommand::executeTaskKill), 1);
}

void TestOpenVPNConnection::testLateKillTimerRequestsAreDropped()
{
    RestartRig rig;
    OpenVPNConnection &conn = *rig.conn;

    // Queued by a run that has ended meanwhile.
    conn.currentState_ = OpenVPNConnection::STATUS_CONNECTED_TO_SOCKET;
    conn.armKillTimer();
    conn.currentState_ = OpenVPNConnection::STATUS_DISCONNECTED;
    QCoreApplication::processEvents();
    QVERIFY(!conn.killControllerTimer_.isActive());

    // Queued by an earlier run while a newer one is up.
    conn.currentState_ = OpenVPNConnection::STATUS_CONNECTED_TO_SOCKET;
    conn.armKillTimer();
    ++conn.runNumber_;
    QCoreApplication::processEvents();
    QVERIFY(!conn.killControllerTimer_.isActive());

    // An earlier run's "stop the timer" does not take the newer run's timer away; the run's own does.
    conn.disarmKillTimer();
    ++conn.runNumber_;
    conn.killControllerTimer_.start(OpenVPNConnection::KILL_TIMEOUT);
    QCoreApplication::processEvents();
    QVERIFY(conn.killControllerTimer_.isActive());
    conn.disarmKillTimer();
    QCoreApplication::processEvents();
    QVERIFY(!conn.killControllerTimer_.isActive());

    // Expires after its run ended: no kill, which could end a newer connector's process.
    conn.currentState_ = OpenVPNConnection::STATUS_DISCONNECTED;
    conn.killControllerTimer_.start(1);
    QTRY_VERIFY(!conn.killControllerTimer_.isActive());
    QCOMPARE(rig.backend->count(HelperCommand::executeTaskKill), 0);

    // Queued by a connector that is deleted before it is delivered.
    {
        std::unique_ptr<OpenVPNConnection> retired = rig.makeConnection();
        retired->currentState_ = OpenVPNConnection::STATUS_CONNECTED_TO_SOCKET;
        retired->armKillTimer();
    }
    QTest::qWait(20);
    QCOMPARE(rig.backend->count(HelperCommand::executeTaskKill), 0);
}

void TestOpenVPNConnection::testSocksUdpCancelAroundRestart_data()
{
    QTest::addColumn<QString>("when");
    QTest::addColumn<int>("releases");
    QTest::addColumn<int>("stops");
    QTest::newRow("in the first pause") << "first pause" << 0 << 1;
    QTest::newRow("before the restart, not acted on") << "before restart" << 1 << 2;
    QTest::newRow("between the restart and its pause") << "before pause" << 1 << 1;
    QTest::newRow("in the restart's pause") << "in pause" << 1 << 1;
}

void TestOpenVPNConnection::testSocksUdpCancelAroundRestart()
{
    QFETCH(QString, when);
    QFETCH(int, releases);
    QFETCH(int, stops);

    RestartRig rig;
    QSignalSpy disconnectedSpy(rig.conn.get(), &IConnection::disconnected);
    rig.openVpn.setAnswersBytecount(when != "first pause");
    START_RIG(rig);

    if (when == "first pause") {
        QTRY_COMPARE(rig.openVpn.count("bytecount 1"), 1);
        rig.conn->startDisconnect();
        rig.openVpn.say(kBytecountAnswer);  // would release it
    } else {
        QTRY_COMPARE(rig.openVpn.count(kRelease), 1);
        if (when == "before restart") {
            rig.conn->startDisconnect();
            QTRY_COMPARE(rig.openVpn.count(kSigTerm), 1);
        }
        rig.openVpn.say(kReconnectingLine);
        QVERIFY(rig.openVpn.sync());
        if (when == "before pause") {
            rig.conn->startDisconnect();
            QVERIFY(rig.openVpn.sync());
            QCOMPARE(rig.openVpn.count(kSigTerm), 0);  // OpenVPN takes it at the pause
        }
        rig.openVpn.say(kHoldLine);
        QVERIFY(rig.openVpn.sync());
        if (when == "in pause") {
            rig.conn->startDisconnect();
        }
        rig.openVpn.say(kBytecountAnswer);
    }
    QVERIFY(rig.openVpn.sync());
    QTRY_COMPARE(rig.openVpn.count(kSigTerm), stops);
    QCOMPARE(rig.openVpn.count(kRelease), releases);
    QVERIFY(rig.conn->killControllerTimer_.isActive());

    rig.openVpn.end();
    QTRY_COMPARE(disconnectedSpy.count(), 1);
    QTest::qWait(20);
    QCOMPARE(disconnectedSpy.count(), 1);
    QCOMPARE(rig.openVpn.connectionCount(), 1);
    QCOMPARE(rig.backend->count(HelperCommand::executeOpenVPNSocksUdp), 1);
    QVERIFY(!rig.conn->killControllerTimer_.isActive());
}

void TestOpenVPNConnection::testSocksUdpRestartWhileHelperRestarts()
{
    // The stop goes over the management connection: no helper is needed for it.
    RestartRig rig;
    QSignalSpy disconnectedSpy(rig.conn.get(), &IConnection::disconnected);
    START_RIG(rig);
    QTRY_COMPARE(rig.openVpn.count(kRelease), 1);
    rig.backend->setMode(ScriptedHelperBackend::Mode::kSilent);
    rig.openVpn.setEndsOnSigTerm(true);
    rig.openVpn.say(kReconnectingLine);
    rig.openVpn.say(kHoldLine);
    QTRY_COMPARE(disconnectedSpy.count(), 1);
    QCOMPARE(rig.openVpn.count(kSigTerm), 1);
    QCOMPARE(rig.openVpn.count(kRelease), 1);
    QCOMPARE(rig.backend->count(HelperCommand::executeTaskKill), 0);
}

void TestOpenVPNConnection::testSocksUdpUnconfirmedKillPrecedesNextLaunch()
{
    // It hangs while the helper restarts: the kill gets no answer, so it may still run. The next launch
    // (another connector's) ends it first. The macOS and Linux helpers do that before every launch.
    RestartRig rig;
    QSignalSpy disconnectedSpy(rig.conn.get(), &IConnection::disconnected);
    START_RIG(rig);
    QTRY_COMPARE(rig.openVpn.count(kRelease), 1);
    rig.openVpn.say(kReconnectingLine);
    QTRY_VERIFY(rig.conn->killControllerTimer_.isActive());
    rig.backend->setMode(ScriptedHelperBackend::Mode::kSilent);
    rig.conn->killControllerTimer_.start(1);
    QTRY_COMPARE(disconnectedSpy.count(), 1);
    rig.openVpn.end();

    rig.backend->setMode(ScriptedHelperBackend::Mode::kNormal);
    rig.conn = rig.makeConnection();
    dial(*rig.conn, rig.protocol);
    QTRY_COMPARE(rig.openVpn.count(kRelease), 2);
#ifdef Q_OS_WIN
    const QList<HelperCommand> expected{HelperCommand::executeOpenVPNSocksUdp, HelperCommand::executeTaskKill,
                                        HelperCommand::executeTaskKill, HelperCommand::executeOpenVPNSocksUdp};
    QCOMPARE(rig.backend->launchesAndKills(), expected);
#endif
}

void TestOpenVPNConnection::testSocksUdpWithOlderHelperIsNotLaunched()
{
    // The helper does not know the command: an error after the bounded retries, never the ordinary launch.
    RestartRig rig;
    QSignalSpy disconnectedSpy(rig.conn.get(), &IConnection::disconnected);
    QSignalSpy errorSpy(rig.conn.get(), &IConnection::error);
    rig.backend->setMode(ScriptedHelperBackend::Mode::kOlderVersion);
    START_RIG(rig);
    QTRY_COMPARE_WITH_TIMEOUT(errorSpy.count(), 1, 10000);
    QCOMPARE(errorSpy.first().first().value<ConnectError>(), ConnectError::kLocalProcessLaunchFailure);
    QCOMPARE(disconnectedSpy.count(), 0);
    QVERIFY(!rig.conn->isEndedByHelperRecovery());
    QCOMPARE(rig.backend->count(HelperCommand::executeOpenVPNSocksUdp), 3);
    QCOMPARE(rig.backend->count(HelperCommand::executeOpenVPN), 0);
    QCOMPARE(rig.openVpn.connectionCount(), 0);
}

void TestOpenVPNConnection::testUnansweredKillEndsWorker_data()
{
    QTest::addColumn<int>("protocol");
    QTest::addColumn<bool>("isRestart");
    QTest::addColumn<bool>("isWholeTimeout");
    const int udp = (int)types::Protocol::OPENVPN_UDP, tcp = (int)types::Protocol::OPENVPN_TCP;
    QTest::newRow("UDP over SOCKS, hangs in a restart, the whole 10 s") << udp << true << true;
    QTest::newRow("UDP over SOCKS, ignores the user's stop") << udp << false << false;
    QTest::newRow("TCP over SOCKS, ignores the user's stop") << tcp << false << false;
}

void TestOpenVPNConnection::testUnansweredKillEndsWorker()
{
    // Stage 2 review, P1: the kill gets no answer and OpenVPN never closes its management connection. The
    // connector's thread ended only with that connection, so its destructor waited without a limit.
    QFETCH(int, protocol);
    QFETCH(bool, isRestart);
    QFETCH(bool, isWholeTimeout);
    RestartRig rig{types::Protocol(protocol)};
    QSignalSpy disconnectedSpy(rig.conn.get(), &IConnection::disconnected);
    START_RIG(rig);
    QTRY_COMPARE(rig.openVpn.count(kRelease), 1);
    rig.backend->setMode(ScriptedHelperBackend::Mode::kSilent);
    if (isRestart) {
        rig.openVpn.say(kReconnectingLine);
    } else {
        rig.conn->startDisconnect();
    }
    QTRY_VERIFY(rig.conn->killControllerTimer_.isActive());
    if (!isWholeTimeout) {
        rig.conn->killControllerTimer_.start(1);
    }
    QTRY_COMPARE_WITH_TIMEOUT(rig.backend->count(HelperCommand::executeTaskKill), 1, 15000);
    QTRY_COMPARE_WITH_TIMEOUT(disconnectedSpy.count(), 1, 3000);
    QTRY_VERIFY_WITH_TIMEOUT(rig.conn->isFinished(), 2000);
    QTRY_VERIFY(!rig.openVpn.isConnected());  // closed by the connector
    QCOMPARE(rig.openVpn.count(kRelease), 1);
    QCOMPARE(disconnectedSpy.count(), 1);

    QElapsedTimer elapsed;
    elapsed.start();
    rig.conn.reset();
    QVERIFY(elapsed.elapsed() < 2000);
}

void TestOpenVPNConnection::testKilledRunLeavesNothingForTheNext()
{
    // The killed run leaves a read of its connection pending, and work queued after its end. Neither may reach
    // the next run of the same connector: it would read as that run's end, or go to its OpenVPN.
    RestartRig rig;
    QSignalSpy disconnectedSpy(rig.conn.get(), &IConnection::disconnected);
    START_RIG(rig);
    QTRY_COMPARE(rig.openVpn.count(kRelease), 1);
    rig.backend->setMode(ScriptedHelperBackend::Mode::kSilent);
    rig.openVpn.say(kReconnectingLine);
    QTRY_VERIFY(rig.conn->killControllerTimer_.isActive());
    rig.conn->killControllerTimer_.start(1);
    QTRY_COMPARE(disconnectedSpy.count(), 1);
    QTRY_VERIFY(rig.conn->isFinished());
    rig.conn->continueWithUserInput(PasswordResponse{"late-answer"});

    rig.backend->setMode(ScriptedHelperBackend::Mode::kNormal);
    dial(*rig.conn, rig.protocol);
    QTRY_COMPARE(rig.openVpn.count(kRelease), 2);
    QVERIFY(rig.openVpn.sync());
    QTest::qWait(50);
    QCOMPARE(disconnectedSpy.count(), 1);
    QVERIFY(!rig.conn->isDisconnected());
    QVERIFY(rig.conn->isRunning());
    QVERIFY(!rig.openVpn.hasCommandWith("late-answer"));
#ifdef Q_OS_WIN
    const QList<HelperCommand> expected{HelperCommand::executeOpenVPNSocksUdp, HelperCommand::executeTaskKill,
                                        HelperCommand::executeTaskKill, HelperCommand::executeOpenVPNSocksUdp};
    QCOMPARE(rig.backend->launchesAndKills(), expected);
#endif

    rig.openVpn.end();
    QTRY_COMPARE(disconnectedSpy.count(), 2);
}

void TestOpenVPNConnection::testEndedRunIsNotRevived()
{
    // A line being handled on the connection thread when the kill timer reports the end.
    RestartRig rig;
    OpenVPNConnection &conn = *rig.conn;
    QSignalSpy disconnectedSpy(&conn, &IConnection::disconnected);
    QSignalSpy errorSpy(&conn, &IConnection::error);
    conn.currentState_ = OpenVPNConnection::STATUS_CONNECTED;
    QVERIFY(conn.advanceState(OpenVPNConnection::STATUS_CONNECTED_TO_SOCKET));
    QVERIFY(!conn.isDisconnected());
    conn.setCurrentStateAndEmitDisconnected(OpenVPNConnection::STATUS_DISCONNECTED);
    QCOMPARE(disconnectedSpy.count(), 1);

    QVERIFY(!conn.advanceState(OpenVPNConnection::STATUS_CONNECTED));
    QVERIFY(conn.isDisconnected());
    conn.setCurrentStateAndEmitDisconnected(OpenVPNConnection::STATUS_DISCONNECTED);
    conn.setCurrentStateAndEmitError(OpenVPNConnection::STATUS_DISCONNECTED, ConnectError::kLocalProcessLaunchFailure);
    // Read just before the loop stopped: not acted on, and no further read is started.
    conn.stateVariables_.buffer.reset(new boost::asio::streambuf());
    std::ostream(conn.stateVariables_.buffer.get()) << ">LOG:1798231476,N,write UDP: No buffer space available (code=55)\n";
    conn.handleRead(boost::system::error_code(), 0);
    QCOMPARE(disconnectedSpy.count(), 1);
    QCOMPARE(errorSpy.count(), 0);
}

void TestOpenVPNConnection::testUdpWriteErrorEndsRun()
{
    // OpenVPN goes on after this error, but the connector reports the end: it must not wait for the process, and
    // must not leave it running either.
    RestartRig rig;
    QSignalSpy disconnectedSpy(rig.conn.get(), &IConnection::disconnected);
    START_RIG(rig);
    QTRY_COMPARE(rig.openVpn.count(kRelease), 1);
    rig.openVpn.say(">LOG:1798231476,N,write UDP: Unknown error (code=10065)");
    QTRY_COMPARE(disconnectedSpy.count(), 1);
    QTRY_VERIFY_WITH_TIMEOUT(rig.conn->isFinished(), 2000);
    QCOMPARE(rig.backend->count(HelperCommand::executeTaskKill), 1);
    QTest::qWait(20);
    QCOMPARE(disconnectedSpy.count(), 1);
    QVERIFY(!rig.conn->killControllerTimer_.isActive());
}

void TestOpenVPNConnection::testSleepDisconnectIsBounded()
{
    // ConnectionManager::blockingDisconnect before sleep: polls without an event loop, so no timer fires.
    RestartRig rig(types::Protocol::OPENVPN_TCP);
    START_RIG(rig);
    QTRY_COMPARE(rig.openVpn.count(kRelease), 1);
    rig.conn->startDisconnect();
    rig.conn->waitForDisconnect();
    QCOMPARE(rig.backend->count(HelperCommand::executeTaskKill), 0);  // its time is not up
    QVERIFY(!rig.conn->isDisconnected());

    rig.conn->killControllerTimer_.start(50);
    QElapsedTimer elapsed;
    elapsed.start();
    while (!rig.conn->isDisconnected() && elapsed.elapsed() < 3000) {
        QThread::msleep(10);
        rig.conn->waitForDisconnect();
    }
    QVERIFY(rig.conn->isDisconnected());
    QCOMPARE(rig.backend->count(HelperCommand::executeTaskKill), 1);
    QVERIFY(rig.conn->wait(2000));
}

void TestOpenVPNConnection::testDeletionBeforeTheEndIsBounded()
{
    // ConnectionManager::blockingDisconnect gives up after 10 s and the connector is deleted, perhaps before its
    // kill timer fired.
    RestartRig rig(types::Protocol::OPENVPN_TCP);
    START_RIG(rig);
    QTRY_COMPARE(rig.openVpn.count(kRelease), 1);
    rig.conn->startDisconnect();
    rig.conn->killControllerTimer_.start(100);
    QElapsedTimer elapsed;
    elapsed.start();
    rig.conn.reset();
    QVERIFY(elapsed.elapsed() < 3000);
    QCOMPARE(rig.backend->count(HelperCommand::executeTaskKill), 1);
}

void TestOpenVPNConnection::testKillDuringLaunchEndsTheLateProcess()
{
    // The user stops during a launch that outlasts the kill timer: the kill goes out first, then the launch
    // starts a process nobody would stop.
    RestartRig rig;
    QSignalSpy disconnectedSpy(rig.conn.get(), &IConnection::disconnected);
    rig.backend->hold(HelperCommand::executeOpenVPNSocksUdp);
    START_RIG(rig);
    QTRY_VERIFY(rig.backend->isHeldWaiting());
    rig.conn->startDisconnect();
    rig.conn->killControllerTimer_.start(1);
    QTRY_COMPARE(disconnectedSpy.count(), 1);
    rig.backend->release();
    QTRY_VERIFY_WITH_TIMEOUT(rig.conn->isFinished(), 2000);
    const QList<HelperCommand> expected{HelperCommand::executeTaskKill, HelperCommand::executeOpenVPNSocksUdp,
                                        HelperCommand::executeTaskKill};
    QCOMPARE(rig.backend->launchesAndKills(), expected);
    QTest::qWait(20);
    QCOMPARE(disconnectedSpy.count(), 1);
    QCOMPARE(rig.openVpn.connectionCount(), 0);
}

void TestOpenVPNConnection::testStopDuringManagementRetryEndsTheProcess_data()
{
    QTest::addColumn<int>("protocol");
    QTest::addColumn<QString>("deleted");
    const int udp = (int)types::Protocol::OPENVPN_UDP, tcp = (int)types::Protocol::OPENVPN_TCP;
    QTest::newRow("UDP over SOCKS, deleted while stopping") << udp << "while stopping";
    QTest::newRow("UDP over SOCKS, deleted after the thread ended") << udp << "after the thread ended";
    QTest::newRow("UDP over SOCKS, not deleted") << udp << "no";
    QTest::newRow("TCP over SOCKS, deleted after the thread ended") << tcp << "after the thread ended";
    QTest::newRow("TCP over SOCKS, not deleted") << tcp << "no";
}

void TestOpenVPNConnection::testStopDuringManagementRetryEndsTheProcess()
{
    // Stage 2 review, P4: launched, its management socket not reached, then a stop. The connection thread ended
    // and left the process to the kill timer, which is gone when the connector is deleted.
    QFETCH(int, protocol);
    QFETCH(QString, deleted);
    RestartRig rig{types::Protocol(protocol)};
    QSignalSpy disconnectedSpy(rig.conn.get(), &IConnection::disconnected);
    QSignalSpy errorSpy(rig.conn.get(), &IConnection::error);
    QVERIFY(rig.openVpn.makeUnreachable());
    rig.backend->setPort(rig.openVpn.port());
    dial(*rig.conn, rig.protocol);
    const auto launch = protocol == types::Protocol::OPENVPN_UDP ? HelperCommand::executeOpenVPNSocksUdp : HelperCommand::executeOpenVPN;
    QTRY_COMPARE(rig.backend->count(launch), 1);

    QElapsedTimer elapsed;
    elapsed.start();
    rig.conn->startDisconnect();
    if (deleted == "no") {
        QTRY_COMPARE(disconnectedSpy.count(), 1);
        QTRY_VERIFY(!rig.conn->killControllerTimer_.isActive());
        QTest::qWait(20);
        QCOMPARE(disconnectedSpy.count(), 1);
        QCOMPARE(errorSpy.count(), 0);
    } else {
        if (deleted == "after the thread ended") {
            QVERIFY(rig.conn->wait(8000));  // without an event loop
        }
        rig.conn.reset();
    }
    QVERIFY(elapsed.elapsed() < OpenVPNConnection::KILL_TIMEOUT);
    const QList<HelperCommand> expected{launch, HelperCommand::executeTaskKill};
    QCOMPARE(rig.backend->launchesAndKills(), expected);
    QCOMPARE(rig.openVpn.connectionCount(), 0);
}

void TestOpenVPNConnection::testStopBetweenManagementRetries()
{
    // The stop comes in the short wait before the next attempt (called directly: too short to aim at).
    for (const bool isKillTimerFirst : {false, true}) {
        RestartRig rig;
        OpenVPNConnection &conn = *rig.conn;
        QSignalSpy disconnectedSpy(&conn, &IConnection::disconnected);
        conn.currentState_ = OpenVPNConnection::STATUS_CONNECTING;
        conn.bStopThread_ = true;
        conn.isKillRequested_ = isKillTimerFirst;  // its kill is on the way: not another one
        conn.retryConnectToManagementSocket(boost::system::error_code());
        QCOMPARE(rig.backend->count(HelperCommand::executeTaskKill), isKillTimerFirst ? 0 : 1);
        QCOMPARE(disconnectedSpy.count(), 1);
        QVERIFY(conn.isDisconnected());
    }
}

void TestOpenVPNConnection::testKillTimerDuringTheUnreachableKill()
{
    // The kill timer expires while the connection thread's kill is on its way: no second kill, and the end is not
    // reported before the first is through. A new process launched in between would be the one it ends.
    RestartRig rig;
    QSignalSpy disconnectedSpy(rig.conn.get(), &IConnection::disconnected);
    QVERIFY(rig.openVpn.makeUnreachable());
    rig.backend->setPort(rig.openVpn.port());
    rig.backend->hold(HelperCommand::executeTaskKill);
    dial(*rig.conn, rig.protocol);
    QTRY_COMPARE(rig.backend->count(HelperCommand::executeOpenVPNSocksUdp), 1);
    rig.conn->startDisconnect();
    QTRY_VERIFY(rig.backend->isHeldWaiting());
    rig.conn->onKillControllerTimer();  // directly: the thread's queued stop of the timer could come before it
    QTest::qWait(20);
    QCOMPARE(rig.backend->count(HelperCommand::executeTaskKill), 0);
    QCOMPARE(disconnectedSpy.count(), 0);
    QVERIFY(!rig.conn->isDisconnected());
    rig.backend->release();
    QTRY_COMPARE(disconnectedSpy.count(), 1);
    QCOMPARE(rig.backend->count(HelperCommand::executeTaskKill), 1);
}

void TestOpenVPNConnection::testUnansweredKillDuringManagementRetry()
{
    // The helper restarts at that moment: the kill is unconfirmed, so another connector's launch is preceded by
    // one, and nothing of the old connector ends the new process.
    RestartRig rig;
    QVERIFY(rig.openVpn.makeUnreachable());
    rig.backend->setPort(rig.openVpn.port());
    dial(*rig.conn, rig.protocol);
    QTRY_COMPARE(rig.backend->count(HelperCommand::executeOpenVPNSocksUdp), 1);
    rig.backend->setMode(ScriptedHelperBackend::Mode::kSilent);
    rig.conn->startDisconnect();
    std::unique_ptr<OpenVPNConnection> retired = std::move(rig.conn);
    QVERIFY(retired->wait(8000));
    QCOMPARE(rig.backend->count(HelperCommand::executeTaskKill), 1);

    rig.backend->setMode(ScriptedHelperBackend::Mode::kNormal);
    rig.conn = rig.makeConnection();
    QSignalSpy disconnectedSpy(rig.conn.get(), &IConnection::disconnected);
    START_RIG(rig);
    QTRY_COMPARE(rig.openVpn.count(kRelease), 1);
#ifdef Q_OS_WIN
    const QList<HelperCommand> expected{HelperCommand::executeOpenVPNSocksUdp, HelperCommand::executeTaskKill,
                                        HelperCommand::executeTaskKill, HelperCommand::executeOpenVPNSocksUdp};
#else
    const QList<HelperCommand> expected{HelperCommand::executeOpenVPNSocksUdp, HelperCommand::executeTaskKill,
                                        HelperCommand::executeOpenVPNSocksUdp};
#endif
    QCOMPARE(rig.backend->launchesAndKills(), expected);

    // The old connector's timer expires late, then the connector is deleted.
    retired->killControllerTimer_.start(1);
    QTRY_VERIFY(!retired->killControllerTimer_.isActive());
    retired.reset();
    QTest::qWait(20);
    QCOMPARE(rig.backend->launchesAndKills(), expected);
    QCOMPARE(disconnectedSpy.count(), 0);
    QVERIFY(rig.conn->isRunning());
}

void TestOpenVPNConnection::testUnreachableManagementEndsTheProcess()
{
    // No stop: the connector gives up after the whole 20 s.
    RestartRig stopped;
    stopped.conn->stateVariables_.elapsedTimer.start();
    RestartRig rig;
    QSignalSpy disconnectedSpy(rig.conn.get(), &IConnection::disconnected);
    QSignalSpy errorSpy(rig.conn.get(), &IConnection::error);
    QVERIFY(rig.openVpn.makeUnreachable());
    rig.backend->setPort(rig.openVpn.port());
    dial(*rig.conn, rig.protocol);
    QTRY_COMPARE_WITH_TIMEOUT(errorSpy.count(), 1, OpenVPNConnection::MAX_WAIT_OPENVPN_ON_START + 10000);
    QCOMPARE(errorSpy.first().first().value<ConnectError>(), ConnectError::kLocalProcessNotResponding);
    const QList<HelperCommand> expected{HelperCommand::executeOpenVPNSocksUdp, HelperCommand::executeTaskKill};
    QCOMPARE(rig.backend->launchesAndKills(), expected);
    QVERIFY(rig.conn->wait(2000));
    QCOMPARE(disconnectedSpy.count(), 0);

    // An attempt that was under way when the stop came fails after the limit: the stop is reported, not the
    // timeout. ConnectionManager ignores errors while it stops, and would go on waiting for disconnected().
    QSignalSpy stoppedSpy(stopped.conn.get(), &IConnection::disconnected);
    QSignalSpy stoppedErrorSpy(stopped.conn.get(), &IConnection::error);
    QVERIFY(stopped.conn->stateVariables_.elapsedTimer.elapsed() > OpenVPNConnection::MAX_WAIT_OPENVPN_ON_START);
    stopped.conn->currentState_ = OpenVPNConnection::STATUS_CONNECTING;
    stopped.conn->bStopThread_ = true;
    stopped.conn->funcConnectToOpenVPN(boost::asio::error::make_error_code(boost::asio::error::connection_refused));
    QCOMPARE(stoppedSpy.count(), 1);
    QCOMPARE(stoppedErrorSpy.count(), 0);
    QCOMPARE(stopped.backend->count(HelperCommand::executeTaskKill), 1);
}

void TestOpenVPNConnection::testStopDuringCleanupWins_data()
{
    QTest::addColumn<QString>("failure");
    QTest::addColumn<bool>("isStopped");
    QTest::addColumn<bool>("isError");  // without a stop
    QTest::newRow("management timeout, stopped") << "management timeout" << true << true;  // the whole 20 s
    // The timeout without a stop: testUnreachableManagementEndsTheProcess
    for (const bool isStopped : {false, true}) {
        const char *suffix = isStopped ? ", stopped" : ", not stopped";
#ifdef Q_OS_WIN
        QTest::addRow("another peer%s", suffix) << "another peer" << isStopped << true;
#endif
        QTest::addRow("rejected launch%s", suffix) << "rejected launch" << isStopped << true;
        QTest::addRow("UDP write error%s", suffix) << "write UDP: Unknown error (code=10065)" << isStopped << false;
        QTest::addRow("local proxy refuses%s", suffix)
            << "connect to [AF_INET]127.0.0.1:1194 failed: Connection refused" << isStopped << false;
    }
}

void TestOpenVPNConnection::testStopDuringCleanupWins()
{
    // Stage 2 review, P5: a stop while the failed run waits for the helper. The run ended with an error, which
    // ConnectionManager ignores while it stops.
    QFETCH(QString, failure);
    QFETCH(bool, isStopped);
    QFETCH(bool, isError);
    const bool isLaunch = failure == "rejected launch";
    RestartRig rig;
    QSignalSpy disconnectedSpy(rig.conn.get(), &IConnection::disconnected);
    QSignalSpy errorSpy(rig.conn.get(), &IConnection::error);
    rig.backend->hold(isLaunch ? HelperCommand::executeOpenVPNSocksUdp : HelperCommand::executeTaskKill);
    if (failure == "management timeout") {
        QVERIFY(rig.openVpn.makeUnreachable());
        rig.backend->setPort(rig.openVpn.port());
        dial(*rig.conn, rig.protocol);
    } else {
        if (isLaunch) {
            rig.backend->setMode(ScriptedHelperBackend::Mode::kRejected);
        } else if (failure == "another peer") {
            rig.backend->setMode(ScriptedHelperBackend::Mode::kPeerMismatch);
        }
        START_RIG(rig);
        if (!isLaunch && failure != "another peer") {
            QTRY_COMPARE(rig.openVpn.count(kRelease), 1);
            rig.openVpn.say(">LOG:1798231476,N," + failure.toUtf8());
        }
    }
    QTRY_VERIFY_WITH_TIMEOUT(rig.backend->isHeldWaiting(), OpenVPNConnection::MAX_WAIT_OPENVPN_ON_START + 10000);
    QVERIFY(!rig.conn->isDisconnected());
    if (isStopped) {
        QCoreApplication::sendPostedEvents(rig.conn.get());  // the cleanup's own stop of the timer, before it starts
        rig.conn->startDisconnect();
        if (!isLaunch && failure != "management timeout") {
            // The helper takes longer than the kill timer. (In the other row the end stops the running timer.)
            rig.conn->onKillControllerTimer();
            QVERIFY(!rig.conn->isDisconnected());
        }
    }
    rig.backend->release();
    QTRY_VERIFY_WITH_TIMEOUT(rig.conn->isFinished(), 3000);
    QTest::qWait(20);
    QCOMPARE(rig.backend->count(HelperCommand::executeTaskKill), isLaunch ? 0 : 1);
    QCOMPARE(disconnectedSpy.count(), isStopped || !isError ? 1 : 0);
    QCOMPARE(errorSpy.count(), isStopped || !isError ? 0 : 1);
    QVERIFY(!rig.conn->killControllerTimer_.isActive());
    if (failure == "another peer") {
        QCOMPARE(rig.openVpn.commandCount(), 0);  // nothing was sent to it
    }
}

void TestOpenVPNConnection::testStopAndFailureAtOnce()
{
    // The stop and the failure's report on their two threads at the same moment: disconnected() in either order,
    // from the report (the stop came first) or from the stop (the run had ended).
    RestartRig rig;
    OpenVPNConnection &conn = *rig.conn;
    std::atomic<int> disconnectedCount{0};
    connect(&conn, &IConnection::disconnected, &conn, [&]() { ++disconnectedCount; }, Qt::DirectConnection);
    for (int i = 0; i < 5000; ++i) {
        disconnectedCount = 0;
        conn.runLoop_ = std::make_unique<OpenVPNConnection::RunLoop>();
        conn.bStopThread_ = false;
        conn.currentState_ = OpenVPNConnection::STATUS_CONNECTING;
        std::atomic<int> readyCount{0};
        const auto meet = [&]() { ++readyCount; while (readyCount < 2) {} };
        std::thread failing([&]() {
            meet();
            conn.setCurrentStateAndEmitError(OpenVPNConnection::STATUS_DISCONNECTED, ConnectError::kLocalProcessNotResponding);
        });
        meet();
        conn.startDisconnect();
        failing.join();
        QCOMPARE(disconnectedCount.load(), 1);
    }

    // The moment is too short to be hit every time: also that each of the two waits while the other is at it.
    bool isEndedMeanwhile = false;
    conn.bStopThread_ = false;
    conn.currentState_ = OpenVPNConnection::STATUS_CONNECTING;
    std::unique_lock<std::mutex> lock(conn.runEndMutex_);
    std::thread failing([&]() {
        conn.setCurrentStateAndEmitError(OpenVPNConnection::STATUS_DISCONNECTED, ConnectError::kLocalProcessNotResponding);
    });
    QThread::msleep(100);
    isEndedMeanwhile = conn.isDisconnected();
    lock.unlock();
    failing.join();
    QVERIFY(!isEndedMeanwhile);
    QVERIFY(conn.isDisconnected());

    disconnectedCount = 0;
    lock.lock();
    std::thread stopping([&]() { conn.startDisconnect(); });  // the run has ended: it only answers
    QThread::msleep(100);
    const int countMeanwhile = disconnectedCount;
    lock.unlock();
    stopping.join();
    QCOMPARE(countMeanwhile, 0);
    QCOMPARE(disconnectedCount.load(), 1);
}

void TestOpenVPNConnection::testManagerStopDuringCleanupFinishes_data()
{
    QTest::addColumn<QString>("failure");
    QTest::addColumn<bool>("isStopped");
    QTest::newRow("management timeout, stopped") << "management timeout" << true;  // the whole 20 s
#ifdef Q_OS_WIN
    QTest::newRow("another peer, not stopped") << "another peer" << false;
    QTest::newRow("another peer, stopped") << "another peer" << true;
#endif
    QTest::newRow("rejected launch, not stopped") << "rejected launch" << false;
    QTest::newRow("rejected launch, stopped") << "rejected launch" << true;
}

void TestOpenVPNConnection::testManagerStopDuringCleanupFinishes()
{
    // P5 through the app's ConnectionManager: the user's stop is finished once and nothing is dialed again. The
    // rows without a stop show that this setup dials again after the same failure.
    QFETCH(QString, failure);
    QFETCH(bool, isStopped);
    const bool isLaunch = failure == "rejected launch";
    ManagerRig m;
    QSignalSpy disconnectedSpy(&m.manager, &ConnectionManager::disconnected);
    QSignalSpy errorSpy(&m.manager, &ConnectionManager::errorDuringConnection);
    if (failure == "management timeout") {
        QVERIFY(m.rig.openVpn.makeUnreachable());
    } else {
        QVERIFY2(m.rig.openVpn.listen(), qPrintable(m.rig.openVpn.errorString()));
        m.rig.backend->setMode(isLaunch ? ScriptedHelperBackend::Mode::kRejected : ScriptedHelperBackend::Mode::kPeerMismatch);
    }
    m.rig.backend->setPort(m.rig.openVpn.port());
    m.rig.backend->hold(isLaunch ? HelperCommand::executeOpenVPN : HelperCommand::executeTaskKill);

    ConnectRequest request;
    request.bli = QSharedPointer<FakeLocationInfo>::create();
    m.manager.clickConnect(request);
    QTRY_VERIFY_WITH_TIMEOUT(m.rig.backend->isHeldWaiting(), OpenVPNConnection::MAX_WAIT_OPENVPN_ON_START + 10000);
    QCOMPARE(m.factory->count(), 1);
    if (!isStopped) {
        m.rig.backend->release();
        QTRY_VERIFY(m.factory->count() > 1);
        m.manager.clickDisconnect();
        QTRY_VERIFY(m.manager.isDisconnected());
        return;
    }

    m.manager.clickDisconnect();
    QVERIFY(m.manager.isDisconnectInFlight());
    m.rig.backend->release();
    QTRY_COMPARE(disconnectedSpy.count(), 1);
    QVERIFY(m.manager.isDisconnected());
    QVERIFY(!m.manager.isDisconnectInFlight());
    QTest::qWait(300);
    QCOMPARE(disconnectedSpy.count(), 1);
    QCOMPARE(disconnectedSpy.first().first().value<DISCONNECT_REASON>(), DISCONNECTED_BY_USER);
    QCOMPARE(errorSpy.count(), 0);
    QCOMPARE(m.factory->count(), 1);
    QCOMPARE(m.rig.backend->count(HelperCommand::executeOpenVPN), 1);
    QCOMPARE(m.rig.backend->count(HelperCommand::executeTaskKill), isLaunch ? 0 : 1);
    QVERIFY(m.manager.isDisconnected());
}

// ---------------------------------------------------------------------------------------------------------
// OpenVPN TCP through the user's proxy, whose own connection is gone for a while (live tests E6T, E6T-AO):
// the proxy accepts each connection and resets it about two seconds later, before the VPN server says
// anything. The app's ConnectionManager, the manual mode and the real connector; the proxy, the helper and
// OpenVPN are scripted.
// ---------------------------------------------------------------------------------------------------------

namespace {

// A SOCKS5 proxy as far as the app's check of it goes: it answers the greeting.
class GreetingSocksProxy
{
public:
    GreetingSocksProxy()
    {
        QObject::connect(&server_, &QTcpServer::newConnection, &server_, [this]() {
            QTcpSocket *socket = server_.nextPendingConnection();
            QObject::connect(socket, &QTcpSocket::readyRead, socket, [this, socket]() {
                socket->readAll();
                socket->write(reply_);
            });
        });
    }
    bool listen() { return server_.listen(QHostAddress::LocalHost, 0); }
    quint16 port() const { return server_.serverPort(); }
    // "None of your methods": it wants a login now.
    void refuse() { reply_ = QByteArray("\x05\xff", 2); }

private:
    QTcpServer server_;
    QByteArray reply_ = QByteArray("\x05\x00", 2);
};

struct TcpRecoveryRig
{
    class Factory : public FakeConnectionFactory
    {
    public:
        explicit Factory(RestartRig &rig) : rig_(rig) {}
        IConnection *createConnection(types::Protocol protocol, QObject *parent, const ConnectRequest &request) override
        {
            protocols << protocol;
            proxies << request.proxySettings;
            OpenVpnSessionParams params = makeSessionParams();
            params.proxySettings = request.proxySettings;
            last = new OpenVPNConnection(parent, &rig_.helper, protocol, params);
#ifndef Q_OS_WIN
            TestOpenVPNConnection::useManagementSocket(*last, rig_.openVpn.socketPath());
#endif
            return last;
        }
        int count() const { return protocols.count(); }

        QPointer<OpenVPNConnection> last;
        QList<types::Protocol> protocols;
        QList<types::ProxySettings> proxies;

    private:
        RestartRig &rig_;
    };

    // The user's own choice of OpenVPN TCP, on a location with three servers.
    class ManualTcp : public IConnectionAttemptStrategyFactory
    {
    public:
        IConnectionAttemptStrategy *createStrategy(QSharedPointer<locationsmodel::BaseLocationInfo>, const types::ConnectionSettings &,
                                                   const api_responses::PortMap &, const types::ProxySettings &, const QString &, bool,
                                                   bool, bool, bool) override
        {
            QVector<QSharedPointer<const locationsmodel::BaseNode>> nodes;
            for (int i = 1; i <= 3; ++i) {
                const QString ip = QString("10.0.0.%1").arg(i);
                nodes << QSharedPointer<const locationsmodel::BaseNode>(
                    new locationsmodel::ApiLocationNode({ip, ip, ip}, QString("node%1").arg(i), 1, "key", false, 100 + i));
            }
            api_responses::PortItem item;
            item.protocol = types::Protocol::OPENVPN_TCP;
            item.heading = "TCP";
            item.use = "ip";
            item.ports = {443};
            api_responses::PortMap portMap;
            portMap.items() << item;
            return new ManualConnectionAttemptStrategy(
                QSharedPointer<locationsmodel::MutableLocationInfo>::create(LocationID::createApiLocationId(1, "City", "Nick"), "Location",
                                                                            nodes, 0, "dns.host", ""),
                types::ConnectionSettings(types::Protocol::OPENVPN_TCP, 443, false), portMap, "");
        }
    };

    TcpRecoveryRig()
        : rig(types::Protocol::OPENVPN_TCP),
          factory(new Factory(rig)),
          dns(nullptr, &rig.helper, new FakePlatformPolicy(), new FakeCtrldManager()),
          manager(nullptr, &network, &dns, factory, new FakePlatformPolicy(), new ManualTcp(), new FakeSleepEvents())
    {
        rig.openVpn.setEndsOnSigTerm(true);
    }
    ~TcpRecoveryRig() { rig.backend->release(); }

    void state(const QByteArray &fields) { rig.openVpn.say(">STATE:1798530525," + fields); }
    void log(const QByteArray &text) { rig.openVpn.say(">LOG:1798530525," + text); }
    void connecting()
    {
        state("TCP_CONNECT,,,,,,");
        state("WAIT,,,,,,");
    }
    void answered()
    {
        state("AUTH,,,,,,");
        log(",TLS: Initial packet from [AF_INET]10.0.0.1:443, sid=daf4a9c9 7f4db629");
    }
    // OpenVPN reports the end of its connection and pauses before it dials again by itself.
    void restarts(const QByteArray &reason)
    {
        log("I,SIGUSR1[soft," + reason + "] received, process restarting");
        state("RECONNECTING," + reason + ",,,,,");
        rig.openVpn.say(kHoldLine);
    }
    void reset()
    {
        log("N,Connection reset, restarting [0]");
        restarts("connection-reset");
    }

    RestartRig rig;
    GreetingSocksProxy proxy;
    FakeNetworkDetectionManager network;
    Factory *factory;  // the manager's
    DnsConfigurator dns;
    ConnectionManager manager;
};

AdapterGatewayInfo tunnelAdapter()
{
    AdapterGatewayInfo info;
    info.setAdapterName("tun0");
    info.addGatewayIp(types::IpAddress("10.0.0.1"));
    return info;
}

} // namespace

#define START_TCP_SESSION(m, isProxied)                                                                      \
    QVERIFY((m).proxy.listen());                                                                             \
    QVERIFY2((m).rig.openVpn.listen(), qPrintable((m).rig.openVpn.errorString()));                           \
    (m).rig.backend->setPort((m).rig.openVpn.port());                                                        \
    ConnectRequest request;                                                                                  \
    request.bli = QSharedPointer<FakeLocationInfo>::create();                                                \
    if (isProxied) {                                                                                         \
        request.proxySettings = types::ProxySettings(PROXY_OPTION_SOCKS, "127.0.0.1", (m).proxy.port(), "", ""); \
    }                                                                                                        \
    QSignalSpy errorSpy(&(m).manager, &ConnectionManager::errorDuringConnection);                            \
    QSignalSpy disconnectedSpy(&(m).manager, &ConnectionManager::disconnected);                              \
    /* The window answers this one with "Manual connection mode failed. Switch to Auto?" */                  \
    QSignalSpy switchToAutoSpy(&(m).manager, &ConnectionManager::protocolStatusChanged);                     \
    (m).manager.clickConnect(request);                                                                       \
    QTRY_COMPARE((m).rig.openVpn.count(kRelease), 1)

#define MAKE_CONNECTED(m)                                                                                    \
    (m).connecting();                                                                                        \
    (m).answered();                                                                                          \
    QVERIFY((m).rig.openVpn.sync());                                                                         \
    emit (m).factory->last->connected(tunnelAdapter());                                                      \
    QTRY_COMPARE((m).manager.state_, ConnectionManager::State::kConnected)

// The next OpenVPN process is released: attempt number `number` of the session dials.
#define WAIT_FOR_ATTEMPT(m, number)                                                                          \
    QTRY_COMPARE((m).factory->count(), number);                                                              \
    QTRY_COMPARE((m).rig.openVpn.connectionCount(), number);                                                 \
    QTRY_VERIFY((m).rig.openVpn.count(kRelease) >= number)

// The wait runs out.
#define END_THE_WAIT(m)                                                                                      \
    QVERIFY((m).manager.connectTimer_.isActive());                                                           \
    (m).manager.connectTimer_.stop();                                                                        \
    (m).manager.onConnectTrigger()

void TestOpenVPNConnection::testTcpRecoveryWaitsAndRetries()
{
    TcpRecoveryRig m;
    START_TCP_SESSION(m, true);
    MAKE_CONNECTED(m);

    m.reset();  // the outage begins; the first attempt follows at once, as before
    int attempt = 2;
    for (int wait : {5000, 10000, 20000, 30000, 30000}) {
        WAIT_FOR_ATTEMPT(m, attempt);
        m.connecting();
        m.reset();
        QTRY_VERIFY(m.manager.connectTimer_.isActive());
        QCOMPARE(m.manager.connectTimer_.interval(), wait);
        QCOMPARE(m.manager.state_, ConnectionManager::State::kReconnecting);
        QVERIFY(m.manager.timerReconnection_.isActive());
        QVERIFY(!m.manager.connector_);
        QCOMPARE(m.factory->count(), attempt);
        END_THE_WAIT(m);
        ++attempt;
    }
    WAIT_FOR_ATTEMPT(m, attempt);
    MAKE_CONNECTED(m);

    QCOMPARE(errorSpy.count() + disconnectedSpy.count(), 0);
    QCOMPARE(switchToAutoSpy.count(), 0);
    QVERIFY(!m.manager.timerReconnection_.isActive());
    for (int i = 0; i < m.factory->count(); ++i) {
        QCOMPARE(m.factory->protocols[i], types::Protocol(types::Protocol::OPENVPN_TCP));
        QCOMPARE(m.factory->proxies[i], request.proxySettings);
    }
    m.manager.clickDisconnect();
    QTRY_VERIFY(m.manager.isDisconnected());
}

void TestOpenVPNConnection::testTcpRecoveryRetriesOnlySilentResets_data()
{
    QTest::addColumn<QList<QByteArray>>("lines");  // after the proxy accepted the connection
    QTest::addColumn<QByteArray>("reason");
    QTest::addColumn<bool>("isProxied");
    QTest::addColumn<bool>("wasConnected");
    QTest::addColumn<bool>("isRetried");
    const QByteArray wait = ">STATE:1798530525,WAIT,,,,,,";
    const QByteArray auth = ">STATE:1798530525,AUTH,,,,,,";
    const QByteArray resetLine = ">LOG:1798530525,N,Connection reset, restarting [0]";
    using Lines = QList<QByteArray>;
    QTest::newRow("reset, the server said nothing") << Lines{wait, resetLine} << QByteArray("connection-reset") << true << true << true;
    QTest::newRow("reset after the server's answer") << Lines{wait, auth, resetLine} << QByteArray("connection-reset") << true << true << false;
    QTest::newRow("reset after the server's first packet")
        << Lines{wait, ">LOG:1798530525,,TLS: Initial packet from [AF_INET]10.0.0.1:443, sid=daf4a9c9 7f4db629", resetLine}
        << QByteArray("connection-reset") << true << true << false;
    QTest::newRow("something else than the server answers")
        << Lines{wait, ">LOG:1798530525,W,WARNING: Bad encapsulated packet length from peer (18516), which must be > 0 and <= 1768", resetLine}
        << QByteArray("connection-reset") << true << true << false;
    QTest::newRow("certificate")
        << Lines{wait, auth, ">LOG:1798530525,N,VERIFY ERROR: depth=0, error=certificate has expired: CN=node1",
                 ">LOG:1798530525,N,TLS Error: TLS handshake failed"}
        << QByteArray("tls-error") << true << true << false;
    QTest::newRow("the proxy refuses") << Lines{">LOG:1798530525,N,recv_socks_reply: Socks proxy returned bad reply"}
                                       << QByteArray("socks-error") << true << true << false;
    QTest::newRow("another reason than a reset") << Lines{wait} << QByteArray("ping-restart") << true << true << false;
    QTest::newRow("no proxy") << Lines{wait, resetLine} << QByteArray("connection-reset") << false << true << false;
    QTest::newRow("the user's own connect") << Lines{wait, resetLine} << QByteArray("connection-reset") << true << false << false;
}

void TestOpenVPNConnection::testTcpRecoveryRetriesOnlySilentResets()
{
    // What is not retried ends as before: after a second attempt, with the question about the automatic mode.
    QFETCH(QList<QByteArray>, lines);
    QFETCH(QByteArray, reason);
    QFETCH(bool, isProxied);
    QFETCH(bool, wasConnected);
    QFETCH(bool, isRetried);
    TcpRecoveryRig m;
    START_TCP_SESSION(m, isProxied);
    int attempt = 1;
    if (wasConnected) {
        MAKE_CONNECTED(m);
        m.reset();
        attempt = 2;
    }
    for (int i = 0; i < 2; ++i, ++attempt) {
        WAIT_FOR_ATTEMPT(m, attempt);
        m.state("TCP_CONNECT,,,,,,");
        for (const QByteArray &line : lines) {
            m.rig.openVpn.say(line);
        }
        m.restarts(reason);
        if (isRetried) {
            QTRY_VERIFY(m.manager.connectTimer_.isActive());
            END_THE_WAIT(m);
        }
    }
    if (isRetried) {
        WAIT_FOR_ATTEMPT(m, attempt);
        QCOMPARE(disconnectedSpy.count() + switchToAutoSpy.count(), 0);
        m.manager.clickDisconnect();
        QTRY_VERIFY(m.manager.isDisconnected());
        return;
    }
    QTRY_COMPARE(disconnectedSpy.count(), 1);
    QCOMPARE(disconnectedSpy.first().first().value<DISCONNECT_REASON>(), DISCONNECTED_ITSELF);
    QCOMPARE(switchToAutoSpy.count(), 1);
    QCOMPARE(errorSpy.count(), 0);
    QCOMPARE(m.factory->count(), attempt - 1);
    QVERIFY(!m.manager.connectTimer_.isActive());
    QVERIFY(!m.manager.timerReconnection_.isActive());
}

void TestOpenVPNConnection::testTcpRecoveryStopsOnPermanentError_data()
{
    QTest::addColumn<bool>("isProxyRefusal");
    QTest::newRow("the proxy wants a login now") << true;
    QTest::newRow("the VPN server refuses the account") << false;
}

void TestOpenVPNConnection::testTcpRecoveryStopsOnPermanentError()
{
    QFETCH(bool, isProxyRefusal);
    TcpRecoveryRig m;
    START_TCP_SESSION(m, true);
    MAKE_CONNECTED(m);
    m.reset();
    WAIT_FOR_ATTEMPT(m, 2);
    m.connecting();
    m.reset();
    QTRY_VERIFY(m.manager.connectTimer_.isActive());
    if (isProxyRefusal) {
        m.proxy.refuse();
        END_THE_WAIT(m);
        QTRY_COMPARE(errorSpy.count(), 1);
        QCOMPARE(errorSpy.first().first().value<ConnectError>(), ConnectError::kProxyHandshakeFailed);
        QCOMPARE(m.factory->count(), 3);
    } else {
        // Two attempts, as in any manual connection that asks for no credentials.
        END_THE_WAIT(m);
        for (int attempt : {3, 4}) {
            WAIT_FOR_ATTEMPT(m, attempt);
            m.connecting();
            m.answered();
            m.rig.openVpn.say(">PASSWORD:Verification Failed: 'Auth'");
        }
        QTRY_COMPARE(disconnectedSpy.count(), 1);
        QCOMPARE(m.factory->count(), 4);
    }
    QTRY_VERIFY(m.manager.isDisconnected());
    QVERIFY(!m.manager.connectTimer_.isActive());
    QVERIFY(!m.manager.timerReconnection_.isActive());
}

void TestOpenVPNConnection::testTcpRecoveryCancelledByDisconnect_data()
{
    QTest::addColumn<bool>("isDialing");
    QTest::newRow("during the wait") << false;
    QTest::newRow("while the retry dials") << true;
}

void TestOpenVPNConnection::testTcpRecoveryCancelledByDisconnect()
{
    QFETCH(bool, isDialing);
    TcpRecoveryRig m;
    START_TCP_SESSION(m, true);
    MAKE_CONNECTED(m);
    m.reset();
    WAIT_FOR_ATTEMPT(m, 2);
    m.connecting();
    m.reset();
    QTRY_VERIFY(m.manager.connectTimer_.isActive());
    int attempts = 2;
    if (isDialing) {
        END_THE_WAIT(m);
        WAIT_FOR_ATTEMPT(m, 3);
        m.connecting();
        QVERIFY(m.rig.openVpn.sync());
        attempts = 3;
    }
    m.manager.clickDisconnect();
    QTRY_COMPARE(disconnectedSpy.count(), 1);
    QCOMPARE(disconnectedSpy.first().first().value<DISCONNECT_REASON>(), DISCONNECTED_BY_USER);
    QTest::qWait(100);
    QVERIFY(m.manager.isDisconnected());
    QVERIFY(!m.manager.connectTimer_.isActive());
    QVERIFY(!m.manager.timerReconnection_.isActive());
    QCOMPARE(m.factory->count(), attempts);
    QCOMPARE(disconnectedSpy.count(), 1);
    QCOMPARE(errorSpy.count() + switchToAutoSpy.count(), 0);
}

void TestOpenVPNConnection::testTcpRecoveryKeepsOneDeadline()
{
    // No retry starts at or after the hour's end, and no failure moves it.
    TcpRecoveryRig m;
    START_TCP_SESSION(m, true);
    MAKE_CONNECTED(m);
    m.reset();
    WAIT_FOR_ATTEMPT(m, 2);
    m.connecting();
    m.reset();
    QTRY_VERIFY(m.manager.connectTimer_.isActive());
    m.manager.timerReconnection_.start(9 * 1000);  // as if most of the hour had passed; the next wait is 10 s
    END_THE_WAIT(m);
    WAIT_FOR_ATTEMPT(m, 3);
    m.connecting();
    m.reset();
    QTRY_VERIFY(m.manager.isDisconnected());
    QCOMPARE(m.factory->count(), 3);
    QCOMPARE(errorSpy.count(), 1);
    QCOMPARE(errorSpy.first().first().value<ConnectError>(), ConnectError::kTransientTunnelFailure);
    QCOMPARE(switchToAutoSpy.count() + disconnectedSpy.count(), 0);
    QVERIFY(!m.manager.connectTimer_.isActive());
}

void TestOpenVPNConnection::testTcpRecoveryTakesTheNextServer()
{
    // One server may be the one that is gone. Also after a failure of another kind, which does not add up
    // with the resets to the end of the connection.
    TcpRecoveryRig m;
    START_TCP_SESSION(m, true);
    MAKE_CONNECTED(m);
    m.reset();
    WAIT_FOR_ATTEMPT(m, 2);
    QString server = m.manager.currentConnectionDescr_.ip;
    for (int attempt : {2, 3, 4, 5}) {
        WAIT_FOR_ATTEMPT(m, attempt);
        if (attempt > 2) {
            QVERIFY(m.manager.currentConnectionDescr_.ip != server);
            server = m.manager.currentConnectionDescr_.ip;
        }
        m.connecting();
        if (attempt == 3) {
            m.answered();
            m.reset();  // not retried by the wait, but it is the first of its kind: the next one follows at once
            continue;
        }
        m.reset();
        QTRY_VERIFY(m.manager.connectTimer_.isActive());
        END_THE_WAIT(m);
    }
    WAIT_FOR_ATTEMPT(m, 6);
    QCOMPARE(disconnectedSpy.count() + errorSpy.count() + switchToAutoSpy.count(), 0);
    m.manager.clickDisconnect();
    QTRY_VERIFY(m.manager.isDisconnected());
}

// The same outage, but the proxy neither resets nor answers (live tests E9T, E9N): the attempt ends when the
// app's own 30 s are over.
#define TIME_IS_OVER(m)                                                                                      \
    QVERIFY((m).rig.openVpn.sync());                                                                         \
    QVERIFY((m).manager.connectingTimer_.isActive());                                                        \
    QCOMPARE((m).manager.connectingTimer_.interval(), 30 * 1000);                                            \
    (m).manager.connectingTimer_.stop();                                                                     \
    (m).manager.onConnectingTimeout()

void TestOpenVPNConnection::testTcpSilenceWaitsAndRetries_data()
{
    QTest::addColumn<bool>("isMixed");
    QTest::newRow("silence only") << false;
    QTest::newRow("silence and resets in turn") << true;
}

void TestOpenVPNConnection::testTcpSilenceWaitsAndRetries()
{
    QFETCH(bool, isMixed);
    TcpRecoveryRig m;
    START_TCP_SESSION(m, true);
    MAKE_CONNECTED(m);
    m.reset();
    int attempt = 2;
    QString server;
    for (int wait : {5000, 10000, 20000, 30000, 30000}) {
        WAIT_FOR_ATTEMPT(m, attempt);
        QVERIFY(m.manager.currentConnectionDescr_.ip != server);
        server = m.manager.currentConnectionDescr_.ip;
        m.connecting();
        if (isMixed && attempt % 2 == 1) {
            m.reset();
        } else {
            TIME_IS_OVER(m);
        }
        QTRY_VERIFY(m.manager.connectTimer_.isActive());
        QCOMPARE(m.manager.connectTimer_.interval(), wait);
        QCOMPARE(m.manager.state_, ConnectionManager::State::kReconnecting);
        QVERIFY(m.manager.timerReconnection_.isActive());
        QCOMPARE(m.manager.timerReconnection_.interval(), 60 * 60 * 1000);
        QVERIFY(!m.manager.connectingTimer_.isActive());
        QVERIFY(!m.manager.connector_);
        QCOMPARE(m.factory->count(), attempt);
        END_THE_WAIT(m);
        ++attempt;
    }
    WAIT_FOR_ATTEMPT(m, attempt);
    MAKE_CONNECTED(m);

    QCOMPARE(errorSpy.count() + disconnectedSpy.count() + switchToAutoSpy.count(), 0);
    QVERIFY(!m.manager.timerReconnection_.isActive());
    for (int i = 0; i < m.factory->count(); ++i) {
        QCOMPARE(m.factory->protocols[i], types::Protocol(types::Protocol::OPENVPN_TCP));
        QCOMPARE(m.factory->proxies[i], request.proxySettings);
    }
    m.manager.clickDisconnect();
    QTRY_VERIFY(m.manager.isDisconnected());
}

void TestOpenVPNConnection::testTcpSilenceRetriesOnlyBeforeTheAnswer_data()
{
    QTest::addColumn<QList<QByteArray>>("lines");  // until the time is over
    QTest::addColumn<bool>("isProxied");
    QTest::addColumn<bool>("wasConnected");
    QTest::addColumn<bool>("isRetried");
    const QByteArray dial = ">STATE:1798530525,TCP_CONNECT,,,,,,";
    const QByteArray wait = ">STATE:1798530525,WAIT,,,,,,";
    const QByteArray auth = ">STATE:1798530525,AUTH,,,,,,";
    using Lines = QList<QByteArray>;
    QTest::newRow("the server says nothing") << Lines{dial, wait} << true << true << true;
    QTest::newRow("the server answered") << Lines{dial, wait, auth} << true << true << false;
    QTest::newRow("the server's first packet")
        << Lines{dial, wait, ">LOG:1798530525,,TLS: Initial packet from [AF_INET]10.0.0.1:443, sid=daf4a9c9 7f4db629"} << true << true << false;
    QTest::newRow("something else than the server answers")
        << Lines{dial, wait, ">LOG:1798530525,W,WARNING: Bad encapsulated packet length from peer (18516), which must be > 0 and <= 1768"}
        << true << true << false;
    QTest::newRow("signed in, no settings") << Lines{dial, wait, auth, ">STATE:1798530525,GET_CONFIG,,,,,,"} << true << true << false;
    QTest::newRow("not through the proxy yet") << Lines{dial} << true << true << false;
    QTest::newRow("OpenVPN says nothing") << Lines{} << true << true << false;
    QTest::newRow("no proxy") << Lines{dial, wait} << false << true << false;
    QTest::newRow("the user's own connect") << Lines{dial, wait} << true << false << false;
}

void TestOpenVPNConnection::testTcpSilenceRetriesOnlyBeforeTheAnswer()
{
    // What is not retried ends as before: after a second attempt, with the question about the automatic mode.
    QFETCH(QList<QByteArray>, lines);
    QFETCH(bool, isProxied);
    QFETCH(bool, wasConnected);
    QFETCH(bool, isRetried);
    TcpRecoveryRig m;
    START_TCP_SESSION(m, isProxied);
    int attempt = 1;
    if (wasConnected) {
        MAKE_CONNECTED(m);
        m.reset();
        attempt = 2;
    }
    for (int i = 0; i < 2; ++i, ++attempt) {
        WAIT_FOR_ATTEMPT(m, attempt);
        for (const QByteArray &line : lines) {
            m.rig.openVpn.say(line);
        }
        TIME_IS_OVER(m);
        if (isRetried) {
            QTRY_VERIFY(m.manager.connectTimer_.isActive());
            END_THE_WAIT(m);
        }
    }
    if (isRetried) {
        WAIT_FOR_ATTEMPT(m, attempt);
        QCOMPARE(disconnectedSpy.count() + switchToAutoSpy.count(), 0);
        m.manager.clickDisconnect();
        QTRY_VERIFY(m.manager.isDisconnected());
        return;
    }
    QTRY_COMPARE(disconnectedSpy.count(), 1);
    QCOMPARE(disconnectedSpy.first().first().value<DISCONNECT_REASON>(), DISCONNECTED_ITSELF);
    QCOMPARE(switchToAutoSpy.count(), 1);
    QCOMPARE(errorSpy.count(), 0);
    QCOMPARE(m.factory->count(), attempt - 1);
    QVERIFY(!m.manager.connectTimer_.isActive());
    QVERIFY(!m.manager.timerReconnection_.isActive());
}

void TestOpenVPNConnection::testTcpSilenceStopsOnPermanentError_data()
{
    QTest::addColumn<QString>("failure");
    QTest::newRow("the proxy wants a login now") << "proxy";
    QTest::newRow("the VPN server refuses the account") << "account";
    QTest::newRow("the certificate is refused") << "certificate";
}

void TestOpenVPNConnection::testTcpSilenceStopsOnPermanentError()
{
    QFETCH(QString, failure);
    TcpRecoveryRig m;
    START_TCP_SESSION(m, true);
    MAKE_CONNECTED(m);
    m.reset();
    WAIT_FOR_ATTEMPT(m, 2);
    m.connecting();
    TIME_IS_OVER(m);
    QTRY_VERIFY(m.manager.connectTimer_.isActive());
    if (failure == "proxy") {
        m.proxy.refuse();
        END_THE_WAIT(m);
        QTRY_COMPARE(errorSpy.count(), 1);
        QCOMPARE(errorSpy.first().first().value<ConnectError>(), ConnectError::kProxyHandshakeFailed);
        QCOMPARE(m.factory->count(), 3);
    } else {
        // Two attempts, as in any manual connection.
        END_THE_WAIT(m);
        for (int attempt : {3, 4}) {
            WAIT_FOR_ATTEMPT(m, attempt);
            m.connecting();
            m.answered();
            if (failure == "account") {
                m.rig.openVpn.say(">PASSWORD:Verification Failed: 'Auth'");
            } else {
                m.log("N,VERIFY ERROR: depth=0, error=certificate has expired: CN=node1");
                m.restarts("tls-error");
            }
        }
        QTRY_COMPARE(disconnectedSpy.count(), 1);
        QCOMPARE(m.factory->count(), 4);
    }
    QTRY_VERIFY(m.manager.isDisconnected());
    QVERIFY(!m.manager.connectTimer_.isActive());
    QVERIFY(!m.manager.timerReconnection_.isActive());
}

void TestOpenVPNConnection::testTcpSilenceCancelledByDisconnect_data()
{
    QTest::addColumn<QString>("moment");
    QTest::newRow("while the silent attempt runs") << "attempt";
    QTest::newRow("while its OpenVPN ends") << "ending";
    QTest::newRow("during the wait") << "wait";
}

void TestOpenVPNConnection::testTcpSilenceCancelledByDisconnect()
{
    QFETCH(QString, moment);
    TcpRecoveryRig m;
    START_TCP_SESSION(m, true);
    MAKE_CONNECTED(m);
    m.reset();
    WAIT_FOR_ATTEMPT(m, 2);
    m.connecting();
    TIME_IS_OVER(m);
    QTRY_VERIFY(m.manager.connectTimer_.isActive());
    int attempts = 2;
    if (moment != "wait") {
        END_THE_WAIT(m);
        WAIT_FOR_ATTEMPT(m, 3);
        m.connecting();
        QVERIFY(m.rig.openVpn.sync());
        attempts = 3;
    }
    if (moment == "ending") {
        m.rig.openVpn.setEndsOnSigTerm(false);
        TIME_IS_OVER(m);
        QVERIFY(m.manager.connector_);
    }
    m.manager.clickDisconnect();
    if (moment == "ending") {
        QTRY_VERIFY(m.rig.openVpn.count(kSigTerm) >= attempts);
        m.rig.openVpn.end();
    }
    QTRY_COMPARE(disconnectedSpy.count(), 1);
    QCOMPARE(disconnectedSpy.first().first().value<DISCONNECT_REASON>(), DISCONNECTED_BY_USER);
    QTest::qWait(100);
    QVERIFY(m.manager.isDisconnected());
    QVERIFY(!m.manager.connectTimer_.isActive());
    QVERIFY(!m.manager.connectingTimer_.isActive());
    QVERIFY(!m.manager.timerReconnection_.isActive());
    QCOMPARE(m.factory->count(), attempts);
    QCOMPARE(disconnectedSpy.count(), 1);
    QCOMPARE(errorSpy.count() + switchToAutoSpy.count(), 0);
}

void TestOpenVPNConnection::testTcpSilenceKeepsOneDeadline_data()
{
    QTest::addColumn<bool>("isDuringWait");
    QTest::newRow("no time for another wait") << false;
    QTest::newRow("the hour ends during a wait") << true;
}

void TestOpenVPNConnection::testTcpSilenceKeepsOneDeadline()
{
    // No retry starts at or after the hour's end, and no failure moves it.
    QFETCH(bool, isDuringWait);
    TcpRecoveryRig m;
    START_TCP_SESSION(m, true);
    MAKE_CONNECTED(m);
    m.reset();
    WAIT_FOR_ATTEMPT(m, 2);
    m.connecting();
    TIME_IS_OVER(m);
    QTRY_VERIFY(m.manager.connectTimer_.isActive());
    m.manager.timerReconnection_.start((isDuringWait ? 60 : 9) * 1000);  // as if most of the hour had passed; the next wait is 10 s
    END_THE_WAIT(m);
    WAIT_FOR_ATTEMPT(m, 3);
    m.connecting();
    TIME_IS_OVER(m);
    if (isDuringWait) {
        QTRY_VERIFY(m.manager.connectTimer_.isActive());
        QCOMPARE(m.manager.timerReconnection_.interval(), 60 * 1000);
        m.manager.onTimerReconnection();
    }
    QTRY_VERIFY(m.manager.isDisconnected());
    QTest::qWait(50);
    QCOMPARE(m.factory->count(), 3);
    QCOMPARE(errorSpy.count(), 1);
    QCOMPARE(errorSpy.first().first().value<ConnectError>(), ConnectError::kTransientTunnelFailure);
    QCOMPARE(switchToAutoSpy.count() + disconnectedSpy.count(), 0);
    QVERIFY(!m.manager.connectTimer_.isActive());
}

void TestOpenVPNConnection::testTcpSilenceIgnoresLateEvents_data()
{
    QTest::addColumn<QList<QByteArray>>("lines");  // after the time was over, before OpenVPN ended
    using Lines = QList<QByteArray>;
    QTest::newRow("nothing") << Lines{};
    QTest::newRow("the server answers") << Lines{">STATE:1798530525,AUTH,,,,,,"};
    QTest::newRow("the proxy resets") << Lines{">LOG:1798530525,N,Connection reset, restarting [0]",
                                               ">STATE:1798530525,RECONNECTING,connection-reset,,,,,"};
    QTest::newRow("OpenVPN's own limit, and the wait of a new try")
        << Lines{">STATE:1798530525,RECONNECTING,server_poll,,,,,", ">STATE:1798530525,TCP_CONNECT,,,,,,", ">STATE:1798530525,WAIT,,,,,,"};
    QTest::newRow("an error") << Lines{">LOG:1798530525,N,TCP: connect to [AF_INET]10.0.0.1:443 failed: Unknown error"};
}

void TestOpenVPNConnection::testTcpSilenceIgnoresLateEvents()
{
    // What the ended attempt still says neither starts, ends nor delays anything, and the next attempt is judged by
    // what it says itself.
    QFETCH(QList<QByteArray>, lines);
    TcpRecoveryRig m;
    START_TCP_SESSION(m, true);
    MAKE_CONNECTED(m);
    m.reset();
    WAIT_FOR_ATTEMPT(m, 2);
    m.connecting();
    m.rig.openVpn.setEndsOnSigTerm(false);
    TIME_IS_OVER(m);
    QTRY_VERIFY(m.rig.openVpn.count(kSigTerm) >= 2);
    for (const QByteArray &line : lines) {
        m.rig.openVpn.say(line);
    }
    QVERIFY(m.rig.openVpn.sync());
    QTest::qWait(50);
    QCOMPARE(m.factory->count(), 2);
    QVERIFY(!m.manager.connectTimer_.isActive());  // the wait begins when OpenVPN has ended
    m.rig.openVpn.setEndsOnSigTerm(true);
    m.rig.openVpn.end();
    QTRY_VERIFY(m.manager.connectTimer_.isActive());
    QCOMPARE(m.manager.connectTimer_.interval(), 5000);
    QCOMPARE(m.factory->count(), 2);

    // The next attempt never gets as far as waiting for the server.
    END_THE_WAIT(m);
    WAIT_FOR_ATTEMPT(m, 3);
    m.state("TCP_CONNECT,,,,,,");
    TIME_IS_OVER(m);
    WAIT_FOR_ATTEMPT(m, 4);  // at once: an ordinary first failure
    QVERIFY(!m.manager.connectTimer_.isActive());
    QCOMPARE(errorSpy.count() + disconnectedSpy.count() + switchToAutoSpy.count(), 0);
    m.manager.clickDisconnect();
    QTRY_VERIFY(m.manager.isDisconnected());
}

void TestOpenVPNConnection::testAwaitingServerAnswer()
{
    // True only from WAIT to the first sign of an answer, asked from another thread than it is written on; a
    // second run of the same connector begins with false although the first one ended while it waited.
    RestartRig rig{types::Protocol(types::Protocol::OPENVPN_TCP)};
    QSignalSpy disconnectedSpy(rig.conn.get(), &IConnection::disconnected);
    QVERIFY(!rig.conn->isAwaitingServerAnswer());
    START_RIG(rig);
    QTRY_COMPARE(rig.openVpn.count(kRelease), 1);
    const auto say = [&rig](const QByteArray &line) { rig.openVpn.say(line); return rig.openVpn.sync(); };
    const QByteArray wait = ">STATE:1798530525,WAIT,,,,,,";
    for (const QByteArray &answer : {QByteArray(">STATE:1798530525,AUTH,,,,,,"), QByteArray(">STATE:1798530525,EXITING,SIGTERM,,,,,"),
                                     QByteArray(">LOG:1798530525,,TLS: Initial packet from [AF_INET]10.0.0.1:443, sid=daf4a9c9 7f4db629"),
                                     QByteArray(">LOG:1798530525,W,WARNING: Bad encapsulated packet length from peer (18516), which must be")}) {
        QVERIFY(say(">STATE:1798530525,TCP_CONNECT,,,,,,"));
        QVERIFY(!rig.conn->isAwaitingServerAnswer());
        QVERIFY(say(wait));
        QVERIFY(rig.conn->isAwaitingServerAnswer());
        QVERIFY(say(">LOG:1798530525,I,TCPv4_CLIENT link remote: [AF_INET]10.0.0.1:443"));
        QVERIFY(rig.conn->isAwaitingServerAnswer());
        QVERIFY(say(answer));
        QVERIFY(!rig.conn->isAwaitingServerAnswer());
    }
    QVERIFY(say(wait));
    QVERIFY(rig.conn->isAwaitingServerAnswer());
    rig.openVpn.end();
    QTRY_COMPARE(disconnectedSpy.count(), 1);
    QTRY_VERIFY(rig.conn->isFinished());
    QVERIFY(!rig.conn->isAwaitingServerAnswer());

    rig.conn->isAwaitingServerAnswer_ = true;  // as if the end of the run had not cleared it
    dial(*rig.conn, rig.protocol);
    QVERIFY(!rig.conn->isAwaitingServerAnswer());
    QTRY_COMPARE(rig.openVpn.count(kRelease), 2);
    QVERIFY(!rig.conn->isAwaitingServerAnswer());
}

#ifdef Q_OS_WIN
void TestOpenVPNConnection::testIncompleteKillReplyIsRetried_data()
{
    QTest::addColumn<QByteArray>("reply");
    QTest::addColumn<bool>("isConfirmed");
    const auto bytes = [](const std::string &s) { return QByteArray(s.data(), static_cast<qsizetype>(s.size())); };
    const QByteArray done = bytes(serializeResult(true, 0ul, std::wstring()));
    const QByteArray doneWithOutput = bytes(serializeResult(true, 0ul, std::wstring(L"done")));
    QByteArray badFlag = done;
    badFlag[0] = 2;
    // Success, exit code 0 and an output said to have 2^31 characters, of which none follow.
    QByteArray longLength = done;
    longLength[longLength.size() - static_cast<qsizetype>(sizeof(std::size_t)) + 3] = '\x80';

    QTest::newRow("done") << done << true;
    QTest::newRow("done, with output") << doneWithOutput << true;
    QTest::newRow("no answer") << QByteArray() << false;
    QTest::newRow("not done") << bytes(serializeResult(false, 5ul, std::wstring(L"access denied"))) << false;
    QTest::newRow("truncated: only the success flag") << done.left(1) << false;
    QTest::newRow("truncated: in the exit code") << done.left(3) << false;
    QTest::newRow("truncated: no output field") << done.left(5) << false;
    QTest::newRow("truncated: in the output") << doneWithOutput.left(doneWithOutput.size() - 1) << false;
    QTest::newRow("malformed: a flag that is neither 0 nor 1") << badFlag << false;
    QTest::newRow("malformed: text") << QByteArray("\x01 garbage that is no reply") << false;
    QTest::newRow("oversized: one byte too many") << done + '\0' << false;
    QTest::newRow("oversized: two replies") << done + done << false;
    QTest::newRow("oversized: length field") << longLength << false;
}

void TestOpenVPNConnection::testIncompleteKillReplyIsRetried()
{
    // Stage 2 review, P2: the kill's reply says "done" only when it is complete. Anything else leaves the
    // process's end unconfirmed, so the next launch, another connector's, is preceded by a kill.
    QFETCH(QByteArray, reply);
    QFETCH(bool, isConfirmed);
    RestartRig rig;
    QSignalSpy disconnectedSpy(rig.conn.get(), &IConnection::disconnected);
    START_RIG(rig);
    QTRY_COMPARE(rig.openVpn.count(kRelease), 1);
    rig.openVpn.say(kReconnectingLine);
    QTRY_VERIFY(rig.conn->killControllerTimer_.isActive());
    rig.backend->setKillReply(reply.toStdString());
    rig.conn->killControllerTimer_.start(1);
    QTRY_COMPARE(disconnectedSpy.count(), 1);
    QTRY_VERIFY(rig.conn->isFinished());

    rig.backend->setKillReply(std::nullopt);
    rig.conn = rig.makeConnection();
    dial(*rig.conn, rig.protocol);
    QTRY_COMPARE(rig.openVpn.count(kRelease), 2);
    QList<HelperCommand> expected{HelperCommand::executeOpenVPNSocksUdp, HelperCommand::executeTaskKill};
    if (!isConfirmed) {
        expected << HelperCommand::executeTaskKill;
    }
    expected << HelperCommand::executeOpenVPNSocksUdp;
    QCOMPARE(rig.backend->launchesAndKills(), expected);
}

void TestOpenVPNConnection::testSocksUdpLaunchWhileHelperRestartsIsARecovery()
{
    // The same empty answer from a helper that restarted and has not this client's state yet: held for the
    // restore, as for any session, not reported as a version mismatch.
    RestartRig rig;
    QSignalSpy disconnectedSpy(rig.conn.get(), &IConnection::disconnected);
    QSignalSpy errorSpy(rig.conn.get(), &IConnection::error);
    rig.backend->setMode(ScriptedHelperBackend::Mode::kOlderVersion);
    rig.backend->setRestoreRequired(true);
    START_RIG(rig);
    QTRY_COMPARE(disconnectedSpy.count(), 1);
    QCOMPARE(errorSpy.count(), 0);
    QVERIFY(rig.conn->isEndedByHelperRecovery());
}
#endif

void TestOpenVPNConnection::testGenuineEndsAreUnchanged_data()
{
    QTest::addColumn<int>("protocol");
    QTest::addColumn<QByteArray>("reason");
    const QList<QByteArray> reasons{"ping-exit", "inactive", "session-timeout", "server-pushed-halt", "auth-failure",
                                    "exit-with-notification"};
    for (const QByteArray &reason : reasons) {
        QTest::addRow("UDP over SOCKS, %s", reason.constData()) << (int)types::Protocol::OPENVPN_UDP << reason;
        QTest::addRow("TCP over SOCKS, %s", reason.constData()) << (int)types::Protocol::OPENVPN_TCP << reason;
    }
}

void TestOpenVPNConnection::testGenuineEndsAreUnchanged()
{
    // OpenVPN ends itself: one disconnected(), and nothing that reads as a restart or an error.
    QFETCH(int, protocol);
    QFETCH(QByteArray, reason);
    RestartRig rig{types::Protocol(protocol)};
    QSignalSpy disconnectedSpy(rig.conn.get(), &IConnection::disconnected);
    QSignalSpy reconnectingSpy(rig.conn.get(), &IConnection::reconnecting);
    QSignalSpy errorSpy(rig.conn.get(), &IConnection::error);
    START_RIG(rig);
    QTRY_COMPARE(rig.openVpn.count(kRelease), 1);
    rig.openVpn.say(">STATE:1798231476,EXITING," + reason + ",,,,,");
    QVERIFY(rig.openVpn.sync());
    QVERIFY(!rig.conn->killControllerTimer_.isActive());
    rig.openVpn.end();
    QTRY_COMPARE(disconnectedSpy.count(), 1);
    QCOMPARE(reconnectingSpy.count(), 0);
    QCOMPARE(errorSpy.count(), 0);
    QCOMPARE(rig.openVpn.count(kSigTerm), 0);
}

void TestOpenVPNConnection::testAuthFailureIsUnchanged()
{
    RestartRig rig;
    QSignalSpy errorSpy(rig.conn.get(), &IConnection::error);
    START_RIG(rig);
    QTRY_COMPARE(rig.openVpn.count(kRelease), 1);
    rig.openVpn.say(">PASSWORD:Verification Failed: 'Auth'");
    QTRY_COMPARE(errorSpy.count(), 1);
    QCOMPARE(errorSpy.first().first().value<ConnectError>(), ConnectError::kAuthFailure);
    QTRY_COMPARE(rig.openVpn.count(kSigTerm), 1);
}

void TestOpenVPNConnection::testSocksUdpReloadFailureEndsAttempt()
{
    // OpenVPN reads its config again for the restart and cannot: it exits before the pause.
    RestartRig rig;
    QSignalSpy disconnectedSpy(rig.conn.get(), &IConnection::disconnected);
    QSignalSpy reconnectingSpy(rig.conn.get(), &IConnection::reconnecting);
    START_RIG(rig);
    QTRY_COMPARE(rig.openVpn.count(kRelease), 1);
    rig.openVpn.say(kReconnectingLine);
    rig.openVpn.say(">LOG:1798231476,F,Error opening configuration file: config.ovpn");
    rig.openVpn.end();
    QTRY_COMPARE(disconnectedSpy.count(), 1);
    QCOMPARE(reconnectingSpy.count(), 1);
    QTest::qWait(20);
    QVERIFY(!rig.conn->killControllerTimer_.isActive());
    QCOMPARE(rig.openVpn.count(kRelease), 1);
}

void TestOpenVPNConnection::testRoutingNames()
{
    using customconfigs::routingNames;
    using customconfigs::withRouteAddresses;
    const QString config = "client\r\n"
                           "route files.example.com 255.255.255.255\r\n"
                           "  --route \"mail.example.com\" 255.255.255.255 vpn_gateway 5 # note\r\n"
                           "route 10.1.0.0 255.255.0.0 gw.example.com 7\r\n"
                           "route files.example.com 255.255.255.255 gw.example.com\r\n"
                           "route 10.2.0.0 255.255.0.0\r\n"
                           "route remote_host 255.255.255.255 net_gateway\r\n"
                           "route 10.3.0.0 255.255.0.0 default 3\r\n"
                           "# route comment.example.com\r\n"
                           "local 192.168.1.5\r\n"
                           "<ca>\r\nroute inline.example.com\r\n</ca>\r\n";
    QCOMPARE(routingNames(config).routeNames, QStringList({"files.example.com", "mail.example.com", "gw.example.com"}));
    QVERIFY(routingNames(config).unsupportedLine.isEmpty());

    const QString replaced = withRouteAddresses(config, {{"files.example.com", {"5.6.7.8", "5.6.7.9"}}, {"mail.example.com", {"5.6.7.10"}},
                                                         {"gw.example.com", {"192.168.1.7", "192.168.1.8"}}});
    QCOMPARE(replaced, QString("client\r\n"
                               "route 5.6.7.8 255.255.255.255\r\nroute 5.6.7.9 255.255.255.255\r\n"
                               "--route 5.6.7.10 255.255.255.255 vpn_gateway 5\r\n"
                               "route 10.1.0.0 255.255.0.0 192.168.1.7 7\r\n"
                               "route 5.6.7.8 255.255.255.255 192.168.1.7\r\nroute 5.6.7.9 255.255.255.255 192.168.1.7\r\n"
                               "route 10.2.0.0 255.255.0.0\r\n"
                               "route remote_host 255.255.255.255 net_gateway\r\n"
                               "route 10.3.0.0 255.255.0.0 default 3\r\n"
                               "# route comment.example.com\r\n"
                               "local 192.168.1.5\r\n"
                               "<ca>\r\nroute inline.example.com\r\n</ca>\r\n"));
    QVERIFY(routingNames(replaced).routeNames.isEmpty());
    // Nothing to replace: not a byte changes.
    QCOMPARE(withRouteAddresses(config, {}), config);
    QCOMPARE(withRouteAddresses(config, {{"inline.example.com", {"5.6.7.8"}}, {"comment.example.com", {"5.6.7.8"}}}), config);

    QCOMPARE(routingNames("local vpn.example.com\n").unsupportedLine, QString("local vpn.example.com"));
    QCOMPARE(routingNames("route 10.0.0.0 mask.example.com\n").unsupportedLine, QString("route 10.0.0.0 mask.example.com"));
    QVERIFY(routingNames("local *\nlocal\nroute 10.0.0.0\nroute\nlocal 2001:db8::1\n").unsupportedLine.isEmpty());
    // The words of a route are only words there, in this spelling; a one-word name of the local network is a name.
    QCOMPARE(routingNames("route nas\nroute VPN_GATEWAY\n").routeNames, QStringList({"nas", "VPN_GATEWAY"}));
}

void TestOpenVPNConnection::testPushedNames()
{
    using customconfigs::analyzeOvpnRouting;
    using customconfigs::pushedOptionWithName;
    using customconfigs::withoutPushedNames;
    const QString config = "client\r\nallow-pull-fqdn\r\n--allow-pull-fqdn # note\r\nremote 5.6.7.8 443 tcp\r\n";
    QCOMPARE(withoutPushedNames(config), QString("client\r\nremote 5.6.7.8 443 tcp\r\nws-numeric-ipv6\r\n"));
    QCOMPARE(withoutPushedNames("client"), QString("client\r\nws-numeric-ipv6\r\n"));  // on a line of its own

    const customconfigs::OvpnRoutingPolicy policy = analyzeOvpnRouting(withoutPushedNames(config));
    // Addresses in every spelling are none of these; OpenVPN decides on them (tools/openvpn-tests).
    for (const char *option : {"route 10.1.0.0 255.255.0.0", "route 10.1.0.0 255.255.0.0 vpn_gateway 5", "route-gateway 10.8.0.1", "route-gateway dhcp",
                               "ifconfig 10.8.0.2 255.255.255.0", "ifconfig-ipv6 2001:db8::2/64 2001:db8::1", "ifconfig-ipv6 Fd00::2/64 fD00::1",
                               "route-ipv6 2000::/3", "route-ipv6 fd00:1::/32", "route-ipv6 ::/0", "route-ipv6 FE80::/10", "route-ipv6 Fd00::/8",
                               "route-ipv6 2001:DB8:0:0:0:0:0:5/128", "route-ipv6 2001:db8::7", "route-ipv6 2001:db8:5::/48 2001:DB8::1 5",
                               "route-ipv6-gateway 2001:Db8::1", "redirect-gateway def1 ipv6", "dhcp-option DOMAIN corp.example.com", "topology subnet"}) {
        QVERIFY2(policy.isPushedOptionAccepted(option), option);
        QVERIFY2(pushedOptionWithName(policy, {option}).isEmpty(), option);
    }
    const QStringList names = {"route files.example.com 255.255.255.255", "route 10.1.0.0 255.255.0.0 gw.example.com", "route-gateway gw.example.com",
                               "ifconfig 10.8.0.2 peer.example.com", "route-ipv6 v6.example.com/64", "route-ipv6 2vpn.example.com/64",
                               "route-ipv6 fdvpn.example.com", "route-ipv6 2001:db8:5::/48 gw.example.com", "route-ipv6-gateway gw.example.com",
                               "ifconfig-ipv6 v6.example.com/64 2001:db8::1", "ifconfig-ipv6 2vpn.example.com/64 2001:db8::1",
                               "ifconfig-ipv6 2001:db8::2/64 v6.example.com"};
    // An accept rule of the profile does not hide them.
    const auto accepting = analyzeOvpnRouting(withoutPushedNames("pull-filter accept \"route\"\r\npull-filter accept \"ifconfig\"\r\n"));
    for (const QString &option : names) {
        QCOMPARE(pushedOptionWithName(policy, {"ping 10", option, "ping-restart 60"}), option);
        QCOMPARE(pushedOptionWithName(accepting, {option}), option);
    }
    // What the profile itself ignores stays ignored: the session does not depend on it.
    const auto ignoring = analyzeOvpnRouting(withoutPushedNames("pull-filter ignore \"route\"\r\npull-filter ignore \"ifconfig\"\r\n"));
    QVERIFY(pushedOptionWithName(ignoring, names).isEmpty());
    const auto nopull = analyzeOvpnRouting(withoutPushedNames("route-nopull\r\n"));
    QVERIFY(pushedOptionWithName(nopull, {"route files.example.com", "route-ipv6 v6.example.com/64"}).isEmpty());
}

void TestOpenVPNConnection::testPrepareRefusesNames_data()
{
    QTest::addColumn<QString>("line");
    QTest::addColumn<bool>("isRefused");
    QTest::newRow("route") << "route files.example.com 255.255.255.255" << true;
    QTest::newRow("route's gateway") << "route 10.1.0.0 255.255.0.0 gw.example.com" << true;
    QTest::newRow("local") << "local host.example.com" << true;
    QTest::newRow("second remote") << "remote vpn.example.com 443 udp" << true;
    QTest::newRow("numeric") << "route 10.1.0.0 255.255.0.0 net_gateway" << false;
}

void TestOpenVPNConnection::testPrepareRefusesNames()
{
    // The last gate before OpenVPN, for whatever the lookups did not replace.
    QFETCH(QString, line);
    QFETCH(bool, isRefused);
    auto &dns = DnsServersConfiguration::instance();
    CurrentConnectionDescr descr = makeUdpDescr();
    descr.connectionNodeType = CONNECTION_NODE_CUSTOM_CONFIG;
    descr.openVpn.customConfig = "client\r\nallow-pull-fqdn\r\nremote 5.6.7.8 443 udp\r\n" + line + "\r\n";
    enum Session { kProxied, kEncryptedDns, kPlainDns, kEmergency };
    for (const Session session : {kProxied, kEncryptedDns, kPlainDns, kEmergency}) {
        ScriptedSocksServer proxy({3, 13}, {QByteArray::fromHex("0500"), QByteArray::fromHex("050000017f0000011f90")});
        QVERIFY(proxy.listen());
        dns.setDnsServersPolicy(session == kEncryptedDns || session == kEmergency ? DNS_TYPE_CLOUDFLARE_ENCRYPTED : DNS_TYPE_CLOUDFLARE);
        OpenVpnSessionParams params = session == kProxied ? makeSocksSessionParams(proxy.port(), "", "") : makeSessionParams();
        params.isSocksUdpEnabled = session == kProxied;
        params.isEmergencyConnect = session == kEmergency;
        OpenVPNConnection conn(nullptr, helper_, types::Protocol::OPENVPN_UDP, params);
        QSignalSpy preparedSpy(&conn, &IConnection::prepared);
        QSignalSpy failedSpy(&conn, &IConnection::prepareFailed);
        conn.prepare(descr, makeEnv());
        QTRY_COMPARE(preparedSpy.count() + failedSpy.count(), 1);
        const bool isProtected = session == kProxied || session == kEncryptedDns;
        QCOMPARE(failedSpy.count(), isProtected && isRefused ? 1 : 0);
        if (!failedSpy.isEmpty()) {
            QCOMPARE(failedSpy.first().first().value<ConnectError>(), ConnectError::kHostnameNotAllowed);
            QVERIFY(proxy.received().isEmpty());
        }
        QCOMPARE(conn.config_.contains("allow-pull-fqdn"), !isProtected);
        QCOMPARE(conn.config_.contains("\r\nws-numeric-ipv6\r\n"), isProtected);
        QVERIFY(!conn.config_.contains("pull-filter accept"));
    }
    dns.setDnsServersPolicy(DNS_TYPE_CLOUDFLARE);
}

void TestOpenVPNConnection::testPushedNameEndsAttempt_data()
{
    QTest::addColumn<QByteArray>("options");
    QTest::addColumn<bool>("isRefused");
    QTest::newRow("route") << QByteArray("route files.example.com 255.255.255.255") << true;
    QTest::newRow("IPv6 route") << QByteArray("route-ipv6 v6.example.com/64") << true;
    QTest::newRow("IPv6 gateway") << QByteArray("route-ipv6-gateway gw.example.com") << true;
    QTest::newRow("numeric") << QByteArray("route 10.1.0.0 255.255.0.0,route-ipv6 2000::/3,route-ipv6 Fd00::/8") << false;
}

void TestOpenVPNConnection::testPushedNameEndsAttempt()
{
    // Without the route OpenVPN would report a connection that looks complete.
    QFETCH(QByteArray, options);
    QFETCH(bool, isRefused);
    RestartRig rig;
    QSignalSpy errorSpy(rig.conn.get(), &IConnection::error);
    START_RIG(rig);
    QTRY_COMPARE(rig.openVpn.count(kRelease), 1);
    const QByteArray push = ">LOG:1798231476,,PUSH: Received control message: 'PUSH_REPLY,ifconfig 10.8.0.2 255.255.255.0," + options + "'";
    rig.openVpn.say(push);
    rig.openVpn.say(push);
    QVERIFY(rig.openVpn.sync());
    QTRY_COMPARE(errorSpy.count(), isRefused ? 1 : 0);
    if (isRefused) {
        QCOMPARE(errorSpy.first().first().value<ConnectError>(), ConnectError::kHostnameNotAllowed);
    }
}

void TestOpenVPNConnection::testNameRefusedByOpenVpnEndsAttempt()
{
    // OpenVPN's own line (ws-numeric-ipv6.patch), whatever this side made of the options before it.
    RestartRig rig;
    QSignalSpy errorSpy(rig.conn.get(), &IConnection::error);
    START_RIG(rig);
    QTRY_COMPARE(rig.openVpn.count(kRelease), 1);
    rig.openVpn.say(">LOG:1798231476,W,Options error: route-ipv6 parameter network/IP 'fd00::/200' must be a valid address");
    QVERIFY(rig.openVpn.sync());
    QCOMPARE(errorSpy.count(), 0);
    const QByteArray line = ">LOG:1798231476,W,Windscribe: not a numeric IPv6 address, and no name is looked up: 'v6.example.com/64'";
    rig.openVpn.say(line);
    rig.openVpn.say(line);
    QVERIFY(rig.openVpn.sync());
    QTRY_COMPARE(errorSpy.count(), 1);
    QCOMPARE(errorSpy.first().first().value<ConnectError>(), ConnectError::kHostnameNotAllowed);
}

void TestOpenVPNConnection::testGeneratedConfigTakesNoPushedNames()
{
    // For Windscribe's own servers as for an imported profile, and not where nothing is protected.
    auto &dns = DnsServersConfiguration::instance();
    for (const DNS_POLICY_TYPE policy : {DNS_TYPE_CLOUDFLARE_ENCRYPTED, DNS_TYPE_CLOUDFLARE, DNS_TYPE_OS_DEFAULT}) {
        dns.setDnsServersPolicy(policy);
        OpenVPNConnection conn(nullptr, helper_, types::Protocol::OPENVPN_UDP, makeSessionParams());
        QSignalSpy preparedSpy(&conn, &IConnection::prepared);
        conn.prepare(makeUdpDescr(), makeEnv());
        QTRY_COMPARE(preparedSpy.count(), 1);
        QCOMPARE(conn.config_.count("\r\nws-numeric-ipv6\r\n"), policy == DNS_TYPE_CLOUDFLARE_ENCRYPTED ? 1 : 0);
    }
    dns.setDnsServersPolicy(DNS_TYPE_CLOUDFLARE);
}

QTEST_MAIN(TestOpenVPNConnection)
