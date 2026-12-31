#pragma once

#include <QObject>

class TestSessionTraffic : public QObject
{
    Q_OBJECT

private slots:
    void init();
    void cleanup();

    void testWithoutProxy();
    void testProxiedSessionKeepsProxy();
    void testProxiedSessionEnds();
    void testReconnectsAndRouteChanges();
    void testLookupsInTunnelOnly_data();
    void testLookupsInTunnelOnly();
    void testDnsSettingChangedWhileConnected();
    void testKeepAlive_data();
    void testKeepAlive();
    void testDirectProbesFollowTheProxy();
    void testLocationPingsStopWithAProxy();
    void testPacketSizeDetection();
    void testPacketSizeDetectionStopsWithAProxy_data();
    void testPacketSizeDetectionStopsWithAProxy();
    void testPacketSizeDetectionStoppedBeforeItStarts();
    void testPacketSizePingProcess();
    void testMyIpNotAskedThroughProxyWhileConnected();
    void testTunnelTestReport();
    void testEngineLeavesTheProxyNowhereElse();
};
