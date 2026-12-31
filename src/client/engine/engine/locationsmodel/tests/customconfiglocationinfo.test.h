#pragma once

#include <QObject>

class TestCustomConfigLocationInfo : public QObject
{
    Q_OBJECT

private slots:
    void testSelectedEndpointConfigAppendsRemoteToBody();
    void testSelectedEndpointConfigSubstitutesResolvedIp();
    void testSelectedEndpointConfigFollowsSelectedNode();
    void testIsExistSelectedNodeFalseCases();
    void testResolveHostnamesReEmitsWhenAlreadyResolved();
    void testSelectedPortProtocolGlobalFallback();
    void testOvpnV6LiteralRemoteSkipped();
    void testWireGuardIpLiteralResolve();
    void testWireGuardV6LiteralEndpointSkipped();
    void testHostnameMultiIpRotation();
    void testSelectNodeWithProtocolSkipsUdpRemotes();
    void testSelectNodeWithProtocolNoMatchKeepsSelection();
    void testSharedHostnameResolvesEveryRemote();
    void testResolveOnlyProtocolKeepsMatchingRemotes();
    void testOvpnConfigDoesNotVetoFirewall();
    void testProxiedTcpHostnameIsLookedUpToo();
    void testProxiedUdpHostnameIsLookedUpThroughTheProxy();
    void testProxiedLookupFailureNeverGoesDirect();
    void testProxiedLookupUsesTheEncryptedSetting();
    void testCanceledLookupsAreForgotten();
    void testDirectAnswersAreNotUsedThroughTheProxy();
    void testAnswersOfAnotherDnsSettingAreNotUsed_data();
    void testAnswersOfAnotherDnsSettingAreNotUsed();
    void testProxiedConfigHasNoRouteToTheServersName();
    void testRouteNamesAreLookedUpProtected_data();
    void testRouteNamesAreLookedUpProtected();
    void testRouteNameWithoutAddress();
    void testRouteNamesOfAnotherDnsSetting();
};
