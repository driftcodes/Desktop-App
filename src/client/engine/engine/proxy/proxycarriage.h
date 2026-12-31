#pragma once

// Which connection protocol the user's proxy can carry, and how an attempt walk moves past OpenVPN UDP
// when the SOCKS5 proxy turns out not to carry it. Pure (no I/O), unit-tested in
// proxy/tests/proxyprotocols.test.cpp.
//
//   HTTP proxy   -> OpenVPN TCP only (OpenVPN's HTTP proxy support is TCP-only).
//   SOCKS5 proxy -> OpenVPN TCP; also OpenVPN UDP when "OpenVPN UDP through SOCKS5" is enabled
//                   (Windows, unless the advanced parameter ws-no-openvpn-udp-over-socks is set) and the
//                   proxy address is IPv4 (OpenVPN uses only IPv4 UDP relays).
//   Anything else (WireGuard, IKEv2, Stealth, WSTunnel) would connect directly: never carried.

#include <cstddef>
#include <vector>

#include <QHostAddress>
#include <QString>

#include "types/enums.h"
#include "types/protocol.h"

namespace proxy_carriage {

inline bool isIpv4Address(const QString &address)
{
    QHostAddress parsed;
    return parsed.setAddress(address) && parsed.protocol() == QAbstractSocket::IPv4Protocol;
}

inline bool canCarry(PROXY_OPTION option, types::Protocol protocol, bool isSocksUdpEnabled, bool isIpv4Proxy)
{
    if (protocol == types::Protocol::OPENVPN_TCP) {
        return option == PROXY_OPTION_HTTP || option == PROXY_OPTION_SOCKS;
    }
    if (protocol == types::Protocol::OPENVPN_UDP) {
        return option == PROXY_OPTION_SOCKS && isSocksUdpEnabled && isIpv4Proxy;
    }
    return false;
}

// An attempt walk under a proxy keeps only what the proxy carries: OpenVPN TCP, and OpenVPN UDP when
// proxyCarriesUdp (see carriesUdp). Without a proxy every protocol stays.
inline bool keepsInWalk(bool isProxyEnabled, bool proxyCarriesUdp, types::Protocol protocol)
{
    if (!isProxyEnabled) {
        return true;
    }
    return protocol == types::Protocol::OPENVPN_TCP || (protocol == types::Protocol::OPENVPN_UDP && proxyCarriesUdp);
}

// Whether OpenVPN UDP can go through these proxy settings (flag on, SOCKS5, IPv4 address).
inline bool carriesUdp(PROXY_OPTION option, const QString &address, bool isSocksUdpEnabled)
{
    return canCarry(option, types::Protocol::OPENVPN_UDP, isSocksUdpEnabled, isIpv4Address(address));
}

// The refusal for an attempt these proxy settings cannot carry: kProxyRequiresOpenVpn when they carry
// OpenVPN UDP as well as TCP (so the message can offer both), else kProxyRequiresTcp. Only the wording
// differs; both refuse the same attempts.
inline ConnectError refusalFor(PROXY_OPTION option, bool isSocksUdpEnabled, bool isIpv4Proxy)
{
    return canCarry(option, types::Protocol::OPENVPN_UDP, isSocksUdpEnabled, isIpv4Proxy)
               ? ConnectError::kProxyRequiresOpenVpn
               : ConnectError::kProxyRequiresTcp;
}

// An attempt walk (the protocols of the attempts, in order) positioned at `current`, which is an
// OpenVPN UDP attempt that found the SOCKS5 proxy unable to carry UDP: whether an OpenVPN TCP
// attempt follows.
inline bool hasTcpAfter(const std::vector<types::Protocol> &walk, std::size_t current)
{
    for (std::size_t i = current + 1; i < walk.size(); ++i) {
        if (walk[i] == types::Protocol::OPENVPN_TCP) {
            return true;
        }
    }
    return false;
}

// The position to stand on so that advancing once reaches the first OpenVPN TCP attempt after
// `current`: the remaining UDP attempts (the second node included) are skipped, since the relay,
// not the node, is what failed. Returns `current` when no TCP attempt follows.
inline std::size_t positionBeforeNextTcp(const std::vector<types::Protocol> &walk, std::size_t current)
{
    for (std::size_t i = current + 1; i < walk.size(); ++i) {
        if (walk[i] == types::Protocol::OPENVPN_TCP) {
            return i - 1;
        }
    }
    return current;
}

// The OpenVPN UDP through SOCKS5 failures that move an attempt walk on to OpenVPN TCP.
inline bool isSocksUdpFailure(ConnectError err)
{
    return err == ConnectError::kSocksUdpUnavailable || err == ConnectError::kSocksUdpNoResponse ||
           err == ConnectError::kProxiedLookupFailed;
}

} // namespace proxy_carriage
