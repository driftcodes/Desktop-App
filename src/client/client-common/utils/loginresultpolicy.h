#pragma once

#include <wsnet/WSNetApiResourcesManager.h>

// What a login error reported by the engine means to the window, the command line and the automatic
// connection. wsnet reports kSslError only when a server's certificate was really refused
// (cmake/wsnet-patches/0002); a server that merely could not be reached is kNoApiConnectivity, and a
// computer without a network kNoConnectivity. Pure, tested in tools/wsnet-serverapi-tests
// (certificate_failure.test.cpp, against the real wsnet).
namespace login_result {

// Ignoring certificate errors is offered, or accepted from the command line, for nothing else: after
// a yes the last login is sent again without the certificate check, its password included.
inline bool isCertificateBypassOffered(wsnet::LoginResult result)
{
    return result == wsnet::LoginResult::kSslError;
}

// The servers could not be reached, and nothing suggests more than that: the saved account stays usable
// (saved_session::Tracker). A refused certificate is not such a result.
inline bool isConnectivityOnly(wsnet::LoginResult result)
{
    return result == wsnet::LoginResult::kNoConnectivity || result == wsnet::LoginResult::kNoApiConnectivity;
}

} // namespace login_result
