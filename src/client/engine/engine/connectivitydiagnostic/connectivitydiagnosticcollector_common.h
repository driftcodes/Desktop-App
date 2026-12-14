#pragma once

#include <QString>

#include "connectivitydiagnosticresult.h"
#include "types/enums.h"

// Cross-platform helpers shared by the per-platform connectivity-diagnostic
// collectors (section A). Kept here so the win/mac/linux collectors emit
// identical, privacy-safe tokens and detect the proxy mode the same way.
namespace connectivity_diagnostic_collector {

// Maps the platform interface type to a short, privacy-safe token. Never carries
// a network name or SSID, only the adapter media type.
QString interfaceTypeToken(NETWORK_INTERFACE_TYPE type);

// Determines the redacted proxy mode. App-configured proxy takes precedence; if
// none is set we fall back to the system proxy query (the same cross-platform Qt
// path), inspecting only the proxy *type* — never the host, port or credentials.
// isSystemQueryAllowed false (a proxy is selected in the app, so the diagnostic sends nothing): the
// system proxy is not asked for (with automatic detection on, Windows' answer can involve WPAD DNS and
// HTTP requests) and the app's proxy is reported.
ProxyMode determineProxyMode(bool isSystemQueryAllowed);

} // namespace connectivity_diagnostic_collector
