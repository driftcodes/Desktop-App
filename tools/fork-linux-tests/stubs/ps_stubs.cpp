// Link stand-ins for the proxy-settings tests.
#include <QLoggingCategory>
#include <QString>
#include "types/enums.h"
Q_LOGGING_CATEGORY(LOG_BASIC, "basic")
template <> PROXY_OPTION enumFromInt<PROXY_OPTION>(int t) { return (t >= 0 && t <= 3) ? static_cast<PROXY_OPTION>(t) : PROXY_OPTION_NONE; }
template <> QString enumToString<PROXY_OPTION>(PROXY_OPTION v) { static const char *n[] = {"None","Auto-detect","HTTP","SOCKS"}; return n[v]; }
template <> PROXY_OPTION enumFromString<PROXY_OPTION>(const QString &s) { if (s=="HTTP") return PROXY_OPTION_HTTP; if (s=="SOCKS") return PROXY_OPTION_SOCKS; if (s=="Auto-detect") return PROXY_OPTION_AUTODETECT; return PROXY_OPTION_NONE; }
namespace Utils { QString toBase64(const QString &s) { return s; } QString fromBase64(const QString &s) { return s; } }
void ws_assert_failed(const char *, const char *, int) {}
