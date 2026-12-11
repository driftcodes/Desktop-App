// Link stand-ins for the firewall-policy tests (see docs/fork-handoff.md, section 7).
#include <QLoggingCategory>
#include <QString>
#include "types/enums.h"
#include "api_responses/staticips.h"
Q_LOGGING_CATEGORY(LOG_BASIC, "basic")
template <> PROXY_OPTION enumFromInt<PROXY_OPTION>(int t) { return static_cast<PROXY_OPTION>(t); }
template <> QString enumToString<PROXY_OPTION>(PROXY_OPTION v) { return QString::number(v); }
namespace Utils { QString toBase64(const QString &s) { return s; } QString fromBase64(const QString &s) { return s; } }
QString api_responses::StaticIpPortsVector::getAsStringWithDelimiters() const { return QString(); }
void ws_assert_failed(const char *, const char *, int) {}
