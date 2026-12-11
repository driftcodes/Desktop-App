// Link stand-ins for what the attempt-strategy tests reference but never use on Linux.
#include <cstdlib>
#include <QString>
#include <wsnet/WSNet.h>
std::shared_ptr<wsnet::WSNet> wsnet::WSNet::instance() { abort(); }
namespace Utils {
QString toBase64(const QString &s) { return s; }
QString fromBase64(const QString &s) { return s; }
double generateDoubleRandom(const double &min, const double &) { return min; }
bool isSubdomainsEqual(const QString &a, const QString &b) { return a == b; }
}
void ws_assert_failed(const char *, const char *, int) {}
#include "utils/log/paths.h"
void log_utils::paths::deleteOldUnusedLogs() {}
