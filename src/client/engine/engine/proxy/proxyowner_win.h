#pragma once

#include <QString>
#include <QStringList>

#include "proxyowner.h"

namespace proxy_owner {

struct Finding {
    Verdict verdict = Verdict::kLookupFailed;
    QStringList ownerPaths;   // the identified owners' image paths
    QString detail;           // why a lookup failed, for the log
};

// Which program serves the local IPv4 proxy at proxyAddress:port, and whether every one serving it is
// in excludedFiles (the enabled excluded programs). Reads the TCP listener table twice, before and
// after reading the owners' image paths, and reports kLookupFailed if the owners changed meanwhile.
// Never throws, never blocks on anything but the two table reads and the process queries.
Finding findProxyOwner(const QString &proxyAddress, quint16 port, const QStringList &excludedFiles);

} // namespace proxy_owner
