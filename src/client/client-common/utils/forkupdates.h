#pragma once

#include <qsystemdetection.h>

// This fork's Windows builds are upgraded by hand. The official installers would replace the fork with
// Windscribe's own app, so nothing here offers, downloads, stages or starts one. The check for a new
// version still runs: it is also how the service says that a version is no longer supported.
namespace fork_updates {

#ifdef Q_OS_WIN
inline constexpr bool kIsOfficialUpdaterEnabled = false;
#else
inline constexpr bool kIsOfficialUpdaterEnabled = true;
#endif

inline constexpr char kProjectUrl[] = "https://github.com/driftcodes/Desktop-App";

// For the command line.
inline constexpr char kManualUpdateMessage[] =
    "This unofficial build does not update itself. To upgrade, install a newer build of the fork by hand: "
    "https://github.com/driftcodes/Desktop-App";

} // namespace fork_updates
