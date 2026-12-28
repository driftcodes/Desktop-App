#pragma once

// The firewall's rules stay in place during an update. A version from before the rules for the first seconds
// of Windows (start_rules.h) cannot remove those, so the uninstaller of the version being replaced takes them
// out, unless the installer that runs it says that its version knows them: by this variable in its
// environment, which the uninstaller (both its phases) inherits and which is gone with the installer.
namespace start_rules_update {

inline constexpr wchar_t kInstallerKnowsThem[] = L"WINDSCRIBE_KNOWS_START_RULES";
inline constexpr wchar_t kRemoveCommand[] = L"-start_rules_off";  // of the service's program

} // namespace start_rules_update
