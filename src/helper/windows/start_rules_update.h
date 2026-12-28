#pragma once

#include <algorithm>
#include <string>

// The firewall's rules stay in place during an update. A version from before the rules for the first seconds
// of Windows (start_rules.h) cannot remove those, so the uninstaller of the version being replaced takes them
// out, unless the installer that runs it says that its version knows them: by this variable in its
// environment, which the uninstaller (both its phases) inherits and which is gone with the installer.
//
// Its value is the version of the rules the installer's version knows. A version removes the rules only in
// the layers it knows: with one more in place it could not turn its own firewall off (after a downgrade).
// The first versions with these rules only look whether the variable is there.
namespace start_rules_update {

inline constexpr wchar_t kInstallerKnowsThem[] = L"WINDSCRIBE_KNOWS_START_RULES";
// To be raised with every new layer in start_filters.cpp. 1: programs, unanswered. 2: ICMP errors too.
inline constexpr wchar_t kRulesVersion[] = L"2";

// Whether the installer of this variable's value (empty: not set) can remove the rules of this version.
inline bool doesInstallerKnowThem(const std::wstring &value)
{
    const auto isNumber = [](const std::wstring &text) {
        return !text.empty() && text.size() <= 4 && std::all_of(text.begin(), text.end(), [](wchar_t c) { return c >= L'0' && c <= L'9'; });
    };
    return isNumber(value) && std::stoi(value) >= std::stoi(kRulesVersion);
}
inline constexpr wchar_t kRemoveCommand[] = L"-start_rules_off";  // of the service's program

} // namespace start_rules_update
