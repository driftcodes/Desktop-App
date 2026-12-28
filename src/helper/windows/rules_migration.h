#pragma once

#include <Windows.h>
#include <Fwpmu.h>

#include <string>
#include <vector>

// Firewall rules left by an earlier version. They are persistent: after an update they stay in force, over
// restarts too, until the app starts and sends its own request. Versions up to build #38 opened the DNS
// servers, the API hosts, the ping targets and the advanced-parameters remote to every program, so any program
// could reach them with the real address, Always On included. The service takes those permits away itself.
// (Which ones: scoped_permits::isObsoletePermit.)
namespace rules_migration {

// Rules built by this version say so in their sublayer's description, and are left alone. To be raised when
// a later version narrows a persistent permit again.
constexpr int kRulesVersion = 2;
std::wstring subLayerDescription(const std::wstring &subLayerName);

enum class RulesOrigin {
    kNone,        // no such sublayer
    kCurrent,     // built by this version
    kEarlier,     // by another one
    kUnreadable
};
RulesOrigin origin(HANDLE engineHandle, const GUID &subLayer, const std::wstring &subLayerName);

// The obsolete permits installed now. false: they could not all be listed.
bool findObsoletePermits(HANDLE engineHandle, const GUID &subLayer, std::vector<UINT64> &ids);

// Inside the caller's transaction. false: one could not be found or deleted; the caller aborts, so nothing
// changes and every block stays.
bool removeObsoletePermits(HANDLE engineHandle, const GUID &subLayer, size_t &removedCount);

} // namespace rules_migration
