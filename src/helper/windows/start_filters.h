#pragma once

#include <Windows.h>

#include <vector>

#include "scoped_permit_plan.h"

// The Windows filters of start_rules.h. They are part of the main firewall and are written and removed in
// its transactions, but have a sublayer of their own: Windows leaves boot-time filters out of an ordinary
// listing and refuses to delete a sublayer that holds one. In the firewall's sublayer an earlier version
// (after a downgrade) could not remove its own firewall any more.
namespace start_filters {

// Both inside the caller's transaction; false: something failed, the caller decides (errors are logged).
// add() replaces what is there. filterIds (optional): the filters added.
bool add(HANDLE engineHandle, std::vector<UINT64> *filterIds);
bool remove(HANDLE engineHandle);

// Whether every block is installed as it must be (the permits are not looked at: without one, more is
// blocked), for scoped_permits::classifyBootBlocks.
std::vector<scoped_permits::BootBlockLayer> readBlocks(HANDLE engineHandle);

// Whether nothing of it is left. false: something is, or it could not be read.
bool isRemoved(HANDLE engineHandle);

} // namespace start_filters
