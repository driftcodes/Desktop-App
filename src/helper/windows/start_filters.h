#pragma once

#include <Windows.h>
#include <Fwpmu.h>

#include <string>
#include <vector>

#include "scoped_permit_plan.h"

// The Windows filters of start_rules.h. They are part of the main firewall and are written and removed in
// its transactions, but have a sublayer of their own: Windows leaves boot-time filters out of an ordinary
// listing and refuses to delete a sublayer that holds one. In the firewall's sublayer an earlier version
// (after a downgrade) could not remove its own firewall any more.
namespace start_filters {

// Inside the caller's transaction. Leaves the filters alone if they are exactly as they must be, otherwise
// replaces them, all or none (scoped_permits::replaceFilters). false: they are not all there now; what
// protected before still does, so the caller may commit.
bool ensure(HANDLE engineHandle);

// Inside the caller's transaction. false: something is left; the caller aborts.
bool remove(HANDLE engineHandle);

// Whether each layer holds exactly the filters it must, enabled, permits included (a wider one is a hole
// too), for scoped_permits::classifyBootBlocks.
std::vector<scoped_permits::BootBlockLayer> readBlocks(HANDLE engineHandle);

// Whether nothing of it is left. false: something is, or it could not be read.
bool isRemoved(HANDLE engineHandle);

// Everything that decides what a filter does, as text (for comparisons and the log).
std::string describe(const FWPM_FILTER0 &filter);

} // namespace start_filters
