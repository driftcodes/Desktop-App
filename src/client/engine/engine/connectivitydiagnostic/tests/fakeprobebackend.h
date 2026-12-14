#pragma once

#include <atomic>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

// A recording stand-in for diagnosticprobebackend.cpp (the only place the diagnostic's probes reach
// the network). Every call is counted; app DNS lookups and HTTP requests are held until the test
// delivers them, and a cancelled one is never delivered (as wsnet guarantees).
namespace fake_probe_backend {

struct Counters
{
    std::atomic<int> appDnsV4{0};
    std::atomic<int> appDnsV6{0};
    std::atomic<int> systemDnsV4{0};
    std::atomic<int> systemDnsV6{0};
    std::atomic<int> http{0};
    std::atomic<int> cancels{0};      // lookups and requests cancelled
    std::atomic<int> httpCancels{0};  // of which HTTP requests

    int appDns() const { return appDnsV4 + appDnsV6; }
    int systemDns() const { return systemDnsV4 + systemDnsV6; }
    int any() const { return appDns() + systemDns() + http; }
};

Counters &counters();
void reset();

// The overrideIp of every HTTP request sent, in order.
std::vector<std::string> httpOverrideIps();

// Delivers every held app DNS lookup that was not cancelled: v4 with v4Address (empty: failure), v6
// with no address (failure). onOtherThread: from a worker thread, so the result reaches the engine
// thread through its event queue (as wsnet's does). Returns how many were delivered.
int deliverAppDns(const std::string &v4Address, bool onOtherThread);

// System DNS lookups block until released (false) or return at once (true, the default).
void setSystemDnsBlocked(bool isBlocked);
void releaseSystemDns();

// System-DNS worker threads wait at their start (before deciding whether to call the resolver) while
// held. workersWaitingAtStart: how many are waiting there now.
void setWorkerStartHeld(bool isHeld);
int workersWaitingAtStart();
// Worker threads that have finished (whatever they did), since reset().
int workersEnded();
// Review of d12099f7, finding 2: every system-DNS worker of earlier runs has exited (none created but
// not started, none held, none still counted). Tests wait for it before reset() and at their end, so a
// detached worker never reaches the next test's counters or held start.
bool areSystemDnsWorkersDone();

} // namespace fake_probe_backend
