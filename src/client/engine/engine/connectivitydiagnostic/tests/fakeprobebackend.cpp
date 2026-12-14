#include "fakeprobebackend.h"

#include <condition_variable>
#include <functional>
#include <mutex>
#include <thread>

#include <wsnet/WSNetCancelableCallback.h>
#include <wsnet/WSNetDnsRequestResult.h>
#include <wsnet/WSNetRequestError.h>

#include "../diagnosticprobebackend.h"
#include "../dnsprobes.h"

namespace {

class FakeCancelable : public wsnet::WSNetCancelableCallback
{
public:
    explicit FakeCancelable(bool isHttp) : isHttp_(isHttp) {}
    void cancel() override
    {
        if (!isCancelled_.exchange(true)) {
            ++fake_probe_backend::counters().cancels;
            if (isHttp_) {
                ++fake_probe_backend::counters().httpCancels;
            }
        }
    }
    bool isCancelled() const { return isCancelled_; }

private:
    const bool isHttp_;
    std::atomic<bool> isCancelled_{false};
};

class FakeError : public wsnet::WSNetRequestError
{
public:
    explicit FakeError(bool isSuccess) : isSuccess_(isSuccess) {}
    bool isSuccess() const override { return isSuccess_; }
    bool isDnsError() const override { return !isSuccess_; }
    bool isCurlError() const override { return false; }
    std::string toString() const override { return isSuccess_ ? "ok" : "failed"; }
    bool isNoNetworkError() const override { return false; }
    int httpResponseCode() const override { return 0; }

private:
    bool isSuccess_;
};

class FakeDnsResult : public wsnet::WSNetDnsRequestResult
{
public:
    explicit FakeDnsResult(std::vector<std::string> ips) : ips_(std::move(ips)) {}
    std::vector<std::string> ips() const override { return ips_; }
    std::uint32_t elapsedMs() const override { return 1; }
    std::shared_ptr<wsnet::WSNetRequestError> error() const override { return std::make_shared<FakeError>(!ips_.empty()); }

private:
    std::vector<std::string> ips_;
};

struct HeldLookup
{
    bool isV4;
    diagnostic_probe_backend::AppDnsCallback callback;
    std::shared_ptr<FakeCancelable> handle;
};

std::mutex g_mutex;
std::vector<HeldLookup> g_heldLookups;
std::vector<std::string> g_httpOverrideIps;
std::vector<std::shared_ptr<FakeCancelable>> g_httpHandles;

std::mutex g_systemMutex;
std::condition_variable g_systemCv;
bool g_isSystemBlocked = false;
bool g_isWorkerStartHeld = false;
int g_workersWaitingAtStart = 0;
std::atomic<int> g_workersEnded{0};
std::atomic<int> g_workersStarted{0};

// Counts a worker thread as ended when it leaves (its thread-local is destroyed at thread exit).
struct WorkerEndCounter
{
    bool isWorker = false;
    ~WorkerEndCounter()
    {
        if (isWorker)
            ++g_workersEnded;
    }
};
thread_local WorkerEndCounter t_workerEnd;

} // namespace

namespace fake_probe_backend {

Counters &counters()
{
    static Counters c;
    return c;
}

void reset()
{
    std::lock_guard<std::mutex> lock(g_mutex);
    Counters &c = counters();
    c.appDnsV4 = 0;
    c.appDnsV6 = 0;
    c.systemDnsV4 = 0;
    c.systemDnsV6 = 0;
    c.http = 0;
    c.cancels = 0;
    c.httpCancels = 0;
    g_heldLookups.clear();
    g_httpOverrideIps.clear();
    g_httpHandles.clear();
    setSystemDnsBlocked(false);
    setWorkerStartHeld(false);
    g_workersEnded = 0;
    g_workersStarted = 0;
}

std::vector<std::string> httpOverrideIps()
{
    std::lock_guard<std::mutex> lock(g_mutex);
    return g_httpOverrideIps;
}

int deliverAppDns(const std::string &v4Address, bool onOtherThread)
{
    std::vector<HeldLookup> held;
    {
        std::lock_guard<std::mutex> lock(g_mutex);
        held.swap(g_heldLookups);
    }
    int delivered = 0;
    std::vector<std::function<void()>> deliveries;
    for (const HeldLookup &lookup : held) {
        if (lookup.handle->isCancelled()) {
            continue;
        }
        std::vector<std::string> ips;
        if (lookup.isV4 && !v4Address.empty()) {
            ips.push_back(v4Address);
        }
        const auto result = std::make_shared<FakeDnsResult>(ips);
        deliveries.push_back([lookup, result]() { lookup.callback(result); });
        ++delivered;
    }
    if (onOtherThread) {
        std::thread([deliveries]() {
            for (const auto &d : deliveries) {
                d();
            }
        }).join();
    } else {
        for (const auto &d : deliveries) {
            d();
        }
    }
    return delivered;
}

void setSystemDnsBlocked(bool isBlocked)
{
    std::lock_guard<std::mutex> lock(g_systemMutex);
    g_isSystemBlocked = isBlocked;
    g_systemCv.notify_all();
}

void releaseSystemDns()
{
    setSystemDnsBlocked(false);
}

void setWorkerStartHeld(bool isHeld)
{
    std::lock_guard<std::mutex> lock(g_systemMutex);
    g_isWorkerStartHeld = isHeld;
    g_systemCv.notify_all();
}

int workersWaitingAtStart()
{
    std::lock_guard<std::mutex> lock(g_systemMutex);
    return g_workersWaitingAtStart;
}

int workersEnded()
{
    return g_workersEnded;
}

bool areSystemDnsWorkersDone()
{
    // In flight counts a worker from before its thread exists, so once it is 0 every worker has called
    // systemDnsWorkerStarting (started is final); the end is counted at thread exit, after that.
    return DnsProbes::systemDnsWorkersInFlight() == 0 && g_workersEnded.load() == g_workersStarted.load();
}

} // namespace fake_probe_backend

namespace diagnostic_probe_backend {

std::shared_ptr<wsnet::WSNetCancelableCallback> lookupAppDns(const std::string &host, bool isV4, AppDnsCallback callback)
{
    (void)host;
    ++(isV4 ? fake_probe_backend::counters().appDnsV4 : fake_probe_backend::counters().appDnsV6);
    auto handle = std::make_shared<FakeCancelable>(false);
    std::lock_guard<std::mutex> lock(g_mutex);
    g_heldLookups.push_back({isV4, callback, handle});
    return handle;
}

void systemDnsWorkerStarting()
{
    t_workerEnd.isWorker = true;
    ++g_workersStarted;
    std::unique_lock<std::mutex> lock(g_systemMutex);
    ++g_workersWaitingAtStart;
    g_systemCv.wait(lock, [] { return !g_isWorkerStartHeld; });
    --g_workersWaitingAtStart;
}

int lookupSystemDns(const std::string &host, bool isV4, int &addressCount)
{
    (void)host;
    ++(isV4 ? fake_probe_backend::counters().systemDnsV4 : fake_probe_backend::counters().systemDnsV6);
    std::unique_lock<std::mutex> lock(g_systemMutex);
    g_systemCv.wait(lock, [] { return !g_isSystemBlocked; });
    addressCount = 0;
    return 11001;  // a failure (WSAHOST_NOT_FOUND); the result itself does not matter here
}

std::shared_ptr<wsnet::WSNetCancelableCallback> httpGet(const std::string &url, std::uint32_t timeoutMs, bool isIgnoreSslErrors,
                                                        const std::string &overrideIp, std::uint64_t requestId, HttpCallback callback)
{
    (void)url;
    (void)timeoutMs;
    (void)isIgnoreSslErrors;
    (void)requestId;
    (void)callback;  // held: the tests check what is sent and cancelled, not the HTTP outcome
    ++fake_probe_backend::counters().http;
    auto handle = std::make_shared<FakeCancelable>(true);
    std::lock_guard<std::mutex> lock(g_mutex);
    g_httpOverrideIps.push_back(overrideIp);
    g_httpHandles.push_back(handle);
    return handle;
}

} // namespace diagnostic_probe_backend
