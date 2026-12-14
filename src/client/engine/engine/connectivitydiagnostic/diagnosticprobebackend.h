#pragma once

#include <cstdint>
#include <functional>
#include <memory>
#include <string>

namespace wsnet {
class WSNetCancelableCallback;
class WSNetDnsRequestResult;
class WSNetRequestError;
}

// The only calls through which the connectivity diagnostic's probes reach the network.
// diagnosticprobebackend.cpp forwards them to wsnet and to the OS resolver; the diagnostic's tests
// link a recording fake instead, which is how they prove that no probe goes out while a proxy is
// selected (see diagnosticprobepolicy.h).
namespace diagnostic_probe_backend {

using AppDnsCallback = std::function<void(std::shared_ptr<wsnet::WSNetDnsRequestResult>)>;
// A lookup through wsnet's resolver (c-ares). The callback may run on another thread.
std::shared_ptr<wsnet::WSNetCancelableCallback> lookupAppDns(const std::string &host, bool isV4, AppDnsCallback callback);

// A blocking lookup through the OS resolver (getaddrinfo). Called on a worker thread. Returns
// getaddrinfo's result code; addressCount is the number of addresses on success.
int lookupSystemDns(const std::string &host, bool isV4, int &addressCount);
// Called first on each system-DNS worker thread, before it decides whether its lookup may still start.
// Does nothing here; the tests hold workers in it to reproduce a cancellation in that window.
void systemDnsWorkerStarting();

using HttpCallback = std::function<void(std::uint32_t elapsedMs, std::shared_ptr<wsnet::WSNetRequestError> error,
                                        const std::string &data)>;
// A GET through wsnet's HTTP manager, optionally pinned to overrideIp. The callback may run on another
// thread.
std::shared_ptr<wsnet::WSNetCancelableCallback> httpGet(const std::string &url, std::uint32_t timeoutMs, bool isIgnoreSslErrors,
                                                        const std::string &overrideIp, std::uint64_t requestId, HttpCallback callback);

} // namespace diagnostic_probe_backend
