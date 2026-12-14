#include "diagnosticprobebackend.h"

#include <cstring>

#include <wsnet/WSNet.h>
#include <wsnet/WSNetCancelableCallback.h>
#include <wsnet/WSNetDnsRequestResult.h>
#include <wsnet/WSNetDnsResolver.h>
#include <wsnet/WSNetHttpNetworkManager.h>
#include <wsnet/WSNetHttpRequest.h>
#include <wsnet/WSNetRequestError.h>

#ifdef _WIN32
    #include <winsock2.h>
    #include <ws2tcpip.h>
#else
    #include <netdb.h>
    #include <sys/socket.h>
#endif

using namespace wsnet;

namespace diagnostic_probe_backend {

std::shared_ptr<WSNetCancelableCallback> lookupAppDns(const std::string &host, bool isV4, AppDnsCallback callback)
{
    auto wsnetCallback = [callback](std::uint64_t requestId, const std::string &hostname,
                                    std::shared_ptr<WSNetDnsRequestResult> result) {
        (void)requestId;
        (void)hostname;
        callback(result);
    };
    return WSNet::instance()->dnsResolver()->lookup(host, 0, isV4 ? IpFamily::kIpv4 : IpFamily::kIpv6, wsnetCallback);
}

void systemDnsWorkerStarting()
{
}

int lookupSystemDns(const std::string &host, bool isV4, int &addressCount)
{
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = isV4 ? AF_INET : AF_INET6;
    hints.ai_socktype = SOCK_STREAM;

    struct addrinfo *res = nullptr;
    const int rc = getaddrinfo(host.c_str(), nullptr, &hints, &res);
    addressCount = 0;
    if (rc == 0) {
        for (const struct addrinfo *node = res; node != nullptr; node = node->ai_next)
            ++addressCount;
    }
    if (res != nullptr)
        freeaddrinfo(res);
    return rc;
}

std::shared_ptr<WSNetCancelableCallback> httpGet(const std::string &url, std::uint32_t timeoutMs, bool isIgnoreSslErrors,
                                                 const std::string &overrideIp, std::uint64_t requestId, HttpCallback callback)
{
    auto httpRequest = WSNet::instance()->httpNetworkManager()->createGetRequest(url, timeoutMs, isIgnoreSslErrors);
    httpRequest->setUseDnsCache(false);
    httpRequest->setRemoveFromWhitelistIpsAfterFinish(true);
    if (!overrideIp.empty())
        httpRequest->setOverrideIp(overrideIp);

    auto wsnetCallback = [callback](std::uint64_t id, std::uint32_t elapsedMs, std::shared_ptr<WSNetRequestError> error,
                                    const std::string &data) {
        (void)id;
        callback(elapsedMs, error, data);
    };
    return WSNet::instance()->httpNetworkManager()->executeRequest(httpRequest, requestId, wsnetCallback);
}

} // namespace diagnostic_probe_backend
