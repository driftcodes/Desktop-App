// Run #32, N1: the saved-session retry against wsnet's real ServerAPI (pinned commit).
//
// wsnet's ServerAPI, ServerAPI_impl, FailoverProbeExecutor and BaseRequest are compiled as they are;
// only the HTTP layer is replaced by a fake that records every request it is given and answers it
// on the ServerAPI thread a little later (like curl does). The fork's decision
// (login_proxy::SessionLoginRecovery + shouldResetFailoverBeforeSend) drives the retry, and the
// engine's order is reproduced: resetFailover() then session(), back to back from another thread.
//
// What it shows:
//  - after every failover failed with no earlier success, ServerAPI stays "all failovers failed":
//    a later session request fails at once with kFailoverFailed and nothing reaches the HTTP layer,
//    even when the server answers again (the state of run #32);
//  - the retry granted by SessionLoginRecovery resets the failover first, and its session request
//    then really goes out (the fake sees a new Session request) and succeeds;
//  - a request already waiting for a probe is not lost by the reset: it is answered too;
//  - a login of the user's own, a login blocked by an invalid proxy and a second retry do not reset;
//  - patch 0002: a refused certificate is reported as such, never as servers out of reach, for as long
//    as the search remembers it, and nothing else is reported that way.

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <functional>
#include <future>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include <boost/asio.hpp>
#include <spdlog/spdlog.h>
#include <spdlog/sinks/null_sink.h>

#include "api/serverapi/serverapi.h"
#include "failover/ifailovercontainer.h"
#include "httpnetworkmanager/httprequest.h"
#include "utils/cancelablecallback.h"
#include "utils/persistentsettings.h"
#include "utils/wsnet_logger.h"
#include "WSNetAdvancedParameters.h"

#include "engine/loginproxypolicy.h"

using namespace wsnet;

namespace {

int g_failures = 0;
#define VERIFY(cond)                                                                       \
    do {                                                                                   \
        if (!(cond)) {                                                                     \
            std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                    \
            ++g_failures;                                                                  \
        }                                                                                  \
    } while (0)

enum class Answer { kOk, kRefused, kCertificate, kNoNetwork };

class FakeError : public WSNetRequestError
{
public:
    explicit FakeError(Answer answer) : answer_(answer), ok_(answer == Answer::kOk) {}
    bool isSuccess() const override { return ok_; }
    bool isDnsError() const override { return false; }
    bool isCurlError() const override { return !ok_; }
    std::string toString() const override { return ok_ ? "ok" : "connect refused (fake)"; }
    bool isNoNetworkError() const override { return answer_ == Answer::kNoNetwork; }  // a refusing proxy is not "offline"
    bool isCertificateError() const override { return answer_ == Answer::kCertificate; }
    int httpResponseCode() const override { return ok_ ? 200 : 0; }

private:
    Answer answer_;
    bool ok_;
};

// Answers on the ServerAPI's io_context after a short delay; records the URL of every request.
class FakeHttp : public WSNetHttpNetworkManager
{
public:
    explicit FakeHttp(boost::asio::io_context &io) : io_(io) {}

    std::shared_ptr<WSNetHttpRequest> createGetRequest(const std::string &url, std::uint32_t t, bool ign) override
    {
        return std::make_shared<HttpRequest>(url, t, HttpMethod::kGet, ign, std::string());
    }
    std::shared_ptr<WSNetHttpRequest> createPostRequest(const std::string &url, std::uint32_t t, const std::string &d, bool ign) override
    {
        return std::make_shared<HttpRequest>(url, t, HttpMethod::kPost, ign, d);
    }
    std::shared_ptr<WSNetHttpRequest> createPutRequest(const std::string &url, std::uint32_t t, const std::string &d, bool ign) override
    {
        return std::make_shared<HttpRequest>(url, t, HttpMethod::kPut, ign, d);
    }
    std::shared_ptr<WSNetHttpRequest> createDeleteRequest(const std::string &url, std::uint32_t t, bool ign) override
    {
        return std::make_shared<HttpRequest>(url, t, HttpMethod::kDelete, ign, std::string());
    }

    std::shared_ptr<WSNetCancelableCallback> executeRequestEx(const std::shared_ptr<WSNetHttpRequest> &request, std::uint64_t requestId,
                                                              WSNetHttpNetworkManagerFinishedCallback finished,
                                                              WSNetHttpNetworkManagerProgressCallback, WSNetHttpNetworkManagerReadyDataCallback) override
    {
        const std::string url = request->url();
        {
            std::lock_guard<std::mutex> l(m_);
            urls_.push_back(url);
        }
        auto cb = std::make_shared<CancelableCallback<WSNetHttpNetworkManagerFinishedCallback>>(finished);
        const Answer answer = answers_[url.find("api1.") != std::string::npos ? 1 : 0].load();
        auto timer = std::make_shared<boost::asio::steady_timer>(io_, std::chrono::milliseconds(delayMs_.load()));
        timer->async_wait([timer, cb, requestId, answer, url](const boost::system::error_code &) {
            if (answer != Answer::kOk) {
                cb->call(requestId, 1u, std::make_shared<FakeError>(answer), std::string());
            } else if (url.find("MyIp") != std::string::npos) {
                cb->call(requestId, 1u, std::make_shared<FakeError>(Answer::kOk), std::string(R"({"data":{"user_ip":"192.0.2.1"}})"));
            } else {
                cb->call(requestId, 1u, std::make_shared<FakeError>(Answer::kOk), std::string(R"({"data":{"session_auth_hash":"x"}})"));
            }
        });
        return cb;
    }

    void setProxySettings(const std::string &, const std::string &, const std::string &) override {}
    std::shared_ptr<WSNetCancelableCallback> setWhitelistIpsCallback(WSNetHttpNetworkManagerWhitelistIpsCallback) override { return nullptr; }
    std::shared_ptr<WSNetCancelableCallback> setWhitelistSocketsCallback(WSNetHttpNetworkManagerWhitelistSocketsCallback) override { return nullptr; }

    void setServerUp(bool up) { setAnswers(up ? Answer::kOk : Answer::kRefused, up ? Answer::kOk : Answer::kRefused); }
    // Of the first failover's domain and the second's.
    void setAnswers(Answer first, Answer second)
    {
        answers_[0] = first;
        answers_[1] = second;
    }
    void setDelayMs(int ms) { delayMs_ = ms; }
    size_t count()
    {
        std::lock_guard<std::mutex> l(m_);
        return urls_.size();
    }
    size_t countContaining(const std::string &s, size_t from = 0)
    {
        std::lock_guard<std::mutex> l(m_);
        size_t n = 0;
        for (size_t i = from; i < urls_.size(); ++i) {
            if (urls_[i].find(s) != std::string::npos) ++n;
        }
        return n;
    }

private:
    boost::asio::io_context &io_;
    std::mutex m_;
    std::vector<std::string> urls_;
    std::atomic<Answer> answers_[2] = {Answer::kRefused, Answer::kRefused};
    std::atomic<int> delayMs_{20};
};

class FakeFailover : public BaseFailover
{
public:
    explicit FakeFailover(int i) : BaseFailover("fake-" + std::to_string(i)), i_(i) {}
    bool getData(bool, std::vector<FailoverData> &data, FailoverCallback) override
    {
        data.push_back(FailoverData("api" + std::to_string(i_) + ".fake.test"));
        return true;
    }
    std::string name() const override { return "fake" + std::to_string(i_); }

private:
    int i_;
};

class FakeContainer : public IFailoverContainer
{
public:
    int count() const override { return 2; }
    std::unique_ptr<BaseFailover> first() override { return std::make_unique<FakeFailover>(0); }
    std::unique_ptr<BaseFailover> next(const std::string &uid) override
    {
        int ind = -1;
        failoverById(uid, &ind);
        if (ind < 0 || ind + 1 >= count()) return nullptr;
        return std::make_unique<FakeFailover>(ind + 1);
    }
    std::unique_ptr<BaseFailover> failoverById(const std::string &uid, int *outInd) override
    {
        for (int i = 0; i < count(); ++i) {
            if (uid == "fake-" + std::to_string(i)) {
                if (outInd) *outInd = i;
                return std::make_unique<FakeFailover>(i);
            }
        }
        if (outInd) *outInd = -1;
        return nullptr;
    }
    std::vector<std::string> allUids() const override { return {"fake-0", "fake-1"}; }
};

class NoAdvanced : public WSNetAdvancedParameters
{
public:
    void setAPIExtraTLSPadding(bool) override {}
    bool isAPIExtraTLSPadding() const override { return false; }
    void setIgnoreCountryOverride(bool) override {}
    bool isIgnoreCountryOverride() const override { return false; }
    void setCountryOverrideValue(const std::string &) override {}
    std::string countryOverrideValue() const override { return std::string(); }
    void setLogApiResponce(bool) override {}
    bool isLogApiResponce() const override { return false; }
    void setSuppressBridgeApiTokenRequest(bool) override {}
    bool isSuppressBridgeApiTokenRequest() const override { return false; }
};

struct Result
{
    std::promise<ServerApiRetCode> p;
};

// One session request, from the calling thread (the engine's), as ApiResourcesManager makes it.
std::future<ServerApiRetCode> sendSession(ServerAPI &api, std::shared_ptr<WSNetCancelableCallback> *keep)
{
    auto r = std::make_shared<std::promise<ServerApiRetCode>>();
    auto f = r->get_future();
    *keep = api.session("authhash", "", "", 0, 0, [r](ServerApiRetCode code, const std::string &) { r->set_value(code); });
    return f;
}

bool waitFor(std::future<ServerApiRetCode> &f, ServerApiRetCode &out)
{
    if (f.wait_for(std::chrono::seconds(20)) != std::future_status::ready) return false;
    out = f.get();
    return true;
}

// Run #32's sequence in SessionLoginRecovery: a session login failed because the proxy did not
// answer; the proxy answers again; the one retry is granted and started.
login_proxy::LoginAttempt grantedRetry(login_proxy::SessionLoginRecovery &r)
{
    r.onLoginStarted(login_proxy::LoginKind::kSession, false);
    login_proxy::LoginAttempt failed;
    bool unambiguous = false;
    r.onResult(failed, unambiguous);
    r.onProxyUnreachable(failed, unambiguous);
    const bool granted = r.takeRetry(true, true, false, true);
    VERIFY(granted);
    return r.onLoginStarted(login_proxy::LoginKind::kSession, false);
}

struct Rig
{
    boost::asio::io_context io;
    boost::asio::executor_work_guard<boost::asio::io_context::executor_type> work{boost::asio::make_work_guard(io)};
    std::thread thread;
    FakeHttp http{io};
    FakeContainer failovers;
    NoAdvanced advanced;
    PersistentSettings settings{std::string()};
    std::shared_ptr<ConnectState> connectState = std::make_shared<ConnectState>();
    std::unique_ptr<ServerAPI> api;

    Rig()
    {
        api = std::make_unique<ServerAPI>(io, &http, &failovers, settings, &advanced, connectState);
        thread = std::thread([this] { io.run(); });
    }
    ~Rig()
    {
        // ServerAPI is destroyed on its own thread, like WSNet does.
        std::promise<void> done;
        boost::asio::post(io, [this, &done] { api.reset(); done.set_value(); });
        done.get_future().wait();
        work.reset();
        io.stop();
        thread.join();
    }

    // The state run #32 left: the first login with the proxy down; every failover failed.
    void reachFailedState()
    {
        http.setServerUp(false);
        std::shared_ptr<WSNetCancelableCallback> keep;
        auto f = sendSession(*api, &keep);
        ServerApiRetCode code{};
        VERIFY(waitFor(f, code));
        VERIFY(code == ServerApiRetCode::kFailoverFailed);
        VERIFY(http.count() > 0);  // the first attempt did go out (fast path, then the probe)
    }
};

void testFailedStateIsRetained()
{
    const int start = g_failures;
    Rig rig;
    rig.reachFailedState();
    rig.http.setServerUp(true);  // the proxy answers again

    const size_t before = rig.http.count();
    std::shared_ptr<WSNetCancelableCallback> keep;
    auto f = sendSession(*rig.api, &keep);
    ServerApiRetCode code{};
    VERIFY(waitFor(f, code));
    // Run #32: failed at once, and nothing was sent.
    VERIFY(code == ServerApiRetCode::kFailoverFailed);
    VERIFY(rig.http.count() == before);
    std::printf("%s retained failed state: later request fails without being sent\n", g_failures == start ? "ok  " : "FAIL");
}

void testRetryResetsAndReallySends()
{
    const int start = g_failures;
    Rig rig;
    rig.reachFailedState();
    rig.http.setServerUp(true);

    login_proxy::SessionLoginRecovery recovery;
    const login_proxy::LoginAttempt retry = grantedRetry(recovery);
    VERIFY(retry.isRetry);

    const size_t before = rig.http.count();
    std::shared_ptr<WSNetCancelableCallback> keep;
    // Engine::onLoginRequestSent (the fork's decision), then ApiResourcesManager::loginWithAuthHash:
    // back to back, from this thread.
    if (login_proxy::shouldResetFailoverBeforeSend(retry)) {
        rig.api->resetFailover();
    }
    auto f = sendSession(*rig.api, &keep);
    ServerApiRetCode code{};
    VERIFY(waitFor(f, code));
    VERIFY(code == ServerApiRetCode::kSuccess);
    VERIFY(rig.http.countContaining("Session", before) == 1);  // a real new session request
    VERIFY(rig.http.count() > before + 1);                      // after a new failover search
    std::printf("%s granted retry: reset first, the session request is sent and succeeds\n", g_failures == start ? "ok  " : "FAIL");
}

void testQueuedRequestSurvivesReset()
{
    const int start = g_failures;
    Rig rig;
    rig.reachFailedState();
    rig.http.setServerUp(true);
    rig.http.setDelayMs(300);

    // A request already waiting for a failover search (started by a reset of something else).
    rig.api->resetFailover();
    std::shared_ptr<WSNetCancelableCallback> keepA, keepB;
    auto a = sendSession(*rig.api, &keepA);
    std::this_thread::sleep_for(std::chrono::milliseconds(50));  // its search is in flight

    login_proxy::SessionLoginRecovery recovery;
    const login_proxy::LoginAttempt retry = grantedRetry(recovery);
    if (login_proxy::shouldResetFailoverBeforeSend(retry)) {
        rig.api->resetFailover();
    }
    auto b = sendSession(*rig.api, &keepB);

    ServerApiRetCode codeA{}, codeB{};
    VERIFY(waitFor(a, codeA));
    VERIFY(waitFor(b, codeB));
    VERIFY(codeA == ServerApiRetCode::kSuccess);
    VERIFY(codeB == ServerApiRetCode::kSuccess);
    std::printf("%s a request waiting for the search is answered after the reset\n", g_failures == start ? "ok  " : "FAIL");
}

// Build #43: a login or signup the user starts after a failed search, as Engine::onLoginRequestSent does it.
void testUsersOwnLoginSearchesAgain()
{
    const int start = g_failures;
    Rig rig;
    rig.reachFailedState();
    login_proxy::SessionLoginRecovery recovery;
    const auto attempt = [&](bool expected) {
        const size_t before = rig.http.count();
        const login_proxy::LoginAttempt a = recovery.onLoginStarted(login_proxy::LoginKind::kCredentials, false);
        VERIFY(login_proxy::shouldRetryFailedDiscoveryBeforeSend(a));
        rig.api->retryFailedDiscovery();
        std::shared_ptr<WSNetCancelableCallback> keep;
        auto r = std::make_shared<std::promise<ServerApiRetCode>>();
        auto f = r->get_future();
        keep = rig.api->authTokenLogin("user", false, [r](ServerApiRetCode code, const std::string &) { r->set_value(code); });
        ServerApiRetCode code{};
        VERIFY(waitFor(f, code));
        VERIFY((code == ServerApiRetCode::kSuccess) == expected);
        VERIFY(rig.http.count() > before);  // it was really sent
    };
    attempt(false);  // still down: a real attempt all the same
    rig.http.setServerUp(true);
    attempt(true);
    attempt(true);
    std::printf("%s the user's own login after a failed search starts a new one\n", g_failures == start ? "ok  " : "FAIL");
}

void testWorkingServerIsKept()
{
    const int start = g_failures;
    Rig rig;
    rig.http.setServerUp(true);
    std::shared_ptr<WSNetCancelableCallback> keep;
    auto f = sendSession(*rig.api, &keep);
    ServerApiRetCode code{};
    VERIFY(waitFor(f, code) && code == ServerApiRetCode::kSuccess);
    const size_t before = rig.http.count();
    rig.api->retryFailedDiscovery();
    auto g = sendSession(*rig.api, &keep);
    VERIFY(waitFor(g, code) && code == ServerApiRetCode::kSuccess);
    VERIFY(rig.http.count() == before + 1);  // the request alone, no search
    std::printf("%s a server that works is kept\n", g_failures == start ? "ok  " : "FAIL");
}

void testSearchUnderWayGoesOn()
{
    const int start = g_failures;
    size_t requests[2] = {};
    for (int i = 0; i < 2; ++i) {
        Rig rig;
        rig.http.setAnswers(Answer::kRefused, Answer::kOk);
        rig.http.setDelayMs(150);
        std::shared_ptr<WSNetCancelableCallback> keepA, keepB;
        auto a = sendSession(*rig.api, &keepA);
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        if (i) rig.api->retryFailedDiscovery();
        auto b = sendSession(*rig.api, &keepB);
        ServerApiRetCode codeA{}, codeB{};
        VERIFY(waitFor(a, codeA) && codeA == ServerApiRetCode::kSuccess);
        VERIFY(waitFor(b, codeB) && codeB == ServerApiRetCode::kSuccess);
        requests[i] = rig.http.count();
    }
    VERIFY(requests[0] == requests[1]);
    std::printf("%s a search under way goes on\n", g_failures == start ? "ok  " : "FAIL");
}

void testWhatStartsANewSearch()
{
    const int start = g_failures;
    login_proxy::LoginAttempt a;
    VERIFY(!login_proxy::shouldRetryFailedDiscoveryBeforeSend(a));  // the saved session's
    a.isRetry = true;
    VERIFY(!login_proxy::shouldRetryFailedDiscoveryBeforeSend(a));  // it has the reset of its own
    a = login_proxy::LoginAttempt();
    a.kind = login_proxy::LoginKind::kCredentials;
    VERIFY(login_proxy::shouldRetryFailedDiscoveryBeforeSend(a));
    a.isProxyBlocked = true;
    VERIFY(!login_proxy::shouldRetryFailedDiscoveryBeforeSend(a));
    std::printf("%s only the user's own logins start a new search\n", g_failures == start ? "ok  " : "FAIL");
}

void testWhatDoesNotReset()
{
    const int start = g_failures;
    login_proxy::SessionLoginRecovery r;
    // A login or signup of the user's own (both LoginKind::kCredentials): never a retry.
    VERIFY(!login_proxy::shouldResetFailoverBeforeSend(r.onLoginStarted(login_proxy::LoginKind::kCredentials, false)));
    // An ordinary session login (app start).
    VERIFY(!login_proxy::shouldResetFailoverBeforeSend(r.onLoginStarted(login_proxy::LoginKind::kSession, false)));

    // The granted retry, then a second failure: no second retry, so no second reset.
    login_proxy::SessionLoginRecovery r2;
    const login_proxy::LoginAttempt retry = grantedRetry(r2);
    VERIFY(login_proxy::shouldResetFailoverBeforeSend(retry));
    login_proxy::LoginAttempt res;
    bool unambiguous = false;
    r2.onResult(res, unambiguous);
    r2.onProxyUnreachable(res, unambiguous);
    VERIFY(!r2.takeRetry(true, true, false, true));
    VERIFY(!login_proxy::shouldResetFailoverBeforeSend(r2.onLoginStarted(login_proxy::LoginKind::kSession, false)));

    // A granted retry replaced by the user's own login: that login is not the retry.
    login_proxy::SessionLoginRecovery r3;
    r3.onLoginStarted(login_proxy::LoginKind::kSession, false);
    r3.onResult(res, unambiguous);
    r3.onProxyUnreachable(res, unambiguous);
    VERIFY(r3.takeRetry(true, true, false, true));
    VERIFY(!login_proxy::shouldResetFailoverBeforeSend(r3.onLoginStarted(login_proxy::LoginKind::kCredentials, false)));

    // A retry that would start with a blocked (invalid) proxy sends nothing: no reset.
    login_proxy::LoginAttempt blocked;
    blocked.kind = login_proxy::LoginKind::kSession;
    blocked.isRetry = true;
    blocked.isProxyBlocked = true;
    VERIFY(!login_proxy::shouldResetFailoverBeforeSend(blocked));

    // A logout cancels a granted retry that waited for the network.
    login_proxy::SessionLoginRecovery r4;
    r4.onLoginStarted(login_proxy::LoginKind::kSession, false);
    r4.onResult(res, unambiguous);
    r4.onProxyUnreachable(res, unambiguous);
    VERIFY(r4.takeRetry(true, true, false, true));
    r4.onLogout();
    VERIFY(!login_proxy::shouldResetFailoverBeforeSend(r4.onLoginStarted(login_proxy::LoginKind::kSession, false)));
    std::printf("%s no full reset for the user's own logins, a second retry, a blocked proxy or after a logout\n", g_failures == start ? "ok  " : "FAIL");
}

ServerApiRetCode sessionResult(Rig &rig)
{
    std::shared_ptr<WSNetCancelableCallback> keep;
    auto f = sendSession(*rig.api, &keep);
    ServerApiRetCode code{};
    VERIFY(waitFor(f, code));
    return code;
}

void testRefusedCertificateIsReported()
{
    const int start = g_failures;
    // Whichever server's certificate was refused, and whatever stopped the other one.
    for (const auto &[first, second] : {std::pair{Answer::kCertificate, Answer::kCertificate}, std::pair{Answer::kCertificate, Answer::kRefused},
                                        std::pair{Answer::kRefused, Answer::kCertificate}, std::pair{Answer::kCertificate, Answer::kNoNetwork}}) {
        Rig rig;
        rig.http.setAnswers(first, second);
        VERIFY(sessionResult(rig) == ServerApiRetCode::kCertificateError);
    }
    std::printf("%s a refused certificate is reported, not servers out of reach\n", g_failures == start ? "ok  " : "FAIL");
}

void testOnlyACertificateIsReportedAsOne()
{
    const int start = g_failures;
    {
        Rig rig;
        rig.http.setAnswers(Answer::kRefused, Answer::kRefused);
        VERIFY(sessionResult(rig) == ServerApiRetCode::kFailoverFailed);
    }
    {
        Rig rig;
        rig.http.setAnswers(Answer::kNoNetwork, Answer::kNoNetwork);
        VERIFY(sessionResult(rig) == ServerApiRetCode::kNoNetworkConnection);
    }
    {
        Rig rig;  // the next server is reached: the refused one does not matter
        rig.http.setAnswers(Answer::kCertificate, Answer::kOk);
        VERIFY(sessionResult(rig) == ServerApiRetCode::kSuccess);
    }
    std::printf("%s other failures are not reported as a certificate error\n", g_failures == start ? "ok  " : "FAIL");
}

void testCertificateErrorLastsAsLongAsTheSearchRemembersIt()
{
    const int start = g_failures;
    Rig rig;
    rig.http.setAnswers(Answer::kCertificate, Answer::kRefused);
    VERIFY(sessionResult(rig) == ServerApiRetCode::kCertificateError);
    // The retained failed state answers without sending; it is still about the certificate.
    const size_t before = rig.http.count();
    rig.http.setAnswers(Answer::kRefused, Answer::kRefused);
    VERIFY(sessionResult(rig) == ServerApiRetCode::kCertificateError);
    VERIFY(rig.http.count() == before);
    // A new search starts without it.
    rig.api->resetFailover();
    VERIFY(sessionResult(rig) == ServerApiRetCode::kFailoverFailed);
    VERIFY(rig.http.count() > before);
    // So does the user's next login.
    rig.http.setAnswers(Answer::kCertificate, Answer::kRefused);
    rig.api->retryFailedDiscovery();
    VERIFY(sessionResult(rig) == ServerApiRetCode::kCertificateError);
    rig.http.setAnswers(Answer::kRefused, Answer::kRefused);
    rig.api->retryFailedDiscovery();
    VERIFY(sessionResult(rig) == ServerApiRetCode::kFailoverFailed);
    std::printf("%s a certificate error lasts until the search starts afresh\n", g_failures == start ? "ok  " : "FAIL");
}

} // namespace

int main()
{
    static spdlog::logger logger("wsnet", std::make_shared<spdlog::sinks::null_sink_mt>());
    g_logger = &logger;

    testFailedStateIsRetained();
    testRetryResetsAndReallySends();
    testQueuedRequestSurvivesReset();
    testUsersOwnLoginSearchesAgain();
    testWorkingServerIsKept();
    testSearchUnderWayGoesOn();
    testWhatStartsANewSearch();
    testWhatDoesNotReset();
    testRefusedCertificateIsReported();
    testOnlyACertificateIsReportedAsOne();
    testCertificateErrorLastsAsLongAsTheSearchRemembersIt();

    if (g_failures) {
        std::printf("%d check(s) failed\n", g_failures);
        return 1;
    }
    std::printf("All session retry failover tests passed.\n");
    return 0;
}
