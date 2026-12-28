// Review of c1c32a43, finding 3: which login failures may offer to ignore certificate errors.
//
// The real chain on a real TLS connection to a server of its own on 127.0.0.1: wsnet's CurlNetworkManager
// (libcurl, the app's CA bundle), ServerAPI, FailoverProbeExecutor and ApiResourcesManager, then what the
// engine reports (login_proxy::mapNoApiConnectivity) and what the window, the command line and the
// automatic connection do with it (login_result, saved_session::Tracker). Nothing leaves the machine.
//
// A certificate that is refused gives kSslError, for every kind of login, and nothing of the login has
// reached the server by then; a closed port or a connection dropped in the TLS handshake gives
// kNoApiConnectivity: no question, and the saved account stays usable.

#include <atomic>
#include <chrono>
#include <cstdio>
#include <functional>
#include <future>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include <boost/asio.hpp>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <spdlog/sinks/null_sink.h>
#include <spdlog/spdlog.h>

#include <cmrc/cmrc.hpp>

#include "WSNetAdvancedParameters.h"
#include "api/serverapi/serverapi.h"
#include "apiresourcesmanager/apiresourcesmanager.h"
#include "failover/ifailovercontainer.h"
#include "httpnetworkmanager/curlnetworkmanager.h"
#include "httpnetworkmanager/httprequest.h"
#include "utils/persistentsettings.h"
#include "utils/wsnet_logger.h"

#include "engine/loginproxypolicy.h"
#include "savedsession.h"
#include "utils/loginresultpolicy.h"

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

struct Certificate
{
    EVP_PKEY *key = EVP_EC_gen("P-256");
    X509 *cert = X509_new();

    explicit Certificate(const std::string &names)
    {
        X509_set_version(cert, 2);
        ASN1_INTEGER_set(X509_get_serialNumber(cert), 1);
        X509_gmtime_adj(X509_getm_notBefore(cert), -3600);
        X509_gmtime_adj(X509_getm_notAfter(cert), 86400);
        X509_set_pubkey(cert, key);
        X509_NAME *name = X509_NAME_new();
        X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char *>("wsnet test"), -1, -1, 0);
        X509_set_subject_name(cert, name);
        X509_set_issuer_name(cert, name);
        X509_NAME_free(name);
        X509V3_CTX ctx;
        X509V3_set_ctx_nodb(&ctx);
        X509V3_set_ctx(&ctx, cert, cert, nullptr, nullptr, 0);
        for (const auto &[nid, value] : {std::pair<int, std::string>{NID_subject_alt_name, names},
                                         std::pair<int, std::string>{NID_basic_constraints, "critical,CA:TRUE"},
                                         std::pair<int, std::string>{NID_key_usage, "critical,digitalSignature,keyCertSign"},
                                         std::pair<int, std::string>{NID_subject_key_identifier, "hash"},
                                         std::pair<int, std::string>{NID_authority_key_identifier, "keyid"}}) {
            X509_EXTENSION *ext = X509V3_EXT_conf_nid(nullptr, &ctx, nid, value.c_str());
            VERIFY(ext != nullptr);
            X509_add_ext(cert, ext, -1);
            X509_EXTENSION_free(ext);
        }
        VERIFY(X509_sign(cert, key, EVP_sha256()) > 0);
    }
    ~Certificate()
    {
        X509_free(cert);
        EVP_PKEY_free(key);
    }
    std::string pem() const
    {
        BIO *bio = BIO_new(BIO_s_mem());
        PEM_write_bio_X509(bio, cert);
        char *data = nullptr;
        const long size = BIO_get_mem_data(bio, &data);
        const std::string s(data, static_cast<size_t>(size));
        BIO_free(bio);
        return s;
    }
};

// A TLS server on 127.0.0.1, one connection at a time. It records what it was sent after the handshake.
class Server
{
public:
    enum class Mode { kAnswer, kDropInHandshake };

    Server(const Certificate &c, Mode mode) : mode_(mode), acceptor_(io_, {boost::asio::ip::address_v4::loopback(), 0})
    {
        ctx_ = SSL_CTX_new(TLS_server_method());
        SSL_CTX_use_certificate(ctx_, c.cert);
        SSL_CTX_use_PrivateKey(ctx_, c.key);
        port_ = acceptor_.local_endpoint().port();
        acceptor_.non_blocking(true);
        thread_ = std::thread([this] { run(); });
    }
    ~Server()
    {
        stop_ = true;
        thread_.join();
        SSL_CTX_free(ctx_);
    }
    int port() const { return port_; }
    int connections() const { return connections_; }
    std::string received()
    {
        std::lock_guard<std::mutex> l(m_);
        return received_;
    }

private:
    void run()
    {
        while (!stop_) {
            boost::asio::ip::tcp::socket socket(io_);
            boost::system::error_code ec;
            acceptor_.accept(socket, ec);
            if (ec) {
                std::this_thread::sleep_for(std::chrono::milliseconds(2));
                continue;
            }
            ++connections_;
            if (mode_ == Mode::kAnswer) {
                socket.native_non_blocking(false, ec);
                serve(socket);
            }
            socket.close(ec);
        }
    }
    void serve(boost::asio::ip::tcp::socket &socket)
    {
        SSL *ssl = SSL_new(ctx_);
        SSL_set_fd(ssl, static_cast<int>(socket.native_handle()));
        if (SSL_accept(ssl) == 1) {
            std::string request;
            char buf[4096];
            while (request.find("\r\n\r\n") == std::string::npos) {
                const int n = SSL_read(ssl, buf, sizeof(buf));
                if (n <= 0) {
                    break;
                }
                request.append(buf, static_cast<size_t>(n));
            }
            if (!request.empty()) {
                {
                    std::lock_guard<std::mutex> l(m_);
                    received_ += request;
                }
                // Enough for the failover search's own check and for an answered login (an error of the API).
                const std::string body = request.find("MyIp") != std::string::npos
                                             ? R"({"data":{"user_ip":"192.0.2.1"}})"
                                             : R"({"errorCode":702,"errorMessage":"test"})";
                const std::string answer = "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: " +
                                           std::to_string(body.size()) + "\r\n\r\n" + body;
                SSL_write(ssl, answer.data(), static_cast<int>(answer.size()));
                SSL_shutdown(ssl);
            }
        }
        SSL_free(ssl);
    }

    Mode mode_;
    boost::asio::io_context io_;
    boost::asio::ip::tcp::acceptor acceptor_;
    SSL_CTX *ctx_ = nullptr;
    int port_ = 0;
    std::atomic<bool> stop_{false};
    std::atomic<int> connections_{0};
    std::mutex m_;
    std::string received_;
    std::thread thread_;
};

// The HTTP layer: the real CurlNetworkManager; every host name is 127.0.0.1 (no DNS).
class LocalHttp : public WSNetHttpNetworkManager
{
public:
    explicit LocalHttp(boost::asio::io_context &io)
        : io_(io),
          curl_([this](std::uint64_t id, std::shared_ptr<WSNetRequestError> error) {
                    boost::asio::post(io_, [this, id, error] { onFinished(id, error); });
                },
                [](std::uint64_t, std::uint64_t, std::uint64_t) {},
                [this](std::uint64_t id, const std::string &data) {
                    boost::asio::post(io_, [this, id, data] {
                        const auto it = active_.find(id);
                        if (it != active_.end()) it->second.data += data;
                    });
                })
    {
        VERIFY(curl_.init());
    }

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
        auto cb = std::make_shared<CancelableCallback<WSNetHttpNetworkManagerFinishedCallback>>(finished);
        const std::uint64_t id = nextId_++;
        active_[id] = Active{requestId, cb, std::string()};
        curl_.executeRequest(id, request, {"127.0.0.1"}, 5000, proxy_policy::ProxySnapshot());
        return cb;
    }
    void setProxySettings(const std::string &, const std::string &, const std::string &) override {}
    std::shared_ptr<WSNetCancelableCallback> setWhitelistIpsCallback(WSNetHttpNetworkManagerWhitelistIpsCallback) override { return nullptr; }
    std::shared_ptr<WSNetCancelableCallback> setWhitelistSocketsCallback(WSNetHttpNetworkManagerWhitelistSocketsCallback) override { return nullptr; }

private:
    struct Active
    {
        std::uint64_t callerId = 0;
        std::shared_ptr<CancelableCallback<WSNetHttpNetworkManagerFinishedCallback>> callback;
        std::string data;
    };
    void onFinished(std::uint64_t id, std::shared_ptr<WSNetRequestError> error)
    {
        const Active a = active_[id];
        active_.erase(id);
        a.callback->call(a.callerId, 1u, error, a.data);
    }

    boost::asio::io_context &io_;
    std::map<std::uint64_t, Active> active_;
    std::uint64_t nextId_ = 0;
    CurlNetworkManager curl_;
};

class LocalFailover : public BaseFailover
{
public:
    LocalFailover(int i, int port) : BaseFailover("local-" + std::to_string(i)), i_(i), port_(port) {}
    bool getData(bool, std::vector<FailoverData> &data, FailoverCallback) override
    {
        data.push_back(FailoverData("api" + std::to_string(i_) + ".fake.test:" + std::to_string(port_)));
        return true;
    }
    std::string name() const override { return "local" + std::to_string(i_); }

private:
    int i_;
    int port_;
};

class LocalContainer : public IFailoverContainer
{
public:
    explicit LocalContainer(int port) : port_(port) {}
    int count() const override { return 2; }
    std::unique_ptr<BaseFailover> first() override { return std::make_unique<LocalFailover>(0, port_); }
    std::unique_ptr<BaseFailover> next(const std::string &uid) override
    {
        return uid == "local-0" ? std::make_unique<LocalFailover>(1, port_) : nullptr;
    }
    std::unique_ptr<BaseFailover> failoverById(const std::string &uid, int *outInd) override
    {
        const int i = uid == "local-0" ? 0 : uid == "local-1" ? 1 : -1;
        if (outInd) *outInd = i;
        return i < 0 ? nullptr : std::make_unique<LocalFailover>(i, port_);
    }
    std::vector<std::string> allUids() const override { return {"local-0", "local-1"}; }

private:
    int port_;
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

enum class Login { kPasswordToken, kPassword, kSignupToken, kSignup, kSavedSession };

struct Rig
{
    boost::asio::io_context io;
    boost::asio::executor_work_guard<boost::asio::io_context::executor_type> work{boost::asio::make_work_guard(io)};
    std::thread thread;
    LocalHttp http{io};
    LocalContainer failovers;
    NoAdvanced advanced;
    PersistentSettings settings{std::string()};
    std::shared_ptr<ConnectState> connectState = std::make_shared<ConnectState>();
    std::unique_ptr<ServerAPI> api;
    std::unique_ptr<ApiResourcesManager> manager;

    explicit Rig(int port) : failovers(port)
    {
        api = std::make_unique<ServerAPI>(io, &http, &failovers, settings, &advanced, connectState);
        manager = std::make_unique<ApiResourcesManager>(io, api.get(), settings, connectState);
        manager->setAuthHash("test-session");
        thread = std::thread([this] { io.run(); });
    }
    ~Rig()
    {
        std::promise<void> done;
        boost::asio::post(io, [this, &done] { manager.reset(); api.reset(); done.set_value(); });
        done.get_future().wait();
        work.reset();
        io.stop();
        thread.join();
    }

    LoginResult login(Login kind)
    {
        auto p = std::make_shared<std::promise<LoginResult>>();
        auto f = p->get_future();
        auto isSet = std::make_shared<std::atomic<bool>>(false);
        const auto keep = manager->setCallback([p, isSet](ApiResourcesManagerNotification, LoginResult result, const std::string &) {
            if (!isSet->exchange(true)) p->set_value(result);
        });
        switch (kind) {
        case Login::kPasswordToken: manager->authTokenLogin("user", false); break;
        case Login::kPassword: manager->login("user", "secret-password", "123456", "token"); break;
        case Login::kSignupToken: manager->authTokenSignup("user", false); break;
        case Login::kSignup: manager->signup("user", "secret-password", "", "", "", "token"); break;
        case Login::kSavedSession: manager->loginWithAuthHash(); break;
        }
        const bool isDone = f.wait_for(std::chrono::seconds(30)) == std::future_status::ready;
        VERIFY(isDone);
        return isDone ? f.get() : LoginResult::kSuccess;
    }
};

// What the engine makes of wsnet's result (Engine::reportCertificateError, reportNoApiConnectivity).
LoginResult engineResult(LoginResult result, bool isIgnoring)
{
    using E = login_proxy::NoApiConnectivityError;
    if (result != LoginResult::kSslError && result != LoginResult::kNoApiConnectivity) {
        return result;
    }
    const E e = login_proxy::mapNoApiConnectivity(false, true, result == LoginResult::kSslError, isIgnoring);
    return e == E::kCertificateError ? LoginResult::kSslError : LoginResult::kNoApiConnectivity;
}

constexpr Login kAll[] = {Login::kPasswordToken, Login::kPassword, Login::kSignupToken, Login::kSignup, Login::kSavedSession};

void verifyRefused(int port, Server &server)
{
    for (Login kind : kAll) {
        Rig rig(port);
        for (int again = 0; again < 2; ++again) {  // the second fails at once, for the same reason
            const LoginResult result = rig.login(kind);
            VERIFY(result == LoginResult::kSslError);
            const LoginResult reported = engineResult(result, false);
            VERIFY(login_result::isCertificateBypassOffered(reported));
            VERIFY(!login_result::isConnectivityOnly(reported));
            saved_session::Tracker saved;  // a saved account shown before the login failed
            saved.onLoginFinished();
            saved.onLoginError(login_result::isConnectivityOnly(reported));
            VERIFY(!saved.isConnectAllowed(LOGIN_STATE_LOGIN_ERROR));
            VERIFY(!login_result::isCertificateBypassOffered(engineResult(result, true)));
        }
    }
    VERIFY(server.connections() > 0);
    VERIFY(server.received().empty());  // no password, token or session was sent
}

void verifyUnreachable(int port)
{
    for (Login kind : kAll) {
        Rig rig(port);
        for (int again = 0; again < 2; ++again) {
            const LoginResult result = rig.login(kind);
            VERIFY(result == LoginResult::kNoApiConnectivity);
            const LoginResult reported = engineResult(result, false);
            VERIFY(!login_result::isCertificateBypassOffered(reported));
            VERIFY(login_result::isConnectivityOnly(reported));
            saved_session::Tracker saved;
            saved.onLoginFinished();
            saved.onLoginError(login_result::isConnectivityOnly(reported));
            VERIFY(saved.isConnectAllowed(LOGIN_STATE_LOGIN_ERROR));
        }
    }
}

template <typename F>
void test(const char *name, F f)
{
    const int start = g_failures;
    f();
    std::printf("%s %s\n", g_failures == start ? "ok  " : "FAIL", name);
}

} // namespace

int main()
{
    static spdlog::logger logger("wsnet", std::make_shared<spdlog::sinks::null_sink_mt>());
    g_logger = &logger;
    const Certificate good("DNS:api.api0.fake.test,DNS:api.api1.fake.test");
    const Certificate otherName("DNS:other.fake.test");

    test("a trusted certificate: the server's answer arrives (the test server is sound)", [&] {
        g_testTrustedCertificate = good.pem();
        Server server(good, Server::Mode::kAnswer);
        Rig rig(server.port());
        const LoginResult result = rig.login(Login::kPassword);
        VERIFY(result != LoginResult::kSslError && result != LoginResult::kNoApiConnectivity && result != LoginResult::kNoConnectivity);
        VERIFY(!server.received().empty());
    });
    test("an untrusted certificate: a certificate error, nothing sent", [&] {
        g_testTrustedCertificate.clear();
        Server server(good, Server::Mode::kAnswer);
        verifyRefused(server.port(), server);
    });
    test("a certificate for another name: a certificate error, nothing sent", [&] {
        g_testTrustedCertificate = otherName.pem();
        Server server(otherName, Server::Mode::kAnswer);
        verifyRefused(server.port(), server);
    });
    test("only after certificate errors are ignored does the login reach that server", [&] {
        g_testTrustedCertificate.clear();
        Server server(good, Server::Mode::kAnswer);
        Rig rig(server.port());
        VERIFY(rig.login(Login::kPassword) == LoginResult::kSslError);
        VERIFY(server.received().empty());
        rig.api->setIgnoreSslErrors(true);
        const LoginResult result = rig.login(Login::kPassword);
        VERIFY(result != LoginResult::kSslError && result != LoginResult::kNoApiConnectivity);
        VERIFY(!server.received().empty());
    });
    test("a connection dropped in the TLS handshake: no connection to the servers", [&] {
        Server server(good, Server::Mode::kDropInHandshake);
        verifyUnreachable(server.port());
        VERIFY(server.connections() > 0);
    });
    test("a closed port: no connection to the servers", [&] {
        int port = 0;
        {
            Server server(good, Server::Mode::kAnswer);
            port = server.port();
        }
        verifyUnreachable(port);
    });

    if (g_failures) {
        std::printf("%d check(s) failed\n", g_failures);
        return 1;
    }
    std::printf("All certificate failure tests passed.\n");
    return 0;
}
