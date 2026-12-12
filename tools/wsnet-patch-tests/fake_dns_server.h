// Fake UDP DNS server shared by the wsnet patch tests: counts the queries it actually receives.
#pragma once

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>

namespace wsnet_test {

// UDP DNS server on 127.0.0.77:53 (wsnet always uses port 53, so the tests need root or
// CAP_NET_BIND_SERVICE; they skip otherwise): answers the names in `answered` with 192.0.2.1 (from the
// `answerFromQuery`-th query of that name on), stays silent for every other name.
class FakeDnsServer
{
public:
    // lastOctet: listens on 127.0.0.<lastOctet>:53
    explicit FakeDnsServer(std::set<std::string> answered, int answerFromQuery = 1, int lastOctet = 77)
        : answered_(std::move(answered)), answerFromQuery_(answerFromQuery), lastOctet_(lastOctet)
    {
        fd_ = ::socket(AF_INET, SOCK_DGRAM, 0);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(0x7F000000u | static_cast<unsigned>(lastOctet));
        addr.sin_port = htons(53);
        isBound_ = ::bind(fd_, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) == 0;
        thread_ = std::thread([this] { run(); });
    }
    ~FakeDnsServer()
    {
        stop_ = true;
        thread_.join();
        ::close(fd_);
    }
    bool isBound() const { return isBound_; }
    std::string address() const { return "127.0.0." + std::to_string(lastOctet_); }

    // when the first query for name arrived (zero if none yet)
    std::chrono::steady_clock::time_point firstQueryAt(const std::string &name)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return firstAt_[name];
    }

    int queriesFor(const std::string &name)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return counts_[name];
    }

    bool waitForQueries(const std::string &name, int count, std::chrono::milliseconds timeout)
    {
        std::unique_lock<std::mutex> lock(mutex_);
        return cv_.wait_for(lock, timeout, [&] { return counts_[name] >= count; });
    }

private:
    void run()
    {
        unsigned char buf[512];
        while (!stop_) {
            pollfd p{fd_, POLLIN, 0};
            if (::poll(&p, 1, 20) <= 0)
                continue;
            sockaddr_in from{};
            socklen_t fromLen = sizeof(from);
            const ssize_t n = ::recvfrom(fd_, buf, sizeof(buf), 0, reinterpret_cast<sockaddr *>(&from), &fromLen);
            if (n < 17)
                continue;
            // QNAME starts after the 12-byte header
            std::string name;
            size_t pos = 12;
            while (pos < static_cast<size_t>(n) && buf[pos] != 0) {
                const size_t len = buf[pos];
                if (!name.empty())
                    name += '.';
                name.append(reinterpret_cast<char *>(buf + pos + 1), len);
                pos += len + 1;
            }
            const size_t questionEnd = pos + 1 + 4;   // terminating zero, QTYPE, QCLASS
            if (questionEnd > static_cast<size_t>(n))
                continue;
            const std::uint16_t qtype = static_cast<std::uint16_t>((buf[pos + 1] << 8) | buf[pos + 2]);
            int count;
            {
                std::lock_guard<std::mutex> lock(mutex_);
                count = ++counts_[name];
                if (count == 1)
                    firstAt_[name] = std::chrono::steady_clock::now();
            }
            cv_.notify_all();
            if (!answered_.count(name) || count < answerFromQuery_)
                continue;
            // response: same id and question, one A record (or no answer for other types)
            std::vector<unsigned char> out(buf, buf + questionEnd);
            out[2] = 0x81;
            out[3] = 0x80;
            out[6] = 0;
            out[7] = qtype == 1 ? 1 : 0;   // ANCOUNT
            out[8] = out[9] = out[10] = out[11] = 0;
            if (qtype == 1) {
                const unsigned char answer[] = {0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1};
                out.insert(out.end(), answer, answer + sizeof(answer));
            }
            ::sendto(fd_, out.data(), out.size(), 0, reinterpret_cast<sockaddr *>(&from), fromLen);
        }
    }

    std::set<std::string> answered_;
    int answerFromQuery_;
    int lastOctet_;
    std::map<std::string, std::chrono::steady_clock::time_point> firstAt_;
    int fd_ = -1;
    bool isBound_ = false;
    std::atomic<bool> stop_{false};
    std::thread thread_;
    std::mutex mutex_;
    std::condition_variable cv_;
    std::map<std::string, int> counts_;
};

} // namespace wsnet_test
