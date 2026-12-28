#pragma once
// Test stand-in for CMakeRC: CurlNetworkManager loads its CA bundle from embedded resources. The real
// bundle is read from the wsnet source (WSNET_TEST_SOURCE_DIR); the Windscribe certificate is replaced
// by the one the test's own server is trusted with (empty: none is).
#include <fstream>
#include <iterator>
#include <string>

inline std::string g_testTrustedCertificate;

namespace cmrc_stub {
struct filesystem {
    bool is_file(const std::string &) const { return true; }
    std::string open(const std::string &path) const
    {
        if (path.find("windscribe_cert") != std::string::npos) {
            return g_testTrustedCertificate;
        }
        std::ifstream f(std::string(WSNET_TEST_SOURCE_DIR) + "/" + path, std::ios::binary);
        return std::string(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>());
    }
};
} // namespace cmrc_stub

#define CMRC_DECLARE(ns) \
    namespace cmrc { namespace ns { inline cmrc_stub::filesystem get_filesystem() { return {}; } } }
