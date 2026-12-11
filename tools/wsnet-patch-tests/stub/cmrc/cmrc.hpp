#pragma once
// Test stand-in for CMakeRC: wsnet's CurlNetworkManager loads its CA bundle from embedded resources.
// The tests never complete a TLS handshake, so a placeholder file is enough.
#include <string>

namespace cmrc_stub {
struct file {
    const char *b;
    const char *e;
    const char *begin() const { return b; }
    const char *end() const { return e; }
};
struct filesystem {
    bool is_file(const std::string &) const { return true; }
    file open(const std::string &) const
    {
        static const char kPem[] = "-----BEGIN CERTIFICATE-----\nplaceholder\n-----END CERTIFICATE-----\n";
        return file{kPem, kPem + sizeof(kPem) - 1};
    }
};
} // namespace cmrc_stub

#define CMRC_DECLARE(ns) \
    namespace cmrc { namespace ns { inline cmrc_stub::filesystem get_filesystem() { return {}; } } }
