#pragma once
// Test stand-in for wsnet's src/settings.h (which needs ADVobfuscator): only what CurlNetworkManager reads.
#include <string>

namespace wsnet {
class Settings
{
public:
    static Settings &instance()
    {
        static Settings s;
        return s;
    }
    std::string appVersion() const { return "0.0.0"; }
    std::string platformName() const { return "test"; }
};
} // namespace wsnet
