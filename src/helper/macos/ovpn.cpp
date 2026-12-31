#include "ovpn.h"
#include <spdlog/spdlog.h>
#include <fcntl.h>
#include <string>
#include <unistd.h>
#include <vector>

#include "../common/io_posix.h"
#include "../common/ovpn_directive_whitelist.h"
#include "../common/openvpn_proxy_args.h"

namespace OVPN
{

bool writeOVPNFile(const std::string &dnsScript, const std::string &config, const std::string &httpProxy,
                   unsigned int httpPort, const std::string &socksProxy, unsigned int socksPort, bool socksAuth,
                   bool isRestartGuarded,
                   const std::string &mgmtClientUser, std::vector<std::string> &extraArgs)
{
    // open()'s mode is ignored on pre-existing files; unlink first to force the intended perms.
    // Unlinking before filterConfig also ensures a rejected config never leaves a stale file behind.
    unlink(WS_POSIX_CONFIG_DIR "/config.ovpn");
    // --log truncates, and unlinking first keeps the file 0600 even if a previous run widened it.
    unlink(logPath());

    // Remove any stale management socket so OpenVPN re-creates it fresh. The socket lives in the
    // root-owned config dir, so only root can create it here — a non-root process cannot pre-create
    // it to impersonate OpenVPN's management interface.
    unlink(WS_OVPN_MGMT_SOCKET);

    std::string filtered;
    if (!OvpnDirectiveWhitelist::filterConfig(config, filtered)) {
        return false;
    }
    // OpenVPN UDP over SOCKS only through its own command, with the restart protection; with a proxy only to an address.
    auto refusal = openvpn_proxy_args::checkRestartGuard(socksProxy, isRestartGuarded,
                                                         OvpnDirectiveWhitelist::usesUdp(filtered));
    if (refusal == openvpn_proxy_args::Refusal::kNone) {
        refusal = openvpn_proxy_args::checkHostnames(httpProxy, socksProxy, OvpnDirectiveWhitelist::hasHostnameRemote(filtered));
    }
    if (refusal != openvpn_proxy_args::Refusal::kNone) {
        spdlog::error("writeOVPNFile: refusing to start OpenVPN: {}", openvpn_proxy_args::toString(refusal));
        return false;
    }
    int fd = open(WS_POSIX_CONFIG_DIR "/config.ovpn", O_CREAT | O_WRONLY | O_TRUNC, S_IRUSR | S_IWUSR);
    if (fd < 0) {
        spdlog::error("Could not open config for writing");
        return false;
    }

    if (!IO::writeAll(fd, filtered)) {
        spdlog::error("Could not write openvpn config: {}", IO::strerror(errno));
        close(fd);
        return false;
    }
    close(fd);

    // OpenVPN runs as root and appends. Creating the file here fixes the mode at 0600; --log truncates.
    const int logFd = open(logPath(), O_CREAT | O_WRONLY | O_TRUNC, S_IRUSR | S_IWUSR);
    if (logFd < 0) {
        spdlog::error("Could not create OpenVPN log: {}", IO::strerror(errno));
        return false;
    }
    close(logFd);

    // Helper-owned directives go on the command line, after --config. --log is placed before
    // --config by executeOpenVPN. The parser allowlist rejects these names in the config file,
    // which is the file the client can influence.
    // --up takes one parameter, and OpenVPN re-splits it with argv_parse_cmd(), so the path
    // (which lives under "Application Support") needs its own single quotes inside that one
    // argument.
    // The management socket is a unix domain socket in the root-owned config dir (not a loopback
    // TCP port), which removes the local port-grab/impersonation attack surface entirely.
    extraArgs = {
        "--script-security", "2",
        "--up", "'" + dnsScript + "' -up",
        "--dev", "tun",
        "--management", WS_OVPN_MGMT_SOCKET, "unix",
        "--management-query-passwords",
        "--management-hold",
        "--verb", "3",
    };

    // Restrict the management interface to the specific user running the client. OpenVPN verifies the
    // connecting peer's credentials (getpeereid) and rejects any other uid, so even if the socket file
    // perms were somehow widened, only this user's client can drive the management interface. The
    // username is derived from the client's kernel-reported uid (XPC euid), never from client input.
    if (!mgmtClientUser.empty()) {
        extraArgs.push_back("--management-client-user");
        extraArgs.push_back(mgmtClientUser);
    }

    // SOCKS: "stdin" only with a username (see openvpn_proxy_args.h).
    const std::vector<std::string> proxyArgs = openvpn_proxy_args::args(httpProxy, httpPort, socksProxy, socksPort, socksAuth,
                                                                        isRestartGuarded);
    extraArgs.insert(extraArgs.end(), proxyArgs.begin(), proxyArgs.end());

    // Behind a proxy, OpenVPN's "remote" for routing purposes is the proxy address; redirect-gateway
    // would route a loopback proxy via the physical gateway. The "local" flag skips only that host
    // route and enables no redirection itself. On the command line because the config-file
    // allowlists do not include redirect-private.
    const std::string &proxyAddress = httpProxy.length() > 0 ? httpProxy : socksProxy;
    if (openvpn_proxy_args::isLoopbackProxy(proxyAddress)) {
        extraArgs.insert(extraArgs.end(), {"--redirect-private", "local"});
    }

    return true;
}

} // namespace OVPN
