# vcpkg ports of this fork

`tools/vcpkg/vcpkg-configuration.json` names this folder in `overlay-ports`: a port here is used in place of the
registry's one, on Windows, macOS and Linux.

## openvpn

The port of `Windscribe/ws-vcpkg-registry` at the baseline in `vcpkg-configuration.json` (OpenVPN 2.7.7, port version
3), file for file, with one patch more: **`ws-numeric-ipv6.patch`**, applied last.

**What it is for.** OpenVPN reads the addresses in `route-ipv6` and `ifconfig-ipv6` with `get_ipv6_addr()`, which asks
the system's DNS when the text is not an address. For what a server pushes there is no switch for that:
`--allow-pull-fqdn` is about IPv4 options only, and `--pull-filter` compares the beginning of a line, so it cannot tell
an address from a name (`2vpn.example.com`), and a profile's own `accept` comes first. A name that the VPN server sends
would leave as a DNS query past the proxy or the encrypted App Internal DNS.

**What it does.** A new option, `ws-numeric-ipv6`. With it `get_ipv6_addr()` takes numeric addresses only, in every
spelling (upper and lower case, compressed or not, with or without a prefix length), and starts no lookup. The option
that has the name fails as any wrong option does, and OpenVPN writes this line, on which the app ends the session with
an error the user sees:

    Windscribe: not a numeric IPv6 address, and no name is looked up: '<text>'

It applies to the whole process: the first push, a later `PUSH_UPDATE`, and the routes when they are set. The gateway in
`route-ipv6`, the remote address in `ifconfig-ipv6` and `route-ipv6-gateway` took only numeric addresses before too.

**Where it applies.** The app writes the option into the config only where names are protected: OpenVPN with a proxy, or
with an encrypted App Internal DNS (`customconfigs::withoutPushedNames()`). Without the option not one step is
different from the registry's port. A server cannot push the option. An OpenVPN without the patch refuses to start with
it, so an unpatched program is never used by mistake.

**Test.** `tools/openvpn-tests/pushed_names_test.py`; the build runs it on the packaged program.

**Renewing it.** When the registry's `openvpn` changes (a new baseline), copy its files over these, put the line for
`ws-numeric-ipv6.patch` back at the end of `PATCHES`, and build. `python tools/vcpkg/check_ports.py <registry checkout>`
compares the two; the build stops if they differ. Without that the copy would hold back OpenVPN's security updates.
