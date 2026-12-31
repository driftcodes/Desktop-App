# Fork: proxy for imported OpenVPN profiles (Windows)

This fork is Windscribe 2.25.8 (stable) with one feature added: the HTTP or SOCKS5 proxy from
**Preferences > Connection > Proxy Settings** is also used by imported OpenVPN TCP profiles, not only
by Windscribe's own servers.

## What changes when a proxy is set

- **Login and signup** use the proxy from the first start: "Proxy Settings" is on the login window. A failed first login no longer
  blocks later ones until a restart. Changing the proxy ends a login that is under way, with a message, and never sends the
  password again by itself. After the first login no page opens in the browser any more (it bypassed the proxy).
- **Imported OpenVPN profiles** connect through the proxy. Only their `remote` lines that use TCP are
  dialed; UDP lines are skipped. A profile with no TCP `remote` is refused with a message.
- **Windscribe servers** connect only with OpenVPN TCP. In Automatic mode the other protocols are
  skipped; a manually chosen WireGuard, IKEv2, Stealth or WSTunnel is refused with a message. Nothing
  connects directly while a proxy is set.
- **HTTP or SOCKS5.** Proxy Settings offers HTTP and SOCKS5 (Throne's port 2080 answers both). With
  SOCKS5, OpenVPN TCP goes through it, and Windscribe's own API requests go through it with the proxy
  resolving host names. Fill in Username and Password only if your SOCKS5 proxy asks for them (Throne's
  local port does not): OpenVPN offers a SOCKS5 proxy exactly one login method, "none" without a
  username and "username/password" with one.
- **Proxy check.** Before OpenVPN starts, the app checks that the proxy accepts a connection (3 seconds).
  If not, it stops with "Windscribe could not reach the proxy at …" instead of retrying forever. For
  SOCKS5 it also runs the same SOCKS5 handshake OpenVPN will (and the login, if set), then closes that
  test connection. A port that is not SOCKS5 (an HTTP-only port), a proxy that wants a login you did
  not set, or a wrong username/password stops with "The proxy … refused the SOCKS5 handshake or the
  username and password".
- **The proxy was only away for a moment.** If a connected session drops because the proxy (or the
  proxy's own connection) is down, for example after a change of network, the app tries again through the
  same proxy after 5, 10, 20 and then every 30 seconds, for up to one hour. The same happens for the
  connection the app makes by itself when it starts under Always On or Always On+, so Throne may start
  later than Windscribe. A wrong login or a proxy that refuses is not retried. Disconnect, or a change of
  the proxy or protocol settings, ends it. Nothing is ever tried without the proxy.
- **Invalid proxy settings never mean "no proxy".** If the selected proxy's address (not an IP address),
  port (not 1-65535) or username/password (over 255 characters) is invalid, for example in settings
  saved by an older version or edited by hand, the proxy stays selected and Proxy Settings shows a
  warning. Until you correct it (or turn the proxy off) Windscribe does not connect ("The proxy
  settings are not valid …") and does not contact its servers. It never falls back to a direct
  connection. Logging out still works (the app does it locally; only the request telling the server is
  not sent). The address and port boxes in Proxy Settings refuse invalid input as before.
- **Windscribe's API requests do not use your DNS while a proxy is set.** Login, server list, session
  checks and the other API requests go to the proxy by host name (HTTP `CONNECT api.…:443`, or SOCKS5
  with the name), so the proxy (Throne) resolves it, not your router or 1.1.1.1. Where Throne resolves
  it (through the VLESS server or locally) depends on Throne's own DNS settings. A `NO_PROXY`
  environment variable cannot make them bypass the proxy. When the VPN disconnects or starts
  reconnecting (the API then goes back to the proxy), a request that was still on its way through the
  tunnel is moved to the proxy, or stopped if it had already started connecting, and retried; it never
  continues directly. One known gap is being checked in the VM test: a request that was already being
  handed over for a direct connection at that moment can still open that connection to Windscribe's
  server address for a moment before it is stopped (no DNS lookup is involved). The proxy address may be IPv6 (written like `::1`). A SOCKS5 username or password
  may be at most 255 bytes (fewer characters with accented or non-Latin letters).
- **Proxy on this PC (127.x.x.x).** OpenVPN normally adds a route sending its "remote" through your
  physical gateway; behind a proxy that remote is 127.0.0.1, which Windows refuses
  (`CONNECTED,ROUTE_ERROR`). The helper starts OpenVPN with `--redirect-private local`, whose `local`
  flag makes OpenVPN skip exactly that route. It goes on the command line because Windscribe's
  patched OpenVPN refuses `redirect-private` inside a config file. Each profile keeps its own routing: a full-tunnel profile stays full
  tunnel, and a profile that only routes, say, `10.20.0.0/16` keeps doing only that. This applies to
  Windscribe servers too, so you can remove the three lines you added to Advanced Parameters (keeping
  them does no harm):
  ```
  pull-filter ignore redirect-gateway
  route 0.0.0.0 128.0.0.0 vpn_gateway
  route 128.0.0.0 128.0.0.0 vpn_gateway
  ```
- **The VPN server's name in an imported profile is not looked up directly.** The app looks it up over HTTPS through the same proxy, for
  UDP and TCP, at the service chosen in App Internal DNS (OS Default: Cloudflare), and gives OpenVPN and the proxy the address. If that
  fails, the profile's next `remote` is tried, then the bounded retry, then an error; Windows' DNS is never used instead. A profile
  with an IP address needs no lookup. A name that only the proxy's own network knows needs a Custom server there, or its IP address.
  Two consequences: a profile with a name connects only if that DNS service can be reached through the proxy, and Throne sees an
  address, so its rules by domain do not apply to the VPN server.
- **Hostnames in a profile's `route` lines** are looked up the same way with a proxy, and with an encrypted App Internal DNS also without
  one, again for every attempt, also when the connection restores itself. If a name has no IPv4 address, Windscribe does not connect and
  says so; it leaves no route out silently. An address from an earlier attempt is never used instead: with a proxy a reconnect
  tries again through the same proxy until there is an answer (at most an hour), otherwise the connection ends with the message.
  A name in `local`, and one the VPN server sends, is refused with a message, because OpenVPN would look it up with Windows' DNS. IP addresses, IPv6 ones too in any spelling, and `vpn_gateway`, `net_gateway` and
  `remote_host` work as before. `route-ipv6` and `ifconfig-ipv6` lines in the profile itself are left out, as in the official app.
  With plain DNS and no proxy nothing changes.
- **Names in IPv6 options from the VPN server.** OpenVPN itself has no setting against looking them up, so this fork's OpenVPN has a
  small patch (`tools/vcpkg/ports/README.md`). With a proxy or an encrypted App Internal DNS it reads these addresses as numbers only
  and asks nobody; a filter in the profile cannot change that. Every build tests the packaged OpenVPN for it.
- **No diagnostic lookups while a proxy is set.** When the app cannot reach Windscribe's servers it
  runs a short connection diagnostic. With a proxy selected (HTTP or SOCKS5, working or not, or
  Auto-detect) it now only records local information (adapter, routes, firewall state) and sends
  nothing over the network; before, it looked up Windscribe's names with your normal DNS and contacted
  them directly, bypassing the proxy.
- **A proxy that does not answer is reported as such.** If Throne (or another proxy set by IP address
  or `localhost`) is not running, the login error now says Windscribe cannot reach the proxy, instead
  of offering to ignore SSL errors. Once the proxy answers again (the app checks every few seconds),
  or after you change the proxy settings, the app logs in again with your saved session. If the proxy
  answers and Windscribe's servers still cannot be reached, it tries three more times (after 3, 10 and
  30 seconds) and then reports "no connectivity". It never sends your password again on its own.
  The question whether to ignore certificate errors now appears only when a server's certificate was really
  refused, never for a connection that merely failed.
  `windscribe-cli connect` works with a saved account whose login only failed for lack of connectivity. The same one retry now also happens when the app started from
  a saved session with invalid proxy settings that you then corrected.
- **No direct contact with imported servers before connecting.** While a proxy is set, the app does not
  look up imported hostnames when it loads the folder, does not ping imported servers to show their
  latency, and does not add them to the firewall's allowed list. Their latency is therefore not shown.
  Turning the proxy off restores all three.
- **`CONNECTED,ROUTE_ERROR`** from OpenVPN now ends the attempt with a clear message instead of an
  endless "Connecting". This applies with the proxy off too (before, the attempt just hung until it
  timed out, or forever for an imported profile).
- **Profiles that use one hostname for UDP and TCP** (e.g. `remote vpn.example.com 1194 udp` and
  `remote vpn.example.com 443 tcp`) no longer hang at "Connecting". This was an existing Windscribe bug.
- With the proxy off, everything behaves as in the official app.

Emergency Connect is unchanged and never uses the proxy.

### Still direct (not changed yet)

- Throne's own lookup of its server's name is not Windscribe's. If that server is entered by name, Throne needs a DNS server it can
  reach while the firewall is on (an IP address there avoids the question).
- Windscribe's API requests no longer look up the API host with your DNS while a proxy is set (see
  above). Without a proxy they use your DNS as in the official app.
- While connecting and connected, the server's IP is on the firewall's allowed list (as in the official
  app). That permits traffic to it but does not send any. Only OpenVPN and Windows system services may
  use it, and it is removed when the connection ends, including after a `CONNECTED,ROUTE_ERROR`.
- While not connected (disconnected, connecting, or reconnecting after Wi-Fi or Throne drops) with a
  proxy set, the firewall on Windows does not allow the App Internal DNS servers (nor, with OS Default,
  your adapters' DNS servers), nor ControlD's. Connected DNS with a server given by name (Control D, or Custom)
  therefore finds that name only once the tunnel is up; it asks again by itself. The Windows DNS Client service has no
  permit either, so programs cannot route lookups through it. Throne and other excluded apps keep
  their own split-tunnel permit. The API server addresses and the ping targets are not allowed at all
  in that state; the API goes through the proxy. If the helper cannot identify Windscribe's programs,
  it adds no permit for those DNS servers at all (rather than one for every program), keeps the rest
  of the firewall on, and the app logs the failure and retries on the next firewall update; until then
  Windscribe may be unable to look up hostnames.
- **DNS baseline: no DNS outside the tunnel while the firewall is on (Windows).** Whenever
  Windscribe's firewall is on (connected, connecting, reconnecting, after your own Disconnect in
  Always On, and after a restart with Always On), DNS (port 53, UDP and TCP) is blocked for every
  program on every network adapter, to any address: your router, a public resolver, or one no adapter
  lists any more (for example after you switch the Wi-Fi's DNS to Google). It covers adapters
  Windscribe has never seen, such as one plugged in while Windows was off. The firewall's LAN permit
  (with Allow LAN on) would otherwise let any program query the router
  directly. Allowed:
  - Windscribe's own programs and the apps excluded in Exclusive split tunneling (Throne);
  - DNS through Windscribe's tunnel adapter, and to this PC itself (127.0.0.1, e.g. ctrld);
  - while connected, a custom Connected DNS address.

  Other LAN traffic (the router's web page, printers, file shares) still works. With the firewall on
  and the VPN not connected, ordinary programs cannot look up names at all (they cannot reach the
  internet then anyway); local names from the router's DNS do not resolve either. Turning the
  firewall off removes it.
  - The firewall goes on only after the baseline is in. If Windows cannot install it, the firewall
    goes on without its LAN permit and with DNS to IPv6 link-local blocked (so no router DNS either,
    but also no router page or printers), and the LAN permit comes back once a retry gets the
    baseline in. Meanwhile Windscribe does not connect (nor retry, nor report Connected): you get the
    "could not set up its DNS leak protection" error.
  - After a restart, the baseline's block and the permit for Windscribe and your excluded apps are
    already there when the app starts (they persist, like the firewall's rules); the tunnel and
    custom-DNS permits are set up again when you connect. When the service starts it checks that both
    global blocks (IPv4 and IPv6) really are installed before relying on them, and removes tunnel or
    custom-DNS permits left over if only the service restarted (e.g. after a crash). If the blocks
    are not there it builds the baseline, replacing older rules only in the same step that installs
    the new ones; if that fails it removes the firewall's LAN permit (retrying until it can) until
    the app is running.
  - With the firewall meant to be on (Before Connection, Always On, or After Connection once
    connected), Windscribe does not report Connected unless the helper confirms the firewall,
    including both of its block-all rules and the DNS baseline, is completely in place; a firewall
    rebuild that cannot add a block-all rule keeps the previous rules. "Already there" means from when Windows
    loads persistent firewall rules during startup (the Base Filtering Engine), not from the very
    first moment the network starts; the main firewall works the same way. A test after you sign in,
    before opening Windscribe, covers that state.
- **DNS leak filter during a proxied session (Windows).** Windscribe has a second filter that blocks
  DNS (port 53, UDP and TCP) to the DNS servers of your physical adapters. It knows nothing of DNS over HTTPS: if you have turned that on
  in Windows' own settings, only the firewall covers Windows' lookups. With a proxy set it now
  stays on from the moment you click Connect until your own Disconnect, including reconnects and the
  time between one OpenVPN process exiting and the next one starting. Before, it went off whenever an
  OpenVPN process ended. If the session ends some other way while the firewall stays on (for example
  Throne stopped, so the next attempt cannot reach the proxy, or a route error, or sleep), the filter
  stays on too, until you turn the firewall off, log out, quit the app, or connect again.
  - **While not connected** (connecting, reconnecting, or kept after an error) it blocks DNS to every
    local-network address (10.x, 172.16-31.x, 192.168.x, 169.254.x and the IPv6 equivalents), not just
    the router it knows about, so a router on a Wi-Fi network you join in the middle of a reconnect is
    blocked before the app has even seen it. Public DNS servers on your adapters are blocked too. Only Windscribe's own programs
    and the apps excluded in Exclusive split tunneling (Throne) may still use DNS there. A custom
    Connected DNS address is not exempt in this state either.
  - **While connected** it blocks your adapters' DNS servers for every program, except a custom
    Connected DNS you chose, as in the official app. A proxied connection is only reported as
    Connected once the helper has confirmed these rules; if it cannot, Windscribe disconnects with the
    DNS leak protection error rather than stay connected with the reconnect-time rules (which still let
    Windscribe and Throne reach those DNS servers).
  - **When a DNS server changes**, on a new network or on the same Wi-Fi (a DHCP renewal or a manual
    DNS change), the helper notices it (it watches where Windows keeps each adapter's DNS settings,
    and checks every 2 seconds as a backup) and rebuilds the filter. This also applies to the filter
    of connections without a proxy.
  - Other LAN traffic (printers, file shares, the router's web page) is not affected.
  - **If Windows cannot apply a change**, the helper keeps the rules that were in place and reports
    the failure; the app and the helper keep retrying (the app backs off from 2 seconds to a minute).
    If the adapters cannot be read while not connected, the local-network ranges and the DNS servers
    known from before are still blocked. A missing permit for Windscribe's own programs fails closed:
    the blocks go in, Windscribe may be unable to look up hostnames until a retry succeeds.
  - **No connection attempt without the filter.** With a proxy set, Windscribe does not start an
    attempt, the first one or any automatic reconnect or retry, until the helper has confirmed exactly
    the not-connected rules above. Rules confirmed earlier do not count if they are different ones
    (for example the connected rules still in place when a reconnect starts) or if a connection without
    a proxy has used the filter since. If it cannot get them, you get "Windscribe could not set up its
    DNS leak protection, so it did not connect" (also in the middle of a reconnect); it keeps trying in
    the background, so connecting again a moment later usually works.
  - **One owner at a time.** The filter is shared with Windscribe's ordinary (no proxy) connections,
    whose OpenVPN turns it on and off itself. While a proxied session holds it, the helper ignores
    those requests, so switching location from a connection without a proxy to one with a proxy cannot
    have the old connection remove the new one's filter as it shuts down. Who holds the filter follows
    the proxy setting of the connection you pick, decided the moment you pick it (also while the
    previous one still shows Connecting): a proxied one takes the filter at once; one without a proxy
    lets the previous session keep it until that session has ended, then hands it to its own OpenVPN
    (also after a proxied session ended with an error). The hand-over leaves the rules in place until
    that OpenVPN replaces them, so there is no moment without a filter in either direction, and the
    direct connection starts only once the helper has confirmed the hand-over. If it never does, the
    attempt stops with the DNS leak protection error and the previous rules stay (with the firewall on,
    until you turn it off). A direct connection (OpenVPN, WireGuard or IKEv2) that cannot install its own rules does not start either.
  - **The proxy setting is taken when you pick a location.** Everything that request leads to (the
    connection after the previous one has ended, a retry after fetching server credentials, the
    filter's hand-over) uses the proxy settings it was made with, and so do Windscribe's own requests
    meanwhile (the API, including the server-credential fetch before a redial, the firewall's proxy
    exception, probes of imported servers). Turning the proxy off or changing its port during a
    connection takes effect for all of these when that connection ends or you pick a location again
    (picking one applies its setting to these at once, also without disconnecting first); it does not turn a profile you
    picked with Throne into a direct connection, and Windscribe's API requests do not go direct either.
    Pick the location again to use the new setting.
  - Removing an app from the Exclusive exclusions takes away its DNS permit too; if that rebuild fails,
    the helper retries until the permit is gone.

  Limits:
  - A program that sends DNS to some other address or port (DNS-over-HTTPS to a public resolver, for
    example) is not covered by this filter; the firewall covers it while it is on.
  - After your own Disconnect this filter is off, as in the official app; with Always On the DNS
    baseline above keeps blocking DNS out of the physical adapters.
  - A public DNS server handed out by a network joined during a reconnect is covered once the helper
    sees the change, normally within 2 seconds (local-network ones are covered from the start). While
    connected, a new DNS server is likewise covered within about 2 seconds.
  - A program that needs DNS to a server on your LAN (for example a local Pi-hole you query directly)
    cannot reach it while a proxied session is not connected.
  - Throne has to resolve its own server's name itself, or use an IP address: lookups it hands to the
    Windows DNS Client service are blocked while a proxied session is not connected.
  - macOS and Linux keep upstream's behaviour (DNS servers allowed for every program).
- **Always On without a proxy (Windows; narrower than the official code).** While not connected, the DNS
  servers Windscribe uses (Cloudflare unless you chose others), Windscribe's API addresses and the
  ping targets are open only to Windscribe's own programs; one server of ControlD's (76.76.2.22, UDP port 53) only to ctrld,
  while a connection starts that uses Connected DNS with a server given by name. Before, every program could reach them: on a
  fresh installation of build #38 a test program reached 1.1.1.1 on port 443 with the real address.
  - No pings while the firewall is on: Windows does not say which program sends one, so it could only be
    permitted for all. Windscribe's locations are measured over HTTP, also with `ws-use-icmp-pings`. An imported
    profile then keeps the latency it had, or shows none; it connects as before.
  - A `remote` address in the advanced parameters is open to OpenVPN only, while a connection uses it, with
    that connection's protocol and port (or the `proto`, `port` and `rport` set there). WireGuard and IKEv2
    reach the server through the exception every connection has.
  - After an update the service takes the wide openings of the earlier build away as it starts, before the app
    runs. If that fails, every rule stays as it is, and it tries again.
  - macOS and Linux are unchanged.
- **Updating from build #35.** It may have lost its saved Always On without a sign. Start the app once after the
  update, before you restart the computer. Until then a restart may be open.
- **Always On at boot (before the app starts).** The Windows controller does not use the list it is
  given for the boot-time firewall: the helper simply keeps the rules it last applied, which persist
  across a restart, and the DNS baseline's persistent part with them (see above). When the service
  starts it keeps that baseline (it already permits your excluded apps) until the app has sent its
  split tunneling list, then rebuilds it; a Windscribe tunnel adapter present meanwhile only gets its
  own permit added, so Throne keeps its saved one. The DNS leak filter itself does not persist; it is set up
  again when you connect.
  If Always On is saved but Windows no longer has the blocks, the service puts them back itself, in their
  smallest form: nothing but DHCP and this PC is reachable, not the local network either, until the app
  starts. **On a remote computer that also stops Remote Desktop until the app has started:** keep the
  provider's console at hand. An update stops before it touches the installed version if it cannot save
  a known Always On setting first. Confirmed on real restarts with build #37, except for the first seconds:
  Windows has its network up shortly before it applies the firewall's rules, and a few packets (DNS questions to
  the local resolver) got out at each start. The firewall now also has rules for that moment, which Windows
  itself ends; confirmed on restarts with build #38. While the firewall is on, a
  connection from outside to a port nothing listens on gets no answer instead of a refusal. Build #39 still answered
  UDP packets from outside with "port unreachable" (ICMP) in the first half minute of a start, until Windows's own
  firewall was ready. These answers are now blocked as well, confirmed on restarts with build #40; programs on this PC still get them from each other.
  **Going back to an older version:** the rules for the start of Windows are removed by the uninstaller of the
  version you leave, which the older installer runs by itself. To check, or to remove them by hand (as administrator):
  `powershell -ExecutionPolicy Bypass -File tools\fork-recovery\start-rules.ps1` (looks) and the same with `-Remove`.
  Left behind they would close the network only for the first seconds of each start of Windows.
- **Changing split tunneling exclusions.** The firewall's split-tunnel permits follow the latest
  settings as a whole (mode, apps and IPs). If Windows refuses an update, the permits in place stay
  and the helper retries every few seconds with whatever the settings are by then. A later change
  includes the one that failed, and taking back a change that failed leaves nothing to retry. If the
  firewall's state cannot be read, the change stays pending instead of being treated as done.
- **When a state cannot be read, or rules cannot be removed.** If the service cannot read the
  Always On setting from the registry, or the firewall's state, when it starts, it changes nothing:
  the saved Always On rules and their DNS block stay, and it reads both again every few seconds
  until it can decide. A setting that is missing (a fresh install) counts as off. If saving the
  Always On setting fails, the app logs it and the helper keeps retrying; until it succeeds, a
  reboot follows the old setting. When the firewall is turned off, all of its rules must go in one
  step. If one of them cannot be deleted, nothing is removed, the DNS block stays, and the helper
  tries again. The firewall removal tool follows the same order. The separate IPv6 block works the
  same way: a change that cannot be completed is not applied, and is retried.
- **If split tunneling cannot start.** For a session through the proxy with Exclusive split
  tunneling, Throne and its core need their exclusion. If the helper cannot apply the connected split
  tunneling settings, the app disconnects with an error you can retry. It no longer stays connected
  and turns split tunneling off in Preferences: your settings and exclusions are kept for the next
  attempt. Without a proxy, or in Inclusive mode, the official app's handling is unchanged.
  "Applied" means the helper has received exactly your settings: the mode, the excluded programs,
  and the excluded IP and hostname lists. It also means every excluded
  program that exists has been identified by Windows, and every valid excluded IP has its route in
  place. If not (for example, the helper service restarted and lost them), the app sends them again
  once before giving up.
  - A route counts as in place when Windscribe created it, when the same route (prefix, interface
    and gateway) already existed, or when none is needed: the local subnet or loopback, or an IPv6
    address on a network without IPv6. A destination that is directly attached only on the Windscribe
    tunnel adapter does not count. If Windows cannot read its routing table, or cannot tell which
    adapter a matching route is on or whether it is connected, loopback stays local and other
    exclusions are not counted as in place (no route is guessed) until it can. Loopback means
    127.0.0.0/8 (or a smaller range inside it) and ::1 only.
  - No IPv4 gateway, or another program's route for that address through a different gateway, does
    not count. The other program's route is left alone.
  - A route that cannot be deleted, such as an old VLESS IP's, stays tracked and is deleted again
    later, even while split tunneling is off.
  - Malformed IP or hostname entries are skipped as before, not reported; a correctly entered
    address is never skipped.
  - Hostnames are resolved in the background and not waited for.
  - A program in the list that no longer exists on disk is skipped rather than counted as a failure.
- **IPv6 while connected.** Windows blocks IPv6 outside the tunnel whenever you are connected, even
  with the firewall off. The app now waits for that block, as rebuilt for the final split tunneling
  settings, before it shows Connected. If the block cannot be installed (after one retry), it
  disconnects with a leak-protection error instead. If an
  excluded app's IPv6 permit (Throne's, say) is missing, the block stays, and the helper retries the
  permit. Lifting the block is checked against Windows itself, so the removal tool also removes a
  block an earlier run left behind. A pending lift is not turned back into a block by a split
  tunneling change.

### App Internal DNS (Preferences > Advanced Options)

The DNS that Windscribe uses for its own lookups outside the VPN. "Connected DNS" is something else: the DNS inside the tunnel.

| Choice | Without a proxy | With a proxy |
| --- | --- | --- |
| OS Default | Windows' DNS servers, plain | Nothing direct. The proxy looks up the names of Windscribe's servers; names in imported profiles go over HTTPS through the proxy to Cloudflare |
| Cloudflare (default), Google, OpenDNS, Control D | that service, plain DNS | the same, with that service |
| the same four, "(encrypted)" | that service, over HTTPS | the same, with that service |
| Custom (encrypted) | your server, over HTTPS | the same, with your server |

- **Not the same thing: Connected DNS with a server given by name** (Control D, or Custom). Its program, ctrld, finds that name by itself.
  Without a proxy it asks 76.76.2.22 directly, in plain DNS on UDP port 53, while the connection starts; that is not one of the app's own
  lookups and does not follow this setting. With a proxy, or with Always On+, it cannot, and finds the name in the tunnel.
- **Encrypted is a choice you make**; the default is as before. While connected, lookups use the tunnel's DNS as before.
- **It never turns into plain DNS.** If the server is blocked or does not answer, the login says "The encrypted DNS server does not
  answer. Change App Internal DNS in Advanced Options.", an imported profile the same. An app without a proxy needs a DNS that works:
  on a network that blocks the service, choose another one or set a proxy.
- **Custom** needs the server's `https://name/path` address and its IPv4 address. The name is never looked up. The certificate must be
  valid for the name. A server in your own network needs "Allow LAN Traffic" while the firewall is on. While one of the two is
  missing nothing is looked up, anywhere, and the message says what to fill in.
- **A change counts at once,** also one made while connected: the tunnel's DNS stays, and after the disconnect or reconnect the new
  setting is used. Addresses found with the previous setting are not used any more.
- With the firewall on, only Windscribe's programs may reach the chosen server, and none may with a proxy set.
- **Warning, going back to build #42 or older:** they do not know the encrypted choices and use **plain Cloudflare DNS** instead, from
  their first start and without a message. They have no encrypted DNS at all. If the names Windscribe looks up must not be readable
  on your network, do not go back; if you have to, keep the PC offline until you have decided that.

### OpenVPN UDP through SOCKS5 (on by default)

OpenVPN can send UDP through a SOCKS5 proxy (never through an HTTP proxy). That avoids running TCP
inside TCP (OpenVPN TCP over the proxy's own TCP connection), which can be slow on a lossy link. It is
**on by default** on Windows; nothing has to be entered. (Builds up to #35 needed the advanced parameter
`ws-openvpn-udp-over-socks`. That line is not read any more; one left in place does nothing.)

If your proxy grants UDP but does not really carry it, Automatic mode loses about 30 seconds at every connect
before it goes on with TCP. To turn UDP off, so that a SOCKS5 proxy carries OpenVPN TCP only, add this line in
**Preferences > Advanced Options > Advanced Parameters** (it is stored in
`%LOCALAPPDATA%\Windscribe\Windscribe2\windscribe_extra.conf`) and connect again:

```
ws-no-openvpn-udp-over-socks
```

With UDP on and a SOCKS5 proxy whose address is an IPv4 address (127.0.0.1 is fine):
- **Automatic mode** tries OpenVPN UDP first and OpenVPN TCP after it, both through the proxy.
- **Imported profiles** may use their UDP `remote` lines too, in file order.
- **Manual mode** allows OpenVPN UDP. Everything else is as before: WireGuard, IKEv2, Stealth and WSTunnel
  are refused, and an HTTP proxy still carries OpenVPN TCP only.
- Before OpenVPN starts, the proxy check also asks the proxy for a UDP relay (SOCKS5 "UDP ASSOCIATE") and
  checks it the way OpenVPN does: an IPv4 address, not 0.0.0.0. If the proxy refuses, Automatic mode
  skips the remaining UDP attempts and goes on with OpenVPN TCP through the same proxy, and an imported
  profile goes on with its next TCP remote. A manually chosen UDP, or a profile with only UDP remotes,
  stops with "The SOCKS5 proxy does not offer a usable UDP relay".
- If the relay is granted but the VPN server never answers through it (the proxy, or the VLESS server
  behind it, does not carry UDP), the same happens with "The VPN server did not answer through the
  SOCKS5 proxy over UDP".
- A dead proxy, a wrong port or a wrong login stops at once, as for TCP.
- If the proxy is another computer in your local network and Allow LAN is off, the firewall opens the proxy's own
  port and the relay port the proxy gave for this connection, nothing else. A proxy that puts the relay on
  a different computer is not opened; the connection then goes on as if the server had not answered.
- The DCO driver stays off with a proxy, as for TCP.

**Throne's core stays in the split tunneling Apps list.** In Exclusive mode Windscribe moves every
non-TCP socket of an **excluded program** onto your physical network adapter (an upstream feature of its
split-tunnel driver). For a local proxy that breaks the UDP relay: it leaves `127.0.0.1`, and Throne can no
longer reach its own core over UDP. So while an OpenVPN UDP attempt or session through the local SOCKS5
proxy is in use, Windscribe leaves the UDP sockets of the program serving that proxy where the program
opens them:
- Only for that program, only if it is in the Apps list, and only for OpenVPN UDP through SOCKS5. Its TCP
  (Throne's connection to the VLESS server) still goes outside the VPN as before, and your other excluded
  programs are not affected.
- It is in place before the proxy check, and removed when the attempt moves on to TCP, when you cancel or
  disconnect, and when the program is taken off the Apps list.
- You need **no** entry for the VLESS server in IPs & Hostnames. If you added one for UDP, remove it: such an
  entry lets **every program** reach that address outside the VPN, and the address of a server behind a CDN
  also serves unrelated websites.
- If Windows does not accept the rule, the connection is attempted as configured. Windscribe then shows a
  notice once (and logs a warning) naming the program, and the attempt ends with "did not answer … over
  UDP" after about 30 seconds. Automatic mode, or an imported profile that also has TCP remotes, goes on
  with OpenVPN TCP through the proxy; a manual OpenVPN UDP choice or a UDP-only profile stops.

What does not work while connected this way, because Throne's own UDP is then blocked outside the VPN:
- Throne profiles that use UDP themselves (Hysteria2, TUIC, WireGuard), and Throne's "direct" rules for UDP;
- a VLESS server given by name that Throne looks up with plain UDP DNS: Throne may not find
  the server again when it reconnects (not tested). Use the server's IP address, or DNS over HTTPS
  or TCP in Throne.

OpenVPN TCP through the proxy has none of these limits.

This was tried on Windows with a hand-made copy of the rule. The built-in version has not been tested on
Windows yet.

**Seen in the test: no answer on UDP port 443.** With the REALITY profile (flow `xtls-rprx-vision`, no
multiplexing), OpenVPN UDP to port 443 got no answer, while other UDP through the same profile worked
(UDP to port 1194, and a STUN test). Automatic mode waited about 30 seconds and went on with OpenVPN TCP,
skipping the other UDP ports. Choosing OpenVPN UDP manually with port 1194 connected. The likely cause is
on the client side: Xray's Vision flow is documented to refuse UDP to port 443 (to push browsers off
QUIC) unless the flow is `xtls-rprx-vision-udp443`. That was not confirmed in this test (Xray logged
nothing at its log level), so check the profile's flow and multiplexing settings before blaming the
server.

### Reconnecting

When the tunnel drops and the app reconnects, Windscribe's own API requests go through the proxy again
(the official app leaves them going directly until the next full disconnect), the firewall switches
to the not-connected list described above, and the DNS leak filter stays on throughout.

### Firewall behaviour

In Automatic mode the firewall only stays on after connecting when the tunnel carries all IPv4 traffic.
The app now decides this the way OpenVPN does, from the profile and everything the server pushed: the
profile's own `redirect-gateway`, its own `0.0.0.0/1` + `128.0.0.0/1` routes, or a pushed
`redirect-gateway` (with or without `def1`) or pushed `/1` routes that the profile does not drop with
`route-nopull` or a matching `pull-filter` (a case-sensitive prefix match, quotes included). A
`redirect-gateway` carrying `!ipv4`, pushed or not, means IPv4 is not redirected. Routes count when they go through
the tunnel (`vpn_gateway`, `default`, no gateway, the pushed `route-gateway`, the `ifconfig` peer, or an
address on the tunnel's subnet), and together they must cover all IPv4 addresses (two `/1`s, four
`/2`s, `0.0.0.0/0`, or any other split). As in a real routing table, a more specific route wins: a
profile that sends, say, `203.0.113.0/24` through `net_gateway` is not a full tunnel, so Automatic mode
turns the firewall off for it rather than blocking that traffic. Direct routes to private ranges
(`10/8`, `172.16/12`, `192.168/16`, `169.254/16`) and multicast don't count: for an imported profile
the firewall always allows those off the tunnel, whatever the Allow LAN setting. That includes a route over
`10.255.255.0/24` (Windscribe's in-tunnel DNS, e.g. a local `10.0.0.0/8` route): the firewall keeps
blocking that range off the tunnel on its own, so it is no reason to turn the whole firewall off. A direct route to the VPN server itself doesn't count either: the
firewall lets OpenVPN and Windows system services reach that address (other programs still can't).
On Windows, OpenVPN adds `def1` to every `redirect-gateway` (Windscribe runs it in service mode), so
`redirect-gateway` and `redirect-gateway def1` are treated the same. When a direct route has exactly the
same prefix as a tunnel route, which one Windows uses depends on route metrics; the app treats that tie
as the tunnel, which keeps the firewall on. Only lines that actually reach OpenVPN count: the
helper strips `route-noexec` and `redirect-private` from imported files, so they are ignored here too.
The decision is made once connected, from the profile and the server's push together. Before,
an imported profile with `pull-filter ignore redirect-gateway` (even with its own full routes), or one
whose `redirect-gateway` was in the file rather than pushed by the server, made Automatic / Before
Connection switch the firewall off once connected. A profile that really only routes some networks
still switches it off, because blocking everything else would cut your internet. **Always On** never
switches the firewall off.

**Turning Always On on asks first.** Always On blocks everything outside the VPN whenever it is not
connected, also while the app is closed and after a restart, and split tunneling exclusions do not
apply then. If you reach this computer remotely (Remote Desktop, say), you can lose access until the
VPN connects or the mode is changed, so the app now asks before switching to Always On or Always On+.

**`windscribe-cli disconnect` after a connection error** answers that the app is already disconnected
and that the firewall is still on, blocking traffic outside the VPN. To get direct internet back, run
`windscribe-cli firewall off` (with Always On, change the firewall mode in the app's preferences).

### If the Windscribe service restarts

The helper service (`WindscribeService`) runs the firewall. In the official app, a service restart
while the app is open (a crash, an update of the service alone, `Restart-Service`) removes the split
tunneling permits while the blocks stay, which can cut off excluded programs such as Throne or a remote
desktop session. In this fork:

- **The protection stays.** While the app is running, a stopping service leaves the firewall with its
  permits, the DNS blocks and the IPv6 block in place. The new service keeps them and refuses changes
  until the app has restored its own state: the app notices the new service within about 5 seconds,
  sends its last settings again in one step, and checks the result against Windows' own filters. Only
  when no Windscribe app is running (and Always On is off) does the new service remove them.
- **What you see.** While this happens the app shows a notice, the tray tooltip says the protection
  is being restored, and `windscribe-cli status` shows a `Protection` line ("Restoring after a service
  restart (not confirmed)"). Connection and Firewall are marked "not confirmed" and the IP is hidden.
  If the restore cannot be confirmed after several tries the notice says so and the rules in place
  stay. When it is confirmed, a "Protection confirmed" notice follows.
- **The VPN comes back by itself.** If the tunnel ends because the service restarts (including while
  connecting or switching servers), the app shows "reconnecting", waits until its protection is
  restored and confirmed, and then connects again to the same location with the same proxy. If you
  disconnect or pick another location meanwhile, that wins.
- **Firewall on and off are shown only once done.** If the service does not confirm a firewall change
  (it failed, only part of it was applied, or the answer was lost), the app keeps showing the last
  confirmed state and `windscribe-cli status` adds "(on requested, not confirmed yet)" or "(off
  requested, not confirmed yet)". The app keeps checking, and asking again sends the request again.
  `windscribe-cli firewall on` / `off` do not wait for the result; check `windscribe-cli status`.

The protection part was checked on a Windows Server VPS (Phase 2.1 test). The automatic reconnect
was checked on the same VPS with build #33: a service restart while connected, one or two restarts
while connecting (including during the OpenVPN launch), and a disconnect while the reconnect waits.
It was checked with a built-in Windscribe location and with an imported TCP profile, through HTTP and
SOCKS5. Each time the app reconnected to the same location through the same proxy, the firewall kept
blocking direct traffic until then, and only one OpenVPN process was left; after a disconnect it
stayed disconnected.

## Checking for DNS leaks (Windows)

Test with an app that is **not** excluded from the tunnel (not Edge, if you exclude it; for example
`nslookup` from a Command Prompt, or a browser you did not exclude) and watch the **physical Wi-Fi
adapter** with Wireshark (filter: `udp.port == 53 || tcp.port == 53`). Find your Wi-Fi DNS server with
`ipconfig /all` (usually your router, 192.168.x.x).

1. Connect with the proxy set. Run `nslookup example.com <your Wi-Fi DNS server>` and
   `nslookup example.com 1.1.1.1`. Neither may show up on the Wi-Fi capture (both should fail or go
   through the tunnel).
2. Make the tunnel drop and reconnect: turn Wi-Fi off and on. While the app shows Connecting, repeat
   both lookups (a loop helps; replace 192.168.1.1 with your Wi-Fi DNS server:
   `for /l %i in (1,1,60) do nslookup example.com 192.168.1.1 & timeout /t 1`). Neither may reach the
   Wi-Fi DNS server or 1.1.1.1 on the capture. Windscribe itself and Throne may still show DNS traffic
   there; that is expected.
3. While it shows Connecting, join a different Wi-Fi network (or a phone hotspot) whose router has
   another address, and query that router the same way: it must not appear on the capture either.
   Then, while connected, start a loop querying another address on your LAN once a second (as above,
   with that address), and while it runs change the Wi-Fi adapter's DNS server to that address by hand
   (Settings > Network > Wi-Fi > your network > DNS server assignment). Keep the loop running before,
   during and for a while after the change: a query reaching that address on the capture right after
   the change is the short gap until the helper rebuilds the filter (normally under 2 seconds); any
   query reaching it later is a leak.
4. Stop Throne while connected. The app should end with "could not reach the proxy" and the firewall
   should stay on; the lookups must still not appear on the capture. Start Throne and connect again.
5. Disconnect and reconnect from the app, and check the same while it connects.
6. Do this with the firewall in Automatic / Before Connection and in Always On.
7. **Windscribe's own API lookups.** Disconnect (proxy still set), then capture DNS on the Wi-Fi adapter
   while you make the app contact its servers (log out and in, or refresh the server list). There must
   be no DNS query for a Windscribe domain (`windscribe.com`, `totallyacdn.com`, …) on the Wi-Fi
   capture. In an elevated Command Prompt `pktmon` works too:
   `pktmon filter add -p 53` then `pktmon start --capture --comp nics`, reproduce, `pktmon stop`,
   `pktmon etl2txt PktMon.etl`, and search the text for the domain.

Your router's web page, printers and file shares should keep working throughout.

## Building with GitHub Actions

1. In your fork on GitHub, open **Settings > Actions > General** and allow actions (forks start with
   them disabled, and GitHub may disable them again on a fork that uses a lot of compute). This fork
   has only this one workflow.
2. The workflow **Build Windows installer** runs only when it is started; pushes do not start it
   (each run is about 45 minutes of Windows runner time). GitHub shows its **Run workflow** button
   only when the workflow file is also on the repository's default branch, which it is not here, so
   start it through the API instead: ask Claude ("start the build"), or with the GitHub CLI:
   `gh workflow run windows-installer.yml --ref claude/adoring-fermi-qyxwb9 -f signing=auto`.
   (To get the button, copy `.github/workflows/windows-installer.yml` to the default branch.)
3. The first run takes a few hours: vcpkg builds Qt, OpenSSL, Boost and the rest from source. Those
   are cached, so later runs take much less. If the first run hits the time limit, run it again; it
   continues from the cache.
4. Download the installer from the finished run's **Artifacts** section (a zip containing
   `installer.exe`). Use it only from a run that is green all the way: after building, the workflow
   starts the packaged OpenVPN with the helper's proxy options to check they are accepted, then builds
   and runs the unit tests. The installer is uploaded before the tests run, so a red run can still
   have one; don't use it.

### Signed build (recommended)

The app's privileged helper service only accepts commands from a correctly signed app. To keep that
protection, sign the build with your own certificate.

**Create the certificate** (once, in PowerShell on your PC):

```powershell
$cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject "CN=Windscribe Proxy Fork" `
  -KeyAlgorithm RSA -KeyLength 3072 -HashAlgorithm SHA256 -NotAfter (Get-Date).AddYears(5) `
  -TextExtension @("2.5.29.19={text}false") -CertStoreLocation Cert:\CurrentUser\My
```

```powershell
$password = -join (1..32 | ForEach-Object { [char]((48..57) + (65..90) + (97..122) | Get-Random) })
Export-PfxCertificate -Cert $cert -FilePath "$HOME\Desktop\ws-signing.pfx" -Password (ConvertTo-SecureString $password -AsPlainText -Force)
Export-Certificate -Cert $cert -FilePath "$HOME\Desktop\ws-signing.cer"
```

**Add two repository secrets** (GitHub: Settings > Secrets and variables > Actions > New repository secret):

- `WINDOWS_SIGNING_PFX_BASE64`: run this, then paste:
  ```powershell
  [Convert]::ToBase64String([IO.File]::ReadAllBytes("$HOME\Desktop\ws-signing.pfx")) | Set-Clipboard
  ```
- `WINDOWS_SIGNING_PFX_PASSWORD`: run this, then paste:
  ```powershell
  $password | Set-Clipboard
  ```

**Trust the certificate on the PC you install on** (PowerShell as Administrator):

```powershell
Import-Certificate -FilePath "$HOME\Desktop\ws-signing.cer" -CertStoreLocation Cert:\LocalMachine\Root
Import-Certificate -FilePath "$HOME\Desktop\ws-signing.cer" -CertStoreLocation Cert:\LocalMachine\TrustedPublisher
```

Then remove the private key from your PC; only GitHub needs it:

```powershell
Remove-Item "$HOME\Desktop\ws-signing.pfx"
Remove-Item "Cert:\CurrentUser\My\$($cert.Thumbprint)"
```

Anyone holding the private key could sign programs your PC would trust, so keep it only in the
GitHub secret. The certificate is limited to code signing and cannot issue other certificates.

### Dev-mode build (testing only)

Without the secrets the workflow builds in dev-mode: unsigned, with the signature and path checks
turned off. It works, but any program on your PC could then control the helper service, which runs
as SYSTEM. Use it to test, not for daily use.

## Installing

1. Uninstall the official Windscribe app (both use the same service and folders). Your account
   settings live on Windscribe's servers; log in again afterwards.
2. Run `installer.exe`. Windows SmartScreen may warn about an unknown publisher; choose
   More info > Run anyway.
3. Log in, then set up:
   - Preferences > Connection > Proxy Settings: HTTP, `127.0.0.1`, port `2080`.
   - Preferences > Connection > Connection Mode: Automatic or OpenVPN TCP.
   - Split Tunneling: Exclusive, with Throne and its core executables excluded.
   - Firewall: Before Connection or Always On if you want traffic blocked whenever the VPN is down.
     After a proxy or route error the firewall stays on; only your own Disconnect turns it off in
     Automatic mode.
   - Remove the three route lines from Advanced Parameters (see above).

**Updates.** On Windows this fork does not update itself and never offers, downloads or starts Windscribe's official installer (it
would replace the fork). There is no update banner and no update channel; `windscribe-cli update` says how to upgrade. About shows the
version and the commit of the build. To upgrade, run the newer build's installer over the installed one; settings are kept. To go
back to build #42, run its installer the same way.

The app still asks the service whether its version is supported. If it is not, no new connection is made and the message says that a
newer, compatible build of the fork is needed. An installer that the official updater left behind is still removed.

**For the maintainer: Windscribe's security fixes.** Nobody is told about them by the app any more, so look regularly (once a month,
and when Windscribe announces a fix):
1. `git fetch upstream --tags` (upstream: `https://github.com/Windscribe/Desktop-App.git`), then
   `git log --oneline <our base>..<newest stable tag>`. The base is in the handoff, section 3. Read the changelog as well.
2. Do the same for wsnet (`https://github.com/Windscribe/wsnet.git`, the commit pinned in `cmake/fetch_wsnet.cmake`), OpenVPN, OpenSSL,
   curl and c-ares (`tools/vcpkg/vcpkg-configuration.json` and the registry). **OpenVPN is built from this fork's copy of the
   registry's port:** renew `tools/vcpkg/ports/openvpn` with it (README there); the build stops if the two differ.
3. Merge a stable tag, or take a single fix, on a branch of its own; run all tests; build; test; only then use it.
4. The message "no longer supports this version" means the same, urgently.
