# wsnet patches (Windscribe desktop fork)

`cmake/fetch_wsnet.cmake` fetches wsnet at a pinned commit (`544a5365cf5123a73b344c69e7a393c81c8fb622`,
tag `1.5.43`) and applies every `*.patch` here in file-name order with
`cmake/apply_wsnet_patches.cmake` (idempotent: an applied patch is skipped; one that neither applies nor
is applied stops the build). The patches are kept with LF line endings (`.gitattributes`) and wsnet is
checked out with LF, so they apply on Windows too.

## 0001-proxied-requests-no-local-dns.patch

API requests that go through a proxy no longer resolve the API host with local DNS:

- **One proxy decision per request, which only gets stricter.** `HttpNetworkManager_impl` keeps the proxy
  settings itself and copies them into each request when it starts (`RequestData::proxy`). DNS handling
  and curl use that copy, so a proxy change while a request is in flight cannot mix "no lookup" with
  "no proxy". A proxied request keeps its proxy when the proxy is removed (e.g. while the VPN is
  connected). The reverse never happens: when a proxy (or a refusal) comes into force, e.g. the VPN tunnel
  that carried direct requests goes down and the engine sets the proxy again, no unproxied request goes
  on directly: one still waiting for its DNS answer is sent through the proxy at once (its pending lookup
  is cancelled, a late answer ignored), or refused; one whose direct connection is already under way is
  stopped with an error (`CURLE_ABORTED_BY_CALLBACK`), and its caller retries through the proxy. If curl
  had already finished it, its real result is delivered instead (once; nothing is replayed by wsnet).
  `DnsCache::cancel` drops a pending lookup; late answers for finished requests are ignored instead of
  asserting.
- **A proxy transition in four steps, with these guarantees:**
  1. *The engine requests it:* the public `HttpNetworkManager::setProxySettings()` runs
     `setProxySettingsFromCaller()` on the engine's thread (upstream only posted to the event loop).
     When it returns: requests started from then on take the new decision (no local lookup under a
     proxy or refusal), and every DNS lookup of a request still waiting to go direct has been cancelled
     **as one group** and acknowledged by the resolver (below), so none is sent again, to any server.
     The engine installs the disconnected state's DNS servers only after this call, so these lookups
     can never go to them. (Upstream, and before this fix, the new DNS servers could take effect while
     the posted transition was still waiting for the event loop: a request queued just before ran
     under the old decision and resolved at the new servers, and a resolver restart re-sent pending API
     lookups there.) `executeRequest()` holds `proxyMutex_` from taking its decision until its lookup is
     in `DnsCache`, so a request in the middle of starting is caught too.
     **No direct request is handed to curl after this call has returned** if it was decided before it.
     Transitions are numbered (`restrictions_`, grown by each proxy or refusal; each request records the
     number it was decided under, `decidedAt`). A direct request's final hand-off to curl
     (`onDnsResolvedImpl`, for a fresh or cached DNS answer and for a pinned IP alike) checks the
     decision again and registers the request with curl **under `proxyMutex_`**, which this call also
     takes, so it waits for a hand-off already under way and none can follow it. The check compares
     numbers, not the current proxy: after "proxy, then none" in quick succession the current value is
     "none" again, but a request decided before the proxy still may not go direct. The re-check comes
     after the whitelist-IPs callback, which may block for a long time: the engine's waits until its
     thread has updated the firewall, and that thread may be the one setting the proxy (before, a
     request resumed there and was handed to curl directly after this call had returned: reproduced
     with direct TCP connections). A request found obsolete stays for its posted transition (proxy or
     refusal); the whitelist entries it had just added (no other request had them) are removed again,
     shared ones are kept, and its completion removes none.
  2. *The event loop begins it* (`finishProxyTransition()`, posted): it first cancels, again as one
     group, any lookup of the affected requests (normally none is left), then handles each request:
     through the proxy, refused, or (a direct transfer already in curl) stopped. It handles exactly the
     direct requests decided before it: a request started under a newer "no proxy" is left alone, and
     each request it handles is sent once through **its** proxy (two quick calls: the first call's).
  3. *An individual cancellation is acknowledged* when `cancel()` returns (see the DNS point below).
  4. *The transition is complete* when step 2 has run: no unproxied request takes another network step.
     Between 1 and 4, a direct HTTP transfer handed to curl before step 1 returned can still advance (a
     TCP/TLS connection to an API address it already had; no DNS); it is stopped in step 2. No transfer
     handed over later is direct.
  Group cancellation (`DnsResolver_cares::cancelTogether`, `DnsCache::cancelGroup/cancelAll`) holds the
  resolver's gate from the first to the last cancellation. Cancelled one at a time, the worker could
  run between two of them, see the first cancelled, restart, and re-send the second (an API lookup) as
  a survivor to the DNS servers configured now, i.e. the disconnected state's: reproduced and fixed.
  Two quick calls (proxy, then none) are safe: each posted step carries its own decision and number, so
  the requests whose lookups the first call cancelled are sent through its proxy, never left waiting,
  and requests started after the second call go direct as they should.
  Lock order: `proxyMutex_` before `DnsCache`'s mutex (and the resolver's) and before
  `CurlNetworkManager`'s; the resolver's gate is taken with none of them held. `proxyMutex_` is never
  held while calling out (whitelist or completion callbacks) or cancelling lookups, and nothing waits
  for the event loop. The hand-off under `proxyMutex_` can wait for one curl transfer step, and the
  engine's call for that hand-off (normally far below a millisecond); this relies on no code that waits
  for the engine running under curl's mutex (the desktop engine registers no socket-whitelist callback).
- **A stopped direct request takes no further step in curl.** `CurlNetworkManager`'s worker holds its
  mutex for the whole transfer step (removing cancelled handles, adding new ones, `curl_multi_perform`,
  reading the finished ones); completion callbacks run after it is released. `cancelRequest()` takes the
  same mutex, so it cannot fall between the removal check and the transfer step: once it has returned
  `true`, the handle is removed before the next step and never connects or sends again, whether it was
  still waiting for its first step or already connected. It returns `false` for a request curl had
  already finished. A finished transfer's result is copied out of curl's message before the handle is
  removed (the message is not valid after `curl_multi_remove_handle`; upstream read it afterwards). It wakes the worker (`curl_multi_wakeup`) so the handle and its socket go at once.
  Upstream released the mutex before `curl_multi_perform`, so a cancelled handle could still open its
  connection. The cost: `cancelRequest()`/`executeRequest()` on the event loop may wait for one
  transfer step (non-blocking; normally well under a millisecond). The desktop engine registers no
  socket-whitelist callback, so no engine code runs under that mutex.
- **A cancelled DNS lookup sends nothing more once `cancel()` has returned.** The resolver's worker runs
  every c-ares step that can send (applying servers, submitting, restarting, and `ares_process_fds`,
  which sends retries) under a gate; the handle `lookup()` returns takes the same gate in `cancel()`.
  So `cancel()` waits for a step already in progress and the worker's next step sees the cancellation
  first: the worker is acknowledged, not just told. The gate is not held during `poll()`; after each
  `poll()` the worker checks for cancellations before processing timeouts or socket events, so a
  cancellation made while it waited, even just before the 2 s retry is due, stops the retry. A lookup
  cancelled while queued is never submitted (upstream submitted it anyway). For one cancelled after it
  was submitted, the worker (which wakes at least every 100 ms while queries are outstanding) cancels
  the outstanding queries with `ares_cancel` (c-ares cannot cancel a single query), skips that
  iteration's poll results (their sockets may be closed now), and submits the other lookups again, to
  the DNS servers configured now (e.g. the disconnected state's after the tunnel went down), not to
  those they were first sent to. The other callers see nothing of it (no `ARES_ECANCELLED`, one
  completion each); each restart sends each of their queries once more. Bookkeeping
  (`activeRequests_`, `submitted_`) stays on the worker thread. The gate lives in a shared object, so a
  handle stays safe to cancel after the resolver is gone.
- **`DnsCache` cannot deadlock against an answer being delivered.** Its destructor and `cancel()` take
  the pending lookups out under its mutex and cancel them after releasing it. Upstream cancelled with
  the mutex held, while a delivering resolver held the callback's mutex and waited for `DnsCache`'s:
  in `WSNet_impl`'s destruction order (`HttpNetworkManager_impl`, with its `DnsCache`, goes before the
  resolver, whose worker may still be delivering) that hung.
- **Shutdown cannot hang.** `~CurlNetworkManager` and `~DnsResolver_cares` set their stop flag under the
  worker's mutex (upstream set it without, so the wake-up could fall between the worker's check and its
  wait and `join()` hung; reproduced for curl); `~CurlNetworkManager` also wakes `curl_multi_poll` and
  releases the multi handle (upstream leaked it and its sockets).
- **No local lookup when proxied.** A proxied request without a pinned IP skips `DnsCache::resolve` and
  goes to curl with an empty IP list; curl gets no `CURLOPT_RESOLVE` entry. An HTTP proxy receives
  `CONNECT <host>:443`; a SOCKS proxy is always used in its remote-resolving form (`socks5` → `socks5h`,
  `socks4` → `socks4a`), so the proxy resolves the name.
- **Nothing bypasses the proxy.** `CURLOPT_NOPROXY ""` overrides any inherited `NO_PROXY`/`no_proxy`.
- **Connect timeout** for a proxied request without IPs: 5000 ms, capped by the request's own timeout
  (upstream multiplies 5000 ms by the number of IPs, which is 0 here).
- **A set but unusable proxy refuses the request** (`CURLE_COULDNT_RESOLVE_PROXY`) instead of letting it
  go direct. Usable means `scheme://host:port` with a known scheme (http, https, socks4, socks4a, socks5,
  socks5h), a host without credentials or path, and a port 1-65535. The engine sends
  `blocked:invalid-proxy-settings` while the selected proxy's settings are invalid.
- Unchanged: requests without a proxy (lookup, `CURLOPT_RESOLVE`, connect timeout), fronted requests
  (`sniUrl()` plus a `Host:` header), ECH, TLS options, the whitelist callbacks.

The decisions are in a pure header the patch adds, `src/httpnetworkmanager/proxypolicy.h`. Test-only
hooks (`WSNET_PATCH_TEST_HOOKS`, defined only by the test build) let the tests pause the curl worker and
the resolver's worker at exact points (after `poll()`, and inside the gated step before processing), and
the HTTP manager between a request's proxy decision and its lookup; the app build does not contain them.
`FakeRequest` turns IP whitelisting on per test (the production `HttpRequest` defaults to on; API
requests keep it, only the HTTP ping and the exit-IP probe turn it off), with a whitelist callback that
blocks like the engine's.

Remaining limits:
- **Only lookups that are cancelled are stopped.** API requests resolve through `DnsCache`, whose pending
  lookups are cancelled when a proxy comes into force (and proxied requests do no lookup at all). The
  other users of the resolver do not cancel: the engine's keep-alive lookup of the Windscribe website's
  host name (while connected, if keep-alive is on), connectivity-diagnostic DNS probes, the proxy-share
  destination filter, imported-profile `remote` host names (resolved before connecting), the
  firewall-exception host names, emergency connect and the tunnel test.
- **A DNS server change waits for outstanding queries** (upstream): it is applied when no query is
  outstanding (or at a restart, above). So a lookup that is not cancelled and is outstanding when the
  tunnel goes down can still be retried at the old (tunnel) DNS server: at most once per server
  (2 tries, 2 s timeout), and it completes once. Where such a retry can go with the Windscribe firewall on:
  - Windscribe locations: the tunnel DNS is in the reserved 10.255.255.0/24, blocked off the tunnel for
    every program (weight 5, above the Allow LAN permit). Nothing leaves.
  - Imported profiles: their DNS servers are whatever the profile pushes. The DNS baseline lets
    Windscribe's own programs use port 53, and with **Allow LAN Traffic** on the main firewall permits
    private destinations, so a retry to a profile DNS in a private range other than 10.255.255.0/24
    (e.g. 10.8.0.1) can leave on the physical interface. A public profile DNS address is blocked by the
    main firewall (unless it is in its permit list). Other programs' port-53 traffic is blocked by the
    DNS baseline either way.
- **Each restart re-sends the other outstanding lookups once, to the DNS servers configured now.** After
  the tunnel went down those are the disconnected state's servers (the physical network's, or the
  chosen DNS policy's), which the Windscribe firewall lets Windscribe's own programs reach. So a
  surviving lookup that is not an API request (above: keep-alive's Windscribe website name, a
  diagnostic probe, a proxy-share destination, ...) can be sent there in plaintext, a little earlier
  than its next lookup would be anyway. API lookups are never survivors: they are cancelled as one
  group before the engine installs those servers (tested). N cancellations while a lookup is
  outstanding send it up to N more times; it is not delayed or failed by them (tested).
- **A lookup queued in the resolver waits until no query is outstanding** (upstream), and then goes out
  with the DNS servers configured at that moment. For API lookups that is covered by the group
  cancellation above; for the others it is part of the previous point.
- A query already on the wire when its lookup is cancelled cannot be recalled; only its retries stop.

### Requests with a pinned IP (`setOverrideIp`)

A pinned IP skips the lookup as before. Through a proxy the proxy dials the **host name** (HTTP CONNECT
by name, `socks5h`), so the pinned IP is not used; this was already so for HTTP proxies. None of the
callers relies on the pinned IP for security (TLS still verifies the host name):

| Caller | Purpose | With a proxy |
|---|---|---|
| wsnet `pingmanager/pingmethod_http.cpp` | HTTP latency ping of a server IP | measures through the proxy to the ping host name |
| engine `connectivitydiagnostic/httpprobes.cpp` | diagnostic probes forced to an A/AAAA address | the probe goes through the proxy by host name |

## 0002-certificate-refusal-is-reported.patch

Upstream reports every failed search for an API server with one code (`kFailoverFailed`, for a login
`LoginResult::kNoApiConnectivity`), whether nothing could be reached or a server answered with a
certificate that is not trusted. `LoginResult::kSslError` exists there but is never returned. The app
could not tell the two apart and offered to ignore certificate errors for both.

- `WSNetRequestError::isCertificateError()`: curl refused the server's certificate
  (`CURLE_PEER_FAILED_VERIFICATION` and the issuer, status and pinned-key errors). A handshake that
  was cut off or reset (`CURLE_SSL_CONNECT_ERROR`) is not one: it says nothing about the certificate.
- `ServerApiRetCode::kCertificateError` replaces `kFailoverFailed` (and `kNoNetworkConnection` at the
  end of a search) when a server tried in this search was refused for its certificate, the later
  requests answered from the retained failed state included. It is forgotten together with the failed
  servers (`resetFailover()`, or a new round after an earlier success).
- For a login, signup or auth token request it becomes `LoginResult::kSslError`.

Which servers are tried, in which order and how often is unchanged, and so is certificate checking.
One server refused for its certificate is enough even if the others could not be reached: the result
then says that not everything was merely out of reach.

## 0003-new-login-attempts-and-proxy-changes.patch

Found on a new installation behind a proxy (build #43): after one failed login every later one failed at
once, without sending anything, until Windscribe was restarted, also with the proxy running again or
corrected. And a login under way when the proxy settings changed went on under the new settings.

- `WSNetServerAPI::retryFailedDiscovery()`: the user tries again. After a search in which no server was
  reached (the retained failed state) the servers are searched again, starting afresh (an earlier
  certificate error included). In every other state nothing changes: a server in use is kept, a search
  under way goes on. The engine calls it just before a login or signup of the user's own; the saved
  session's retries, their number and their waits are as they were.
- `WSNetApiResourcesManager::cancelLogin()`: ends a login or signup with credentials wherever it is
  (token request, between token and login, the request itself, wsnet's own retry of either, the first
  download of the account's data). When it returns, its requests are cancelled, not merely about to be, so
  the caller can change the proxy next. No notification follows. An accepted login whose data was still
  being downloaded is forgotten locally; no request is made to end it on the server.
- **A cancelled request is not sent under a proxy set later.** `WSNetHttpRequest::setObsoleteCheck`:
  `ServerAPI_impl` checks for a cancelled request before it hands it to the HTTP layer, but the hand-over
  is posted. The HTTP layer now checks again where it takes the proxy decision, when a request waiting for
  its DNS answer moves to a proxy, and just before the hand-over to curl.
- **A login is sent again three times at most.** Once any request had succeeded, upstream repeated a login
  or signup after each network error for as long as the network failed (password, captcha and 2FA code
  included, up to a minute apart), with "Logging you in..." on the screen and no way out. After three
  repeats (about seven seconds of waiting) it now ends with `LoginResult::kNoApiConnectivity`. The saved
  session's login still has no limit.

A request already handed to a connection cannot be recalled: it finishes, or not, over the proxy it was
sent through, and its answer is dropped.

## 0004-encrypted-dns.patch

DNS over HTTPS (RFC 8484), for the two places where the app itself needs a VPN or API server's address and a
plain query would show the name to the network. New in the interface (`WSNetDnsResolver`):

- `setEncryptedServer(url, ips)`: `lookup()` and `lookupBlocked()`, and with them wsnet's own requests, ask this
  server instead of the plain ones. For direct connections (App Internal DNS set to an encrypted option).
- `lookupThroughProxy(..., url, callback)`: one lookup over HTTPS through the proxy in force, whatever the
  setting above is. For the OpenVPN UDP servers of imported profiles through a SOCKS5 proxy: OpenVPN would look
  their names up by itself, in plain DNS outside the proxy.
- `isEncryptedServerFailing()`, for a clear message.

Rules, each with a test in `tools/wsnet-serverapi-tests/encrypted_dns.test.cpp`:

- **No fallback.** A lookup that is not answered over HTTPS fails. It is not repeated in plain text, nor without
  the proxy. `WSNetHttpRequest::setProxyRequired` makes the HTTP layer refuse the request where it takes its
  proxy decision if no proxy is in force there.
- **No circular lookup.** Without a proxy the server's address comes with the setting (`setOverrideIp`); with one,
  the proxy gets the server's name. The name is never looked up here; without an address the lookup fails.
- **Certificate and host name are checked** with the app's certificate bundle, always. A refused certificate is
  reported as a DNS error: it is not the certificate of the server the caller wants to reach.
- **Bounded.** 4 s for each of at most two addresses; 8 s through a proxy. `lookupBlocked()` ends after 9 s even
  if wsnet's thread is busy.
- **A proxy change ends it.** A lookup under way without the proxy is stopped and not repeated. After `cancel()`
  the callback does not run and nothing more is sent.
- **The service is told no more than the question**: no User-Agent, message ID 0, no client address option. The
  names are not logged; nor is the service's address, which can name an account.

The answer parser (`dohmessage.h`) reads nothing outside the message, follows compression pointers only
backwards, and takes addresses only from the name asked for or the names its CNAME records lead to.

## 0005-encrypted-dns-failures-are-asynchronous.patch

Review of build #43 (finding 1). A lookup over HTTPS that cannot be sent (a Custom server without an address, a name
that is none) called its callback inside `lookup()`. `DnsCache::resolve()` holds its lock during that call and its
callback takes it: the app ended with an uncaught lock error (0xC0000409) at its first request, and at every start.

- The callback is never called from inside `lookup()` or `lookupThroughProxy()`: such a failure is posted to wsnet's
  event loop, once, and `cancel()` stops it. This holds for every caller, so `DnsCache` needs no other lock (with a
  recursive one the answer would come before the lookup is registered, and be lost).
- `lookupBlocked()` returns such a failure at once: it is known without the event loop, which may be busy.
- An encrypted server without an address counts as failing (`isEncryptedServerFailing()`), so the app can say so.
- `WSNET_PATCH_TEST_HOOKS`: `setDnsServers` accepts `address:port`, for hosts where port 53 is not available
  (`WSNET_TEST_DNS_PORT` of the tests). Not in the app.

## 0006-dns-answers-belong-to-their-server.patch

Review of build #43 (finding 3). `DnsCache` kept answers by name and address family alone. After a change of the DNS
servers the previous ones' answers were still used, and an answer that came after the change was kept for the new ones.

- `WSNetDnsResolver::configurationNumber()` goes up when other servers are set, plain or encrypted (the URL or an
  address is enough). `DnsCache` empties itself when the number is another one, and keeps an answer only if the number is
  still the one from before its lookup.
- A request whose answer, or failure, is an outdated one does not connect to that address: its lookup is repeated with
  the servers set now, once per change, within the request's own time limit. This is checked again after the wait for the
  firewall. A proxy set in the meantime has priority: then nothing is looked up directly (0001).
- Another encrypted server set: the previous one is not asked any more (not its second address either), and its late
  failure does not mark the new one as failing.
- Encryption turned on: the plain lookups under way and waiting end at once with an error. They would have gone on in
  plain text, the waiting ones to the system's servers. The requests that wait for them repeat them encrypted.

## 0007-requests-for-the-tunnel-only.patch

Finding F5 of build #43's live test: in a session through a proxy the app gave its proxy up once connected, and with a
profile that routes only a few addresses its requests and lookups left from this computer's own address.

- `WSNetHttpRequest::setTunnelRequired()`: the request is about the VPN itself (the exit address, the VPN server's own
  API, decoy traffic). With a proxy set it uses the VPN's tunnel or fails: never the proxy, whose exit is not the VPN's,
  and never another route. Without a proxy it is a request like any other, as before. Every other request keeps the proxy.
- `WSNetHttpNetworkManager::setTunnel()` / `clearTunnel()`: the tunnel's addresses and adapter. Each socket is bound to
  the address and tied to the adapter before it connects (`IP_UNICAST_IF` on Windows, `SO_BINDTODEVICE` or
  `IP_BOUND_IF` elsewhere, `utils/tunnelbinding`); if that is refused the connection is not made. A destination that the
  tunnel does not route is unreachable, at once. A proxy that the environment names is not used. A tunnel that ends, or
  another one, ends the requests under way in it.
- `WSNetDnsResolver::setDnsServersInTunnel()`: these servers only, asked in the tunnel only (a server on this computer
  excepted). No server given: lookups fail, the system's are not asked. Entering and leaving stops the lookups under way
  and waiting; none goes on at the other side, and c-ares keeps no answer in between. Encrypted DNS is not used meanwhile.

## 0008-old-connections-end-with-a-proxy-change.patch

Finding F3 of build #43's live test: connections from before a proxy was set stayed open until the next request, 13 s
later, and were closed then.

- `CurlNetworkManager::retire()`: with the change of the proxy the pooled connections of the previous path are shut down
  and closed, and its requests (waiting, connecting, transferring) end with an error, whether or not a request follows.
  The begin and the end of the change are logged.
- Closing a TCP connection sends packets without data to the server it was open to (FIN, its acknowledgement, or a RST).
  They cannot be avoided, and Windows repeats them if they are not answered. No request, lookup or new connection is sent.

## 0009-token-answer-with-an-error-ends-the-login.patch

Finding F1 of build #43's live test: an answer to the token request that carried an error of the API (rate limited, say)
left the login marked as running, so a later change of the proxy "stopped" a login that had ended.

- Such an answer, or one that cannot be read, ends the login and signup in `ApiResourcesManager`. A token or a captcha
  keeps it running, and an answer to an earlier attempt does not end a later one.

## 0010-icmp-pings-stop-with-a-proxy.patch

Review of the corrections to build #43: ten ICMP pings run at once and the rest waits. Each answer sent the next one, also
when a proxy had come into use meanwhile. Cancelling a ping's callback does not take it out of the queue.

- `WSNetPingManager::setIcmpAllowed(false)`: when it returns no ICMP ping is sent any more. Those that wait, and new ones,
  end as failed without being sent; each callback is still called. It is checked where a ping is sent, under one lock with
  the setting. The at most ten sent before (one packet each) end as usual. HTTP pings are not affected.
- `setIcmpAllowed(true)`: new pings are sent again; the dropped ones do not come back.

## Tests

`tools/wsnet-serverapi-tests/run_tests.ps1 -WsnetSrc <patched wsnet> -Work <dir>` (Windows, MSVC) builds
`ServerAPI`, its search and request classes: against a fake HTTP layer (`session_retry_failover.test.cpp`),
and with `ApiResourcesManager` and a real libcurl against a TLS server of its own on 127.0.0.1
(`certificate_failure.test.cpp`: trusted, untrusted, wrong host name, cut-off handshake, closed port), and
with the whole HTTP layer through a proxy of its own on 127.0.0.1, HTTP CONNECT and SOCKS5
(`proxied_login.test.cpp`: the first login and signup of a new installation, 0003), and the resolver with a
DNS-over-HTTPS server, a proxy and a counting plain DNS server of its own (`encrypted_dns.test.cpp`, 0004 to 0006;
`dns_tests.exe --live` asks the four real services that the app offers;
0007 in `tunnel_only.test.cpp` and 0008 in `connection_retirement.test.cpp`, with web, DNS and proxy servers of their own
on several addresses of 127/8, which stand for the tunnel's and the computer's own; 0009 in `proxied_login.test.cpp`;
0010 in `ping_policy.test.cpp`, with an ICMP method of its own that sends nothing).

wsnet's own test suite is not in its public repository. `tools/wsnet-patch-tests/` builds the patched HTTP
stack (`HttpNetworkManager_impl`, `CurlNetworkManager`, `DnsCache`) and resolver (`DnsResolver_cares`)
with Google Test against a real libcurl and a real c-ares, a recording fake resolver, fake proxies on
127.0.0.1 and fake DNS servers on 127.0.0.77/78/79:53 that count the queries they receive (the resolver tests
check what is actually sent; they need root or CAP_NET_BIND_SERVICE and skip otherwise):

```bash
CURL_PREFIX=<libcurl >= 8.14 prefix> CARES_PREFIX=<c-ares >= 1.34 prefix> tools/wsnet-patch-tests/run_tests.sh <work-dir>
```

57 tests at hand-off (the IPv6 proxy test skips on a machine without IPv6 loopback). The proxy-transition
tests can also be built against the patch before the group cancellation with `-DWSNET_TEST_OLD_WRAPPER`
(the wrapper then only posts, as it did); they fail there and pass with the patch.

The Windows CI build does not run these tests (they need POSIX sockets); it compiles the patched wsnet as
part of the app, which checks that the patch applies and builds with MSVC.

## Updating wsnet

Change the commit in `cmake/fetch_wsnet.cmake`, run the tests above (the script checks out the pinned
commit and applies the patches), and refresh a patch with `git diff` in a patched checkout if it no longer
applies.
