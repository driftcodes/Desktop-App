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
  asserting. When `setProxySettings()` has returned on the wsnet event loop, the transition is complete:
  no unproxied request takes another network step (see the next two points).
- **A stopped direct request takes no further step in curl.** `CurlNetworkManager`'s worker holds its
  mutex for the whole transfer step (removing cancelled handles, adding new ones, `curl_multi_perform`,
  reading the finished ones); completion callbacks run after it is released. `cancelRequest()` takes the
  same mutex, so it cannot fall between the removal check and the transfer step: once it has returned
  `true`, the handle is removed before the next step and never connects or sends again, whether it was
  still waiting for its first step or already connected. It returns `false` for a request curl had
  already finished. It wakes the worker (`curl_multi_wakeup`) so the handle and its socket go at once.
  Upstream released the mutex before `curl_multi_perform`, so a cancelled handle could still open its
  connection. The cost: `cancelRequest()`/`executeRequest()` on the event loop may wait for one
  transfer step (non-blocking; normally well under a millisecond). The desktop engine registers no
  socket-whitelist callback, so no engine code runs under that mutex.
- **A cancelled DNS lookup stops producing DNS traffic.** `DnsResolver_cares` never submits a lookup that
  was cancelled while queued (upstream submitted it anyway). For one cancelled after it was submitted,
  the worker (which now wakes at least every 100 ms while queries are outstanding, well before c-ares's
  2 s retry) cancels the outstanding queries with `ares_cancel` and submits the other lookups again at
  once: c-ares cannot cancel a single query. The other callers see nothing of it (no `ARES_ECANCELLED`,
  one completion each); each of their queries is sent once more. Bookkeeping (`activeRequests_`,
  `submitted_`) stays on the worker thread; cancelling never holds `DnsCache`'s mutex while cancelling
  the resolver's callback (that order deadlocked).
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
hooks (`WSNET_PATCH_TEST_HOOKS`, defined only by the test build) let the tests pause the curl worker at
exact points; the app build does not contain them.

Remaining limits:
- Lookups that are not cancelled keep upstream behaviour: while a query is outstanding, c-ares retries it
  to the DNS servers it was sent to, and a DNS server change waits until the outstanding queries finish
  (upstream). After the tunnel goes down this can mean up to about 4 s of retries per server to the
  tunnel's DNS address for an unrelated lookup (not an API request); with the Windscribe firewall on,
  the in-tunnel DNS range is blocked off the tunnel.
- A query already on the wire when its lookup is cancelled cannot be recalled; only its retries stop.

### Requests with a pinned IP (`setOverrideIp`)

A pinned IP skips the lookup as before. Through a proxy the proxy dials the **host name** (HTTP CONNECT
by name, `socks5h`), so the pinned IP is not used; this was already so for HTTP proxies. None of the
callers relies on the pinned IP for security (TLS still verifies the host name):

| Caller | Purpose | With a proxy |
|---|---|---|
| wsnet `pingmanager/pingmethod_http.cpp` | HTTP latency ping of a server IP | measures through the proxy to the ping host name |
| engine `connectivitydiagnostic/httpprobes.cpp` | diagnostic probes forced to an A/AAAA address | the probe goes through the proxy by host name |

## Tests

wsnet's own test suite is not in its public repository. `tools/wsnet-patch-tests/` builds the patched HTTP
stack (`HttpNetworkManager_impl`, `CurlNetworkManager`, `DnsCache`) and resolver (`DnsResolver_cares`)
with Google Test against a real libcurl and a real c-ares, a recording fake resolver, fake proxies on
127.0.0.1 and a fake DNS server on 127.0.0.77:53 that counts the queries it receives (the resolver tests
check what is actually sent; they need root or CAP_NET_BIND_SERVICE and skip otherwise):

```bash
CURL_PREFIX=<libcurl >= 8.14 prefix> CARES_PREFIX=<c-ares >= 1.34 prefix> tools/wsnet-patch-tests/run_tests.sh <work-dir>
```

29 tests at hand-off (the IPv6 proxy test skips on a machine without IPv6 loopback).

The Windows CI build does not run these tests (they need POSIX sockets); it compiles the patched wsnet as
part of the app, which checks that the patch applies and builds with MSVC.

## Updating wsnet

Change the commit in `cmake/fetch_wsnet.cmake`, run the tests above (the script checks out the pinned
commit and applies the patches), and refresh a patch with `git diff` in a patched checkout if it no longer
applies.
