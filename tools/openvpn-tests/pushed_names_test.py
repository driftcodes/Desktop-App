#!/usr/bin/env python3
"""Does the OpenVPN of this fork look up a hostname that a VPN server pushes in an IPv6 option?

    python pushed_names_test.py --openvpn windscribeopenvpn.exe --openssl openssl.exe [--without-option]

Windows, as administrator. Every case is a real session on 127.0.0.1: the same program as the server and as
the client, no tunnel adapter ("dev null") and no route added. Every name is new and is used once. What the
client process asks Windows to resolve is read from the DNS Client's own events (ETW, by process), so a query
counts whichever way it would leave: port 53, DNS over HTTPS, LLMNR, or the cache.

The client gets the option "ws-numeric-ipv6" (tools/vcpkg/ports/openvpn/ws-numeric-ipv6.patch) in its config
file, as the app writes it. The controls without it must show lookups, else the test proves nothing and fails.
--without-option: leaves it out everywhere and only prints what happens (for an OpenVPN without the patch).
"""

import argparse
import concurrent.futures
import os
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import time

OPTION = "ws-numeric-ipv6"
REFUSED = "Windscribe: not a numeric IPv6 address"
IFCONFIG6 = "ifconfig-ipv6 2001:db8::2/64 2001:db8::1"
NAME = "NAME"  # replaced by a new name in every case

# (case, pushed options, lines of the profile, expected). Expected: "lookup" (a control, without the option),
# "refused" (the line the app stops on), "invalid" (OpenVPN's own error, no name), "quiet" (nothing to report),
# "nopull" (OpenVPN says that the option is not for it). LATER: sent when the session is up (PUSH_UPDATE).
LATER = "LATER "
CASES = [
    ("control: route-ipv6 name, no option", ["route-ipv6 NAME/64"], [], "lookup"),
    ("control: ifconfig-ipv6 name, no option", ["ifconfig-ipv6 NAME/64 2001:db8::1"], [], "lookup"),
    ("control: route-ipv6 name in a later update, no option", [LATER + "route-ipv6 NAME/64"], [], "lookup"),
    ("route-ipv6 name in a later update", [LATER + "route-ipv6 NAME/64"], [], "refused"),
    ("ifconfig-ipv6 name in a later update", [LATER + "ifconfig-ipv6 NAME/64 2001:db8::1"], [], "refused"),
    ("numeric route-ipv6 in a later update", [LATER + "route-ipv6 Fd00::/8"], [], "quiet"),
    ("route-ipv6 name", ["route-ipv6 NAME/64"], [], "refused"),
    ("route-ipv6 name, no prefix length", ["route-ipv6 NAME"], [], "refused"),
    ("route-ipv6 name like an address (2...)", ["route-ipv6 2NAME/64"], [], "refused"),
    ("route-ipv6 name like an address (fd...)", ["route-ipv6 fdNAME/64"], [], "refused"),
    ("route-ipv6 one-word name", ["route-ipv6 WORD/64"], [], "refused"),
    ("route-ipv6 localhost", ["route-ipv6 localhost/128"], [], "refused"),
    ("route-ipv6, the profile accepts it", ["route-ipv6 NAME/64"], ['pull-filter accept "route-ipv6 "'], "refused"),
    ("route-ipv6 gateway name", ["route-ipv6 2001:db8:5::/48 NAME"], [], "invalid"),
    ("ifconfig-ipv6 name", ["ifconfig-ipv6 NAME/64 2001:db8::1"], [], "refused"),
    ("ifconfig-ipv6 name like an address (2...)", ["ifconfig-ipv6 2NAME/64 2001:db8::1"], [], "refused"),
    ("ifconfig-ipv6, the profile accepts it", ["ifconfig-ipv6 NAME/64 2001:db8::1"], ['pull-filter accept "ifconfig-ipv6"'], "refused"),
    ("ifconfig-ipv6 remote name", ["ifconfig-ipv6 2001:db8::2/64 NAME"], [], "invalid"),
    ("route-ipv6-gateway name", ["route-ipv6-gateway NAME"], [], "invalid"),
    ("route-ipv6 IPv4 address", ["route-ipv6 192.0.2.1/32"], [], "invalid"),
    ("route-ipv6 bad prefix length", ["route-ipv6 fd00::/200"], [], "invalid"),
    ("route-ipv6 name, the profile ignores it", ["route-ipv6 NAME/64"], ['pull-filter ignore "route-ipv6"'], "quiet"),
    ("route-ipv6 name, route-nopull", ["route-ipv6 NAME/64"], ["route-nopull"], "nopull"),
    ("numeric: mixed case, compressed, full, no length",
     ["route-ipv6 Fd00::/8", "route-ipv6 2001:DB8:0:0:0:0:0:5/128", "route-ipv6 ::/0", "route-ipv6 fE80::/10",
      "route-ipv6 2000::/3 2001:db8::1 5", "route-ipv6 2001:db8::7", "route-ipv6 ::ffff:192.0.2.1/128",
      "route-ipv6-gateway 2001:Db8::1"], [], "quiet"),
    ("numeric: interface in mixed case", ["ifconfig-ipv6 Fd00:0:0::2/64 fD00::1"], [], "quiet"),
]


def run(*args, **kwargs):
    return subprocess.run(args, capture_output=True, text=True, errors="replace", **kwargs)


class DnsClientTrace:
    """A trace session of our own; nothing about the DNS Client's event log or of another session is changed."""

    def __init__(self, folder):
        self.name = "ws-pushed-names-" + secrets.token_hex(4)
        self.file = os.path.join(folder, "dns.etl")

    def __enter__(self):
        r = run("logman", "start", self.name, "-p", "Microsoft-Windows-DNS-Client", "0xffffffffffffffff", "0xff",
                "-o", self.file, "-ets")
        if r.returncode:
            raise SystemExit("Cannot record the DNS Client's events (administrator?): " + r.stdout + r.stderr)
        return self

    def __exit__(self, *_):
        run("logman", "stop", self.name, "-ets")

    def lookups(self):
        """[(process id, text)] of every event with a name in it."""
        command = ("Get-WinEvent -Path '%s' -Oldest | ForEach-Object { \"$($_.ProcessId)`t$($_.Id)`t\" + "
                   "(($_.Properties | ForEach-Object { $_.Value }) -join ' ') }" % self.file)
        r = run("powershell", "-NoProfile", "-Command", command)
        if r.returncode:
            raise SystemExit("Cannot read the recorded events: " + r.stderr)
        rows = [line.split("\t", 2) for line in r.stdout.splitlines() if line.count("\t") >= 2]
        return [(int(pid), text.lower()) for pid, _, text in rows]


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def session(openvpn, folder, index, case, with_option):
    title, pushed, profile, expected = case
    label = "b%02d%s" % (index, secrets.token_hex(6))

    def fill(line):
        return line.replace(NAME, label + ".invalid").replace("WORD", label)

    port = str(free_port())
    crypto = {k: os.path.join(folder, k + ".pem") for k in ("cert", "key")}
    options = ["ifconfig 10.9.0.2 10.9.0.1"] + ([] if any("ifconfig-ipv6" in p for p in pushed) else [IFCONFIG6])
    options += [fill(p) for p in pushed if not p.startswith(LATER)]
    later = [fill(p[len(LATER):]) for p in pushed if p.startswith(LATER)]
    # On the command line: a config file may hold only what the profile allowlist has.
    server = [openvpn, "--mode", "server", "--tls-server", "--dev", "null", "--dh", "none", "--proto", "udp", "--local", "127.0.0.1",
              "--port", port, "--ifconfig", "10.9.0.1", "10.9.0.2", "--ifconfig-noexec", "--route-noexec", "--disable-dco",
              "--data-ciphers", "AES-256-GCM", "--ca", crypto["cert"], "--cert", crypto["cert"], "--key", crypto["key"], "--verb", "3"]
    management = str(free_port())
    if later:
        server += ["--management", "127.0.0.1", management]
    for option in options:
        server += ["--push", option]
    lines = ["client", "proto udp", "remote 127.0.0.1 " + port, "nobind"] + profile
    if with_option and expected != "lookup":
        lines.append(OPTION)
    for tag, key in (("ca", "cert"), ("cert", "cert"), ("key", "key")):
        with open(crypto[key], encoding="ascii") as f:
            lines += ["<%s>" % tag, f.read().strip(), "</%s>" % tag]
    config = os.path.join(folder, label + ".ovpn")
    with open(config, "w", encoding="ascii") as f:
        f.write("\n".join(lines) + "\n")
    client = [openvpn, "--config", config, "--dev", "null", "--ifconfig-noexec", "--route-noexec", "--disable-dco", "--verb", "4"]

    logs = [os.path.join(folder, label + suffix) for suffix in ("-server.log", "-client.log")]
    with open(logs[0], "w") as server_log, open(logs[1], "w") as client_log:
        processes = [subprocess.Popen(server, stdin=subprocess.DEVNULL, stdout=server_log, stderr=subprocess.STDOUT)]
        time.sleep(1)
        processes.append(subprocess.Popen(client, stdin=subprocess.DEVNULL, stdout=client_log, stderr=subprocess.STDOUT))
        try:
            end = time.monotonic() + 40
            text = ""
            while time.monotonic() < end and "Initialization Sequence Completed" not in text and processes[1].poll() is None:
                time.sleep(0.3)
                with open(logs[1], errors="replace") as f:
                    text = f.read()
            time.sleep(1)
            if later:
                with socket.create_connection(("127.0.0.1", int(management))) as connection:
                    for option in later:
                        connection.sendall(('push-update-broad "%s"\n' % option).encode())
                    end = time.monotonic() + 30
                    while time.monotonic() < end and "'PUSH_UPDATE" not in text:
                        time.sleep(0.3)
                        with open(logs[1], errors="replace") as f:
                            text = f.read()
                    time.sleep(2)
        finally:
            for p in reversed(processes):
                p.kill()
                p.wait()
    with open(logs[1], errors="replace") as f:
        text = f.read()
    return dict(title=title, expected=expected, label=label.lower(), pid=processes[1].pid, text=text, later=bool(later),
                localhost="localhost" in " ".join(pushed))


def judge(result, lookups, with_option):
    """(what happened, the problem or None)"""
    text = result["text"]
    names = [result["label"]] + (["localhost"] if result["localhost"] else [])
    # The server of a later update looks the name up as well, to check the command: the client's process alone counts.
    count = sum(1 for pid, line in lookups if any(n in line for n in names) and
                (pid == result["pid"] or (result["label"] in line and not result["later"])))
    connected = "Initialization Sequence Completed" in text
    is_pushed = "PUSH: Received control message: 'PUSH_" + ("UPDATE" if result["later"] else "REPLY") in text
    is_refused = REFUSED in text
    errors = [line for line in text.splitlines() if re.search(r"Options error|must be a valid|must be valid|failed to parse", line)]
    happened = "%d DNS client event(s); %s; %s" % (
        count, "connected" if connected else "not connected",
        "name refused" if is_refused else "option error" if errors else "no complaint")
    if not is_pushed:
        return happened, "the client got no options:\n" + text[-1500:]
    if not with_option:
        return happened, None
    expected = result["expected"]
    if expected == "lookup":
        return happened, None if count else "the control shows no lookup, so nothing is proven here"
    if count:
        return happened, "a name was looked up"
    if not connected:
        return happened, "the session did not come up"
    if is_refused != (expected == "refused"):
        return happened, "refused" if is_refused else "not refused"
    if expected in ("refused", "invalid") and not errors:
        return happened, "the option was used all the same"
    if expected == "quiet" and errors:
        return happened, errors[0]
    return happened, None


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--openvpn", required=True)
    parser.add_argument("--openssl", required=True)
    parser.add_argument("--without-option", action="store_true")
    args = parser.parse_args()
    openvpn = os.path.abspath(args.openvpn)

    with tempfile.TemporaryDirectory(prefix="ws-pushed-names-", ignore_cleanup_errors=True) as folder:
        # A key for this run only.
        config = os.path.join(folder, "openssl.cnf")
        with open(config, "w", encoding="ascii") as f:
            f.write("[req]\ndistinguished_name=dn\nx509_extensions=ca\n[dn]\n[ca]\nbasicConstraints=critical,CA:TRUE\n")
        r = run(args.openssl, "req", "-config", config, "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=pushed-names-test",
                "-keyout", os.path.join(folder, "key.pem"), "-out", os.path.join(folder, "cert.pem"))
        if r.returncode:
            raise SystemExit("openssl failed: " + r.stderr)
        with DnsClientTrace(folder) as trace:
            with concurrent.futures.ThreadPoolExecutor(6) as pool:
                results = list(pool.map(lambda c: session(openvpn, folder, c[0], c[1], not args.without_option), enumerate(CASES)))
            time.sleep(1)
        lookups = trace.lookups()
        failed = 0
        for result in results:
            happened, problem = judge(result, lookups, not args.without_option)
            failed += problem is not None
            print("%-4s %-50s %s%s" % ("" if args.without_option and not problem else "FAIL" if problem else "ok", result["title"], happened,
                                       "\n     -> " + problem if problem else ""), flush=True)
    print("%d cases, %s%d failed" % (len(CASES), "shown and not judged, " if args.without_option else "", failed))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
