#!/usr/bin/env python3
"""Compares tools/vcpkg/ports with the registry they are copied from. Usage: check_ports.py <checkout of ws-vcpkg-registry>

Every file of a port has to be the registry's, but for this fork's own patch and its line in portfile.cmake.
"""

import os
import sys

OWN = {"openvpn": ["ws-numeric-ipv6.patch"]}


def read(*path):
    with open(os.path.join(*path), "rb") as f:
        return f.read().replace(b"\r\n", b"\n")


def differences(port, own, registry):
    ours = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ports", port)
    theirs = os.path.join(registry, "ports", port)
    found = []
    for name in sorted((set(os.listdir(ours)) | set(os.listdir(theirs))) - set(own)):
        if not os.path.exists(os.path.join(ours, name)) or not os.path.exists(os.path.join(theirs, name)):
            found.append(name + " is only on one side")
            continue
        content = read(ours, name)
        if name == "portfile.cmake":
            lines = content.split(b"\n")
            kept = [line for line in lines if not any(patch.encode() in line for patch in own)]
            if len(lines) - len(kept) != len(own):
                found.append("portfile.cmake does not apply this fork's patch once")
            content = b"\n".join(kept)
        if content != read(theirs, name):
            found.append(name + " differs")
    return found


def main():
    failed = False
    for port, own in OWN.items():
        found = differences(port, own, sys.argv[1])
        failed = failed or bool(found)
        print("%s: %s" % (port, "; ".join(found) if found else "the registry's port with " + ", ".join(own)))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
