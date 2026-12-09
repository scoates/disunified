#!/usr/bin/env python3
"""Scrub snmp-bridge walks (snmpbulkwalk -v2c -On) for docs/fixtures.

Usage: sanitize-snmp-bridge.py OUT_ROOT NAME=RAW_DIR [NAME=RAW_DIR ...]

Each RAW_DIR's walk-*.txt is written to OUT_ROOT/NAME/ with:
  - every MAC (6-byte Hex-STRING, the MAC half of an 8-byte bridge id,
    colon text, and the six sub-identifiers of a MAC-indexed row) mapped to
    02:00:00:00:NN:NN, one mapping across all inputs so cross-references
    between switches hold;
  - sysName, sysContact and sysLocation replaced;
  - interface names and aliases replaced with port<N> unless they are the
    agent's generic Ethernet<slot>/<n> names;
  - IPv4 addresses mapped into 192.0.2.0/24.
"""
import os
import re
import sys

macs = {}


def fake_mac(real):
    real = real.lower()
    if real not in macs:
        n = len(macs) + 1
        macs[real] = "02:00:00:00:%02x:%02x" % (n >> 8, n & 0xFF)
    return macs[real]


ips = {}


def fake_ip(real):
    if real.startswith("0.") or real == "255.255.255.255":
        return real
    if real not in ips:
        ips[real] = "192.0.2.%d" % (len(ips) + 1)
    return ips[real]


LINE = re.compile(r"^(\.?[0-9.]+) = ([A-Za-z0-9-]+): ?(.*)$")
# MAC-indexed tables: dot1dTpFdbTable and dot1qTpFdbTable.
MAC_ROWS = [
    re.compile(r"^(\.1\.3\.6\.1\.2\.1\.17\.4\.3\.1\.\d+\.)(\d+\.\d+\.\d+\.\d+\.\d+\.\d+)$"),
    re.compile(r"^(\.1\.3\.6\.1\.2\.1\.17\.7\.1\.2\.2\.1\.\d+\.\d+\.)(\d+\.\d+\.\d+\.\d+\.\d+\.\d+)$"),
]
COLON_MAC = re.compile(r"\b([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})\b")
IPV4 = re.compile(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b")
REPLACE_SYS = {
    ".1.3.6.1.2.1.1.4.0": '"contact"',
    ".1.3.6.1.2.1.1.5.0": None,  # per input: switch-<name>
    ".1.3.6.1.2.1.1.6.0": '"location"',
}
IFNAME_COLS = (".1.3.6.1.2.1.2.2.1.2.", ".1.3.6.1.2.1.31.1.1.1.1.", ".1.3.6.1.2.1.31.1.1.1.18.")
GENERIC_IFNAME = re.compile(r'^"?(Ethernet\d+/\d+/\d+|Vlan\d+|)"?$')


def hex_bytes(s):
    return bytes.fromhex(s.replace(" ", ""))


def render_hex(b):
    return " ".join("%02X" % x for x in b) + " "


def scrub_line(line, name):
    m = LINE.match(line)
    if not m:
        return line
    oid, typ, val = m.groups()
    for rx in MAC_ROWS:
        r = rx.match(oid)
        if r:
            real = ":".join("%02x" % int(x) for x in r.group(2).split("."))
            oid = r.group(1) + ".".join(str(int(x, 16)) for x in fake_mac(real).split(":"))
    if oid in REPLACE_SYS:
        val = REPLACE_SYS[oid] or '"switch-%s"' % name
    elif oid.startswith(IFNAME_COLS) and not GENERIC_IFNAME.match(val.strip()):
        val = '"port%s"' % oid.rsplit(".", 1)[1]
    elif typ == "Hex-STRING":
        b = hex_bytes(val)
        if len(b) == 6:
            val = render_hex(hex_bytes(fake_mac(b.hex(":")).replace(":", "")))
        elif len(b) == 8:  # bridge id: priority + MAC
            val = render_hex(b[:2] + hex_bytes(fake_mac(b[2:].hex(":")).replace(":", "")))
    elif typ in ("STRING", "IpAddress"):
        val = COLON_MAC.sub(lambda x: fake_mac(x.group(1)), val)
        val = IPV4.sub(lambda x: fake_ip(x.group(1)), val)
    return "%s = %s: %s" % (oid, typ, val)


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    out_root = sys.argv[1]
    for arg in sys.argv[2:]:
        name, raw = arg.split("=", 1)
        out = os.path.join(out_root, name)
        os.makedirs(out, exist_ok=True)
        for fn in sorted(os.listdir(raw)):
            if not (fn.startswith("walk-") and fn.endswith(".txt")):
                continue
            with open(os.path.join(raw, fn)) as f:
                lines = f.read().split("\n")
            with open(os.path.join(out, fn), "w") as f:
                f.write("\n".join(scrub_line(l, name) for l in lines))


if __name__ == "__main__":
    main()
