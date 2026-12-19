#!/usr/bin/env python3
"""C6 live acceptance helper: a tiny UDP DNS server on 127.0.0.1:5353 that stands in for AdGuard Home's BOOTSTRAP server on the disposable VM.
It answers one name; what it answers is switched through a control file so the run can show a name that leads somewhere else is refused.
  usage: bootstrap_dns.py <name> <control file>        control file JSON: {"mode": "loopback"|"public"|"servfail"}
"""
import json
import socket
import struct
import sys
from pathlib import Path

name, ctl = sys.argv[1].lower().rstrip("."), Path(sys.argv[2])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", 5353))


def qname(m):
    i, parts = 12, []
    while m[i]:
        parts.append(m[i + 1:i + 1 + m[i]].decode())
        i += m[i] + 1
    return ".".join(parts).lower(), m[i + 1:i + 5], i + 5


while True:
    m, who = s.recvfrom(512)
    try:
        n, qt, end = qname(m)
        mode = json.loads(ctl.read_text()).get("mode", "loopback") if ctl.exists() else "loopback"
        hdr = bytearray(m[:2]) + bytearray(b"\x81\x80") + m[4:6]
        if mode == "servfail" or n != name:
            r = bytes(m[:2]) + b"\x81" + (b"\x82" if mode == "servfail" else b"\x83") + m[4:6] + b"\x00\x00\x00\x00\x00\x00" + m[12:end]
        elif struct.unpack(">H", qt[:2])[0] == 1:
            ip = bytes([127, 0, 0, 1]) if mode == "loopback" else bytes([203, 0, 113, 5])
            r = bytes(hdr) + b"\x00\x01\x00\x00\x00\x00" + m[12:end] + b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04" + ip
        else:
            r = bytes(hdr) + b"\x00\x00\x00\x00\x00\x00" + m[12:end]
        s.sendto(r, who)
    except Exception:  # noqa: BLE001 - a malformed query is not answered
        pass
