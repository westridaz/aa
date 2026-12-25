#!/usr/bin/env python3
"""R6.4 stage 2, from another machine: what a real client gets from TEST-DNS, asked directly over IPv4 and IPv6. Reads only.

    python3 dotcheck.py NAME SHA256        NAME is the DoT name, SHA256 the certificate that must be served

Each address: DoT with the system's CAs and the name verified, exactly this certificate, a DNS answer; a wrong name must be refused; plain DNS answers.
"""
import hashlib
import os
import socket
import ssl
import struct
import sys

NAME, WANT = sys.argv[1], sys.argv[2].lower()
ADDRS = os.environ.get("S2_ADDRS", "10.0.1.175 2a02:a469:614a:1001::175").split()
ASK, ROOTS = os.environ.get("S2_ASK", "example.com"), os.environ.get("S2_ROOTS")
Q = struct.pack(">HHHHHH", 7, 0x0100, 1, 0, 0, 0) + b"".join(bytes([len(x)]) + x.encode() for x in ASK.split(".")) + b"\0\0\1\0\1"
fails = 0


def row(good, text):
    global fails
    fails += not good
    print(("PASS  " if good else "FAIL  ") + text)


def exact(s, n):
    b = b""
    while len(b) < n:
        c = s.recv(n - len(b))
        if not c:
            raise OSError("connection closed")
        b += c
    return b


def dot(addr, name):
    ctx = ssl.create_default_context(cafile=ROOTS)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    with socket.create_connection((addr, 853), 10) as raw, ctx.wrap_socket(raw, server_hostname=name) as s:
        s.sendall(struct.pack(">H", len(Q)) + Q)
        r = exact(s, struct.unpack(">H", exact(s, 2))[0])
        return hashlib.sha256(s.getpeercert(binary_form=True)).hexdigest(), s.getpeercert(), s.version(), r[3] & 15, struct.unpack(">H", r[6:8])[0]


for a in ADDRS:
    fam = "IPv6" if ":" in a else "IPv4"
    try:
        fp, c, v, rcode, n = dot(a, NAME)
        row(True, f"{fam} DoT: chain and name verified, {v}, until {c['notAfter']}")
        row(fp == WANT, f"{fam} DoT: it is the expected certificate" + ("" if fp == WANT else f"; got {fp}"))
        row(rcode == 0 and n > 0, f"{fam} DoT: {ASK} answered (rcode {rcode}, {n} records)")
    except (OSError, ssl.SSLError) as e:
        row(False, f"{fam} DoT: {e}")
        continue
    try:
        dot(a, "wrong.name.invalid")
        row(False, f"{fam} DoT: a wrong name was accepted")
    except ssl.SSLCertVerificationError:
        row(True, f"{fam} DoT: a wrong name is refused")
    except OSError as e:
        row(False, f"{fam} DoT, wrong name: {e}")
    try:
        with socket.socket(socket.AF_INET6 if ":" in a else socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(5)
            s.connect((a, 53))
            s.send(Q)
            r = s.recv(4096)
            row(r[3] & 15 == 0 and r[6:8] != b"\0\0", f"{fam} plain DNS: {ASK} answered")
    except OSError as e:
        row(False, f"{fam} plain DNS: {e}")
print("ALL PASS" if not fails else f"{fails} FAILED")
sys.exit(bool(fails))
