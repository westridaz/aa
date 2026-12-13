#!/usr/bin/env python3
"""Continuous DNS traffic for the Phase 4B live acceptance. Standard library only.

  dnsload.py run    --v4 IP --v6 IP --out DIR [--rate 10] [--qname example.com] [--duration S]
  dnsload.py mark   --out DIR "text"          # phase marker, appended to every stream log
  dnsload.py report --out DIR                 # OK/FAIL per phase and stream
  dnsload.py hold   --addr IP|IPv6 --out FILE [--port 53] [--interval 1] [--duration S]

run starts four streams (udp4, tcp4, udp6, tcp6). Every query is one line:
  <epoch> <stream> OK|FAIL <rtt_ms> [reason]
A TCP stream opens a new connection for each query. A query succeeds when a
response with the same id arrives within 1 s with rcode NOERROR or NXDOMAIN;
SERVFAIL, timeouts and resets are failures.

hold keeps ONE TCP connection to the VIP open and queries on it every
interval. It never reconnects: the first failure ends it, so its log shows
whether that connection survived whatever happened meanwhile. It prints the
local port so the connection can be found in `ipvsadm -Lnc`.
"""
import argparse
import os
import random
import signal
import socket
import struct
import sys
import threading
import time

STREAMS = ("udp4", "tcp4", "udp6", "tcp6")


def build_query(qname):
    qid = random.randrange(0, 65536)
    hdr = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    q = b"".join(bytes([len(p)]) + p.encode() for p in qname.strip(".").split(".")) + b"\0"
    return qid, hdr + q + struct.pack(">HH", 1, 1)


def check(resp, qid):
    if len(resp) < 12:
        return "short response"
    rid, flags = struct.unpack(">HH", resp[:4])
    if rid != qid:
        return "id mismatch"
    if not flags & 0x8000:
        return "not a response"
    rcode = flags & 0xF
    if rcode not in (0, 3):
        return "rcode %d" % rcode
    return ""


def recv_exact(s, n):
    buf = b""
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed")
        buf += chunk
    return buf


def one_query(stream, addr, qname, timeout=1.0, port=53):
    fam = socket.AF_INET6 if stream.endswith("6") else socket.AF_INET
    kind = socket.SOCK_DGRAM if stream.startswith("udp") else socket.SOCK_STREAM
    qid, q = build_query(qname)
    s = socket.socket(fam, kind)
    s.settimeout(timeout)
    t0 = time.monotonic()
    try:
        if kind == socket.SOCK_DGRAM:
            s.sendto(q, (addr, port))
            resp, _ = s.recvfrom(4096)
        else:
            s.connect((addr, port))
            s.sendall(struct.pack(">H", len(q)) + q)
            n = struct.unpack(">H", recv_exact(s, 2))[0]
            resp = recv_exact(s, n)
        why = check(resp, qid)
    except Exception as e:  # noqa: BLE001 - every failure is a data point
        why = type(e).__name__ + (": " + str(e) if str(e) else "")
    finally:
        s.close()
    return why, (time.monotonic() - t0) * 1000


def stream_worker(stream, addr, qname, rate, out, stop, port=53):
    path = os.path.join(out, stream + ".log")
    with open(path, "a", buffering=1) as log:
        period = 1.0 / rate
        nxt = time.monotonic()
        while not stop.is_set():
            why, ms = one_query(stream, addr, qname, port=port)
            line = "%.3f %s %s %.1f" % (time.time(), stream, "FAIL" if why else "OK", ms)
            log.write(line + ((" " + why) if why else "") + "\n")
            nxt += period
            delay = nxt - time.monotonic()
            if delay > 0:
                stop.wait(delay)
            else:
                nxt = time.monotonic()


def cmd_run(a):
    os.makedirs(a.out, exist_ok=True)
    stop = threading.Event()
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    threads = []
    for st in STREAMS:
        ip = a.v6 if st.endswith("6") else a.v4
        if not ip:
            continue
        t = threading.Thread(target=stream_worker, args=(st, ip, a.qname, a.rate, a.out, stop, a.port), daemon=True)
        t.start()
        threads.append(t)
    print("streams running -> %s (Ctrl-C to stop)" % a.out, flush=True)
    end = time.monotonic() + a.duration if a.duration else None
    while not stop.is_set() and (end is None or time.monotonic() < end):
        stop.wait(0.5)
    stop.set()
    for t in threads:
        t.join()
    cmd_report(a)


def cmd_mark(a):
    text = " ".join(a.text)
    for st in STREAMS:
        p = os.path.join(a.out, st + ".log")
        if os.path.exists(p):
            with open(p, "a", buffering=1) as f:
                f.write("%.3f %s MARK %s\n" % (time.time(), st, text))
    print("marked: " + text)


def cmd_report(a):
    rows = []
    for st in STREAMS:
        p = os.path.join(a.out, st + ".log")
        if not os.path.exists(p):
            continue
        phase, stats = "start", {}
        order = ["start"]
        for line in open(p):
            f = line.split(None, 4)
            if len(f) < 3:
                continue
            if f[2] == "MARK":
                phase = line.split(None, 3)[3].strip()
                order.append(phase)
                continue
            d = stats.setdefault(phase, {"ok": 0, "fail": 0, "first": None, "last": None, "rtt": []})
            if f[2] == "OK":
                d["ok"] += 1
                d["rtt"].append(float(f[3]))
            else:
                d["fail"] += 1
                d["first"] = d["first"] or float(f[0])
                d["last"] = float(f[0])
        for ph in order:
            if ph in stats:
                d = stats[ph]
                rtt = sorted(d["rtt"])
                p99 = rtt[int(len(rtt) * 0.99) - 1] if len(rtt) >= 100 else (rtt[-1] if rtt else 0)
                span = "" if d["first"] is None else "  first_fail=%s last_fail=%s" % (
                    time.strftime("%H:%M:%S", time.localtime(d["first"])), time.strftime("%H:%M:%S", time.localtime(d["last"])))
                rows.append("%-5s %-34s ok=%-6d fail=%-5d p99_ms=%.1f%s" % (st, ph[:34], d["ok"], d["fail"], p99, span))
    print("\n".join(rows) or "no data")


def cmd_hold(a):
    fam = socket.AF_INET6 if ":" in a.addr else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_STREAM)
    s.settimeout(2.0)
    s.connect((a.addr, a.port))
    print("holding %s:%d from local port %d (find it with: ipvsadm -Lnc | grep %d)" % (a.addr, a.port, s.getsockname()[1], s.getsockname()[1]), flush=True)
    stop = threading.Event()
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    end = time.monotonic() + a.duration if a.duration else None
    n = 0
    with open(a.out, "a", buffering=1) as log:
        log.write("%.3f HOLD START local_port=%d\n" % (time.time(), s.getsockname()[1]))
        while not stop.is_set() and (end is None or time.monotonic() < end):
            qid, q = build_query(a.qname)
            t0 = time.monotonic()
            try:
                s.sendall(struct.pack(">H", len(q)) + q)
                resp = recv_exact(s, struct.unpack(">H", recv_exact(s, 2))[0])
                why = check(resp, qid)
            except Exception as e:  # noqa: BLE001
                why = type(e).__name__ + (": " + str(e) if str(e) else "")
            ms = (time.monotonic() - t0) * 1000
            if why:
                log.write("%.3f HOLD FAIL after %d ok queries: %s\n" % (time.time(), n, why))
                print("connection did NOT survive: %s (after %d queries)" % (why, n))
                return 1
            n += 1
            log.write("%.3f HOLD OK %.1f\n" % (time.time(), ms))
            stop.wait(a.interval)
        log.write("%.3f HOLD END ok=%d\n" % (time.time(), n))
    print("connection survived: %d queries on one connection" % n)
    return 0


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--v4")
    r.add_argument("--v6")
    r.add_argument("--out", required=True)
    r.add_argument("--rate", type=float, default=10.0, help="queries per second per stream")
    r.add_argument("--qname", default="example.com")
    r.add_argument("--duration", type=float, default=0)
    r.add_argument("--port", type=int, default=53)
    m = sub.add_parser("mark")
    m.add_argument("--out", required=True)
    m.add_argument("text", nargs="+")
    rp = sub.add_parser("report")
    rp.add_argument("--out", required=True)
    h = sub.add_parser("hold")
    h.add_argument("--addr", required=True)
    h.add_argument("--port", type=int, default=53)
    h.add_argument("--out", required=True)
    h.add_argument("--interval", type=float, default=1.0)
    h.add_argument("--qname", default="example.com")
    h.add_argument("--duration", type=float, default=0)
    a = p.parse_args()
    if a.cmd == "run" and not (a.v4 or a.v6):
        p.error("give --v4 and/or --v6")
    rc = {"run": cmd_run, "mark": cmd_mark, "report": cmd_report, "hold": cmd_hold}[a.cmd](a)
    sys.exit(rc or 0)


if __name__ == "__main__":
    main()
