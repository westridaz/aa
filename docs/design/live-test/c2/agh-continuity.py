#!/usr/bin/env python3
"""R6.3 C2: a REAL AdGuard Home that answers DNS continuously while the Unbound installation runs on the same host.

Starts the real binary ($AGH_BIN_CURRENT, fetched by .github/scripts/fetch_adguardhome.sh) with a throwaway configuration and a stub
upstream, queries it every 50 ms, and on SIGTERM writes the result: every query must succeed and the AdGuard Home PID must not change.
Disposable environments only. Usage: agh-continuity.py <workdir> <result.json>
"""
import json, os, signal, socket, struct, subprocess, sys, threading, time

work, result = sys.argv[1], sys.argv[2]
os.makedirs(os.path.join(work, "work"), exist_ok=True)
open(os.path.join(work, "monitor.pid"), "w").write(str(os.getpid()))  # the workflow signals this process directly: sudo does not always relay a signal
BCRYPT = "$2y$05$Oc5dCf5N1w9Rk2b1pT7y6OqGZ4Y0X9mH7kq3wq1b1o1V1n7hzq8ie"


def free():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


web = free()
# AGH_DNS_PORT=53 puts the real AdGuard Home on its normal DNS port (127.0.0.1:53, beside the systemd-resolved stub on 127.0.0.53); default is an ephemeral port
dns = int(os.environ.get("AGH_DNS_PORT") or 0) or free()
up = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); up.bind(("127.0.0.1", 0))


def serve():
    while True:
        try:
            d, a = up.recvfrom(4096)
        except OSError:
            return
        r = bytearray(d); r[2], r[3] = 0x81, 0x80; up.sendto(bytes(r), a)


threading.Thread(target=serve, daemon=True).start()
yaml = os.path.join(work, "AdGuardHome.yaml")
open(yaml, "w").write(f"http:\n  address: 127.0.0.1:{web}\nusers:\n  - name: admin\n    password: {BCRYPT}\ndns:\n  bind_hosts:\n    - 127.0.0.1\n  port: {dns}\n"
                      f"  upstream_dns:\n    - 127.0.0.1:{up.getsockname()[1]}\n  bootstrap_dns:\n    - 127.0.0.1:9\n  ratelimit: 0\nquerylog:\n  enabled: false\nstatistics:\n  enabled: false\nschema_version: 34\n")
os.chmod(yaml, 0o600)
proc = subprocess.Popen([os.environ["AGH_BIN_CURRENT"], "--no-check-update", "-c", yaml, "-w", os.path.join(work, "work"), "--no-permcheck"],
                        stdout=open(os.path.join(work, "log"), "a"), stderr=subprocess.STDOUT)
for _ in range(100):
    try:
        socket.create_connection(("127.0.0.1", web), 1).close(); break
    except OSError:
        time.sleep(0.2)
time.sleep(1)
stop = False
signal.signal(signal.SIGTERM, lambda *a: globals().__setitem__("stop", True))


def q(i):
    m = struct.pack(">HHHHHH", i & 0xffff, 0x0100, 1, 0, 0, 0) + b"\x07example\x03com\x00" + struct.pack(">HH", 1, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(2)
    try:
        s.sendto(m, ("127.0.0.1", dns)); r = s.recv(512)
        return len(r) > 12 and r[2] & 0x80 != 0
    except OSError:
        return False
    finally:
        s.close()


n = bad = 0
pid0 = proc.pid
open(os.path.join(work, "ready"), "w").write(str(dns))
while not stop:
    n += 1
    if not q(n):
        bad += 1
    time.sleep(0.05)
alive = proc.poll() is None
json.dump({"queries": n, "failures": bad, "pid": pid0, "alive_at_end": alive, "dns_port": dns}, open(result, "w"))
proc.terminate()
