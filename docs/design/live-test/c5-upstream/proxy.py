#!/usr/bin/env python3
"""C5 live acceptance: a small HTTP proxy in front of the REAL AdGuard Home's web port, on the disposable host only. It exists to make a real
AdGuard Home's answer to ONE request go missing in controlled ways (a lost response, a request that never arrives, a slow answer) and to count
what really arrived. It changes nothing else: every other request is relayed untouched.

  usage: proxy.py <listen_port> <target_port> <control_file> <log_file>
  control file (JSON, read on every request): {"dns_config": "pass" | "drop_response" | "swallow" | "delay", "delay": seconds}
    pass           relay normally
    drop_response  relay the request to AdGuard Home (it takes effect), then close the connection WITHOUT answering the client
    swallow        close the connection without relaying anything (the write never reaches AdGuard Home)
    delay          relay the request at once, hold the answer for `delay` seconds
  Every request is appended to the log as one JSON line (time, method, path, mode, whether it was relayed).
"""
import http.client
import json
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LISTEN, TARGET, CTL, LOG = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3], sys.argv[4]
LOCK = threading.Lock()


def mode():
    try:
        return json.load(open(CTL))
    except Exception:  # noqa: BLE001
        return {}


def log(**kw):
    with LOCK, open(LOG, "a") as f:
        f.write(json.dumps({"t": round(time.time(), 3), **kw}) + "\n")


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"      # one request per connection: a closed connection is then unambiguous

    def log_message(self, *a):
        pass

    def handle_any(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n) if n else b""
        is_write = self.command == "POST" and self.path.split("?")[0] == "/control/dns_config"
        m = mode().get("dns_config", "pass") if is_write else "pass"
        if m == "swallow":
            log(method=self.command, path=self.path, mode=m, relayed=False, body=body.decode("utf-8", "replace")[:400])
            self.close_connection = True
            self.connection.close()
            return
        c = http.client.HTTPConnection("127.0.0.1", TARGET, timeout=60)
        hdrs = {k: v for k, v in self.headers.items() if k.lower() not in ("host", "connection")}
        c.request(self.command, self.path, body=body or None, headers=hdrs)
        r = c.getresponse()
        data = r.read()
        log(method=self.command, path=self.path, mode=m, relayed=True, status=r.status, body=body.decode("utf-8", "replace")[:400] if is_write else "")
        if m == "drop_response":
            self.close_connection = True
            self.connection.close()
            return
        if m == "delay":
            time.sleep(float(mode().get("delay", 60)))
        self.send_response(r.status)
        for k, v in r.getheaders():
            if k.lower() not in ("transfer-encoding", "connection", "content-length"):
                self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        try:
            self.wfile.write(data)
        except OSError:
            pass

    do_GET = do_POST = do_PUT = do_DELETE = handle_any


ThreadingHTTPServer(("127.0.0.1", LISTEN), H).serve_forever()
