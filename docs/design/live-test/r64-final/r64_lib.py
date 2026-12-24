"""R6.4 final acceptance: result ledger, manager API, DNS-over-TLS client, secret scan. Standard library only."""
from __future__ import annotations

import base64
import hashlib
import http.client
import json
import re
import socket
import ssl
import struct
import time
import urllib.parse
from pathlib import Path

PASS, FAIL, UNVERIFIED = "PASS", "FAIL", "UNVERIFIED"

# What the run must prove. A requirement nobody proved is UNVERIFIED, and one of those is enough for the run not to pass.
REQUIREMENTS = {
    "manager-identity": "the manager under test is the one named, and starts",
    "hosts-enrolled": "two hosts enrolled by the manager's own command; AdGuard Home runs on both",
    "unbound-installed": "Unbound installed by the agent from a signed repository, DNSSEC valid and broken names judged right",
    "importer-separate": "the importer has its own service, timer, account and files; the other synchronisation is untouched",
    "import-first": "the timer imports the first certificate over verified HTTPS",
    "import-unchanged": "an unchanged pair is read again and not sent again",
    "import-refusals": "a mixed pair, a stale certificate, a wrong token and an unverified manager are refused and reported",
    "import-renewal": "a renewal, here with half the lifetime, is imported by the timer alone",
    "import-outage": "a manager that is away is retried within bounds, reported, and caught up with",
    "delivery-needs-authorization": "nothing is delivered without the DoT grant and an authorised host",
    "delivery-director-refused": "an IPVS director cannot be authorised",
    "delivery-canary": "the first host alone gets the certificate first; the second only after it is proved",
    "delivery-renewal": "the renewal reaches both hosts and is what they serve",
    "client-dot-ipv4": "clients verify DoT on both hosts over IPv4",
    "client-dot-ipv6": "clients verify DoT on both hosts over IPv6",
    "client-dot-negative": "a wrong name and a wrong root are refused by the client's own verification",
    "unbound-dot-ipv4": "AdGuard Home uses the local Unbound over DoT; the listener is verified on 127.0.0.1",
    "unbound-dot-ipv6": "the local Unbound DoT listener is verified on ::1",
    "unbound-dot-private": "that listener is on loopback only, has its own certificate, and Unbound cannot read the public key",
    "offline-recovery": "a host that was off keeps serving, and gets the newest generation only when it is back",
    "rollback": "an approved rollback reaches both hosts, and the importer does not undo it",
    "roll-forward": "the next renewal ends the rollback",
    "reboot": "a restarted host serves the same certificate, DoT and local DoT by itself",
    "plain-dns": "plain DNS on port 53 answered at every step, over every family the lab has",
    "no-doh-doq": "DoH and DoQ stay off",
    "no-secrets": "no key, token or password in any log, state, argument list or answer",
    "removed-clean": "the importer is removed without a trace; the other synchronisation is as it was",
}
IPV6_ONLY = ("client-dot-ipv6", "unbound-dot-ipv6")


class Ledger:
    """Every check is written down when it is made. A requirement passes only when it has at least one check and none failed."""

    def __init__(self, path: Path):
        self.path = path
        self.rows = json.loads(path.read_text()) if path.exists() else []

    def check(self, req: str, ok: bool, text: str, detail: str = "") -> bool:
        if req not in REQUIREMENTS:
            raise KeyError(req)
        ok = bool(ok)
        self.rows.append({"req": req, "ok": ok, "text": text, "at": time.strftime("%H:%M:%S")})
        self.path.write_text(json.dumps(self.rows, indent=0))
        print(f"{PASS if ok else FAIL}  [{req}] {text}" + (f"  -- {detail}" if detail and not ok else ""), flush=True)
        return ok

    def state(self, req: str) -> str:
        r = [x["ok"] for x in self.rows if x["req"] == req]
        return UNVERIFIED if not r else PASS if all(r) else FAIL

    def verdict(self, complete: bool) -> tuple[str, list[str]]:
        """complete: whether every phase ran to its end."""
        states = {r: self.state(r) for r in REQUIREMENTS}
        lines = [f"{s:<10} {r}: {REQUIREMENTS[r]} ({sum(1 for x in self.rows if x['req'] == r)} checks)" for r, s in states.items()]
        if FAIL in states.values() or not complete:
            return "FAILED", lines
        open_ = [r for r, s in states.items() if s == UNVERIFIED]
        return ("PASSED" if not open_ else "INCOMPLETE (not verified: " + ", ".join(open_) + ")"), lines


class Refused(Exception):
    def __init__(self, status: int, detail: str):
        super().__init__(f"{status} {detail}")
        self.status, self.detail = status, detail


class Api:
    """The manager over HTTPS: a fixed address, a name that is verified, and the lab's web CA as the only root."""

    def __init__(self, address: str, port: int, name: str, cafile: str):
        self.address, self.port, self.name, self.token = address, port, name, None
        self.ctx = ssl.create_default_context(cafile=cafile)
        self.answers: list[str] = []

    def call(self, method: str, path: str, body=None, form=None, token: str | None = None, raw=False, timeout=120):
        head = {"Host": f"{self.name}:{self.port}"}
        data = None
        if form is not None:
            data, head["Content-Type"] = urllib.parse.urlencode(form), "application/x-www-form-urlencoded"
        elif body is not None:
            data, head["Content-Type"] = json.dumps(body), "application/json"
        t = token or self.token
        if t:
            head["Authorization"] = "Bearer " + t
        c = http.client.HTTPSConnection(self.name, self.port, timeout=timeout, context=self.ctx)
        c._create_connection = lambda a, timeout=None, source_address=None: socket.create_connection((self.address, self.port), timeout)
        try:
            c.request(method, path, data, head)
            r = c.getresponse()
            text = r.read().decode()
        finally:
            c.close()
        if form is None and "/provision/tokens" not in path and not (method == "POST" and path.endswith(("/sources", "/rotate"))):
            self.answers.append(text)              # kept for the secret scan; only answers that never may hold a secret
        if r.status >= 400:
            try:
                d = json.loads(text).get("detail")
            except ValueError:
                d = text
            raise Refused(r.status, d if isinstance(d, str) else json.dumps(d))
        return text if raw else (json.loads(text) if text else None)

    def get(self, path, **k):
        return self.call("GET", path, **k)

    def post(self, path, body=None, **k):
        return self.call("POST", path, body if body is not None else {}, **k)

    def put(self, path, body, **k):
        return self.call("PUT", path, body, **k)

    def refused(self, method, path, body=None, **k) -> str | None:
        """The reason of a refusal, or None when it was not refused."""
        try:
            self.call(method, path, body, **k)
        except Refused as e:
            return f"{e.status} {e.detail}"
        return None


# --------------------------------------------------------------------------- DNS
def query(name: str, qtype: int = 1, ident: int = 0x1234, cd: bool = False) -> bytes:
    q = b"".join(bytes([len(x)]) + x.encode() for x in name.rstrip(".").split(".")) + b"\0"
    return struct.pack(">HHHHHH", ident, 0x0120 | (0x10 if cd else 0), 1, 0, 0, 0) + q + struct.pack(">HH", qtype, 1)


def answer(m: bytes) -> dict:
    """rcode, ad flag and the A/AAAA records of an answer."""
    ident, flags, qd, an, _, _ = struct.unpack(">HHHHHH", m[:12])
    i, out = 12, []

    def skip(i):
        while m[i]:
            if m[i] & 0xC0:
                return i + 2
            i += m[i] + 1
        return i + 1
    for _ in range(qd):
        i = skip(i) + 4
    for _ in range(an):
        i = skip(i)
        t, _, _, n = struct.unpack(">HHIH", m[i:i + 10])
        i += 10
        if t in (1, 28):
            out.append(socket.inet_ntop(socket.AF_INET if t == 1 else socket.AF_INET6, m[i:i + n]))
        i += n
    return {"id": ident, "rcode": flags & 15, "ad": bool(flags & 0x20), "answers": out}


def _exact(s, n):
    b = b""
    while len(b) < n:
        c = s.recv(n - len(b))
        if not c:
            raise OSError("connection closed")
        b += c
    return b


def dot(address: str, server_name: str, cafile: str, name: str, port: int = 853, timeout: float = 10) -> dict:
    """One strict DNS-over-TLS query: chain and name verified by this client. Raises ssl.SSLError when they are not right."""
    ctx = ssl.create_default_context(cafile=cafile)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_alpn_protocols(["dot"])
    with socket.create_connection((address, port), timeout) as raw, ctx.wrap_socket(raw, server_hostname=server_name) as s:
        der = s.getpeercert(binary_form=True)
        q = query(name)
        s.sendall(struct.pack(">H", len(q)) + q)
        r = answer(_exact(s, struct.unpack(">H", _exact(s, 2))[0]))
        return {**r, "leaf": hashlib.sha256(der).hexdigest(), "tls": s.version(), "family": "ipv6" if raw.family == socket.AF_INET6 else "ipv4",
                "not_after": s.getpeercert()["notAfter"]}


def plain(address: str, name: str, port: int = 53, timeout: float = 5, tries: int = 3) -> dict:
    fam = socket.AF_INET6 if ":" in address else socket.AF_INET
    for n in range(tries):
        with socket.socket(fam, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout)
            s.connect((address, port))
            try:
                s.send(query(name))
                return answer(s.recv(4096))
            except OSError:
                if n == tries - 1:
                    raise
                time.sleep(1)
    raise AssertionError


# --------------------------------------------------------------------------- secrets
def key_lines(pem: str) -> list[str]:
    return [x for x in pem.splitlines() if x and "-----" not in x]


class Secrets:
    """The secrets this run made. They are looked for everywhere, and never printed: a finding names the secret, not its value."""

    def __init__(self, path: Path):
        self.path = path
        self.known = json.loads(path.read_text()) if path.exists() else {}

    def add(self, what: str, value: str) -> str:
        lines = key_lines(value) if "PRIVATE KEY" in value else [value]
        self.known[f"{what}#{len(self.known)}"] = lines[0] if len(lines[0]) > 20 or len(lines) == 1 else lines[1]
        self.path.touch(mode=0o600, exist_ok=True)
        self.path.write_text(json.dumps(self.known))
        return value

    def find(self, where: str, data: bytes | str) -> list[str]:
        b = data.encode() if isinstance(data, str) else data
        hits = [f"{k.split('#')[0]} in {where}" for k, v in self.known.items() if v.encode() in b]
        if re.search(rb"-----BEGIN [A-Z ]*PRIVATE KEY-----", b):
            hits.append(f"a private key block in {where}")
        return sorted(set(hits))

    def redact(self, text: str) -> str:
        for v in self.known.values():
            text = text.replace(v, "[redacted]")
        return re.sub(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*PRIVATE KEY-----|\Z)", "[redacted key]", text, flags=re.S)


def fingerprint(pem: str) -> str:
    """SHA-256 of the first certificate of a chain file."""
    body = pem.split("-----BEGIN CERTIFICATE-----", 1)[1].split("-----END CERTIFICATE-----", 1)[0]
    return hashlib.sha256(base64.b64decode(body)).hexdigest()


def pinned(ref: str) -> bool:
    return bool(re.fullmatch(r"[a-z0-9./_-]+@sha256:[0-9a-f]{64}", ref or ""))
