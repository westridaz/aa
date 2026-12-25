"""Stage 2 rehearsed in the lab of ../r64-final (throw-away machines, synthetic certificates, no way out), with the operator's own tools.

One machine is first made what TEST-DNS is: AdGuard Home with DoT from FourNine's files, a receiver that writes them, an agent that belongs to
another manager and holds a virtual address. Then the runbook: look, save, enrol, switch, authorise, deliver, cut over, a renewal by either
way, back. Every step is compared with what must not change.      AA_THROWAWAY=yes ... python3 stage2_rehearsal.py
"""
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "r64-final"))
import r64_run as r  # noqa: E402

H, IP4, IP6 = "aa-dns1", f"{r.V4}.11", (f"{r.V6}:11" if r.IPV6 else "")
CERTS, rows = "/etc/adguardhome/certs", []


def ck(good, text, detail=""):
    rows.append(bool(good))
    print(("PASS  " if good else "FAIL  ") + text + (f"  -- {str(detail)[-900:]}" if not good else ""), flush=True)


def host(cmd, stdin=None, expect=0):
    env = f"S2_V4={IP4} S2_V6={IP6} S2_URL=https://{r.MGR_NAME}:{r.PORT} S2_NAME=test-dns S2_ROOTS=/etc/ssl/certs/ca-certificates.crt"
    p = r.lab("exec", H, "bash", "-c", f"{env} python3 /root/dnshost.py {cmd}", check=False, stdin=stdin)
    print("".join(f"        | {x}\n" for x in r.S.redact(p.stdout + p.stderr).splitlines()), end="")
    ck((p.returncode == 0) == (expect == 0), f"dnshost.py {cmd.split()[0]}" + ("" if expect == 0 else " refuses"), p.stdout + p.stderr)
    return p.stdout


def mgr(cmd, expect=0):
    (r.W / "env2").write_text("".join(f"{k}={v}\n" for k, v in r.mgr_env().items()))
    env = {**{k: v for k, v in os.environ.items() if "proxy" not in k.lower()}, "S2_BASE": f"https://{r.MGR_NAME}:{r.PORT}", "S2_CA": str(r.LAB / "web-ca.pem"), "S2_ENV": str(r.W / "env2"), "S2_V4": IP4, "S2_V6": IP6,
           "S2_SLOW": str(r.SLOW), "S2_PASSWORD": r.st().get("agh", "")}
    p = subprocess.run([sys.executable, str(HERE / "stage2.py"), *cmd.split()], capture_output=True, text=True, env=env)
    print("".join(f"        | {x}\n" for x in (r.S.redact(p.stdout + p.stderr) if "token" not in cmd else "(a token)").splitlines()), end="")
    ck((p.returncode == 0) == (expect == 0), f"stage2.py {cmd}", p.stdout + p.stderr)
    return p.stdout


def pair(days, since=0.0):
    sc, inter = r.certs(), r.pki("inter")
    leaf, key = sc.make_leaf(inter, names=r.NAMES, days=days, start_offset_days=since)
    chain = sc.fullchain(leaf, inter)
    return chain, r.S.add("certificate key", sc.pem_key(key)), r.fingerprint(chain)


def fournine(chain, key):
    """What the receiver does: new files over the old ones, then AdGuard Home is told."""
    for n, t in (("fullchain.pem", chain), ("privkey.pem", key)):
        r.hx(H, f"umask 077; cat > /run/in-{n}", stdin=t)
    r.hx(H, "/usr/local/sbin/adguard-cert-deploy")


def imp(chain, key):
    return r.api.call("POST", f"/api/certificates/import/{r.st()['src']}", {"fullchain_pem": chain, "privkey_pem": key}, token=r.st()["srctok"])


def dot(when, fp):
    env = {**os.environ, "S2_ADDRS": f"{IP4} {IP6}".strip(), "S2_ASK": r.MARK, "S2_ROOTS": str(r.LAB / "public-root.pem")}
    p = subprocess.run([sys.executable, str(HERE / "dotcheck.py"), r.SERVICE, fp], capture_output=True, text=True, env=env)
    ck(p.returncode == 0 and "ALL PASS" in p.stdout, f"clients, {when}", p.stdout + p.stderr)
    return p.stdout


def facts():
    t = r.hx(H, "systemctl show -p MainPID --value AdGuardHome; sha256sum /opt/AdGuardHome/AdGuardHome.yaml /usr/local/sbin/adguard-cert-deploy /etc/adguard-admin-agent/* /usr/local/bin/adguard-admin-agent | sort -k2;"
             "ip -o addr show lo | awk '{print $4}'; stat -c '%a %u %n' /etc/adguardhome/certs/*")
    return t


def old_world():
    r.prepare()
    r.lab("start", H)
    hx = lambda c, **k: r.hx(H, c, **k)   # noqa: E731
    hx(f"grep -q {r.MGR_NAME} /etc/hosts || echo '{r.V4}.1 {r.MGR_NAME}' >> /etc/hosts")
    root = r.LAB / "m" / H
    (root / "opt/AdGuardHome").mkdir(parents=True, exist_ok=True)
    shutil.copy(os.environ["AA_AGH"], root / "opt/AdGuardHome/AdGuardHome")
    (root / "opt/AdGuardHome/AdGuardHome").chmod(0o755)
    hx("cd /opt/AdGuardHome && ./AdGuardHome -s install >/tmp/agh.log 2>&1; systemctl stop AdGuardHome")
    if "stub" in sys.argv:                                                  # what Ubuntu's own resolver does: it holds 127.0.0.53, so AdGuard Home gets explicit addresses
        hx("cat > /etc/systemd/system/stub.service; systemctl daemon-reload; systemctl enable --now stub", stdin="""[Service]
ExecStart=/usr/bin/python3 -c "import socket,time; a=[socket.socket(socket.AF_INET, t) for t in (1, 2)]; [x.setsockopt(1, 2, 1) for x in a]; [x.bind(('127.0.0.53', 53)) for x in a]; a[0].listen(); time.sleep(1e9)"
[Install]
WantedBy=multi-user.target
""")
    pw = r.S.add("AdGuard Home password", "Agh-" + r.secrets.token_urlsafe(15))
    r.st(agh=pw)
    tok = r.api.post("/api/provision/tokens", {"name": "old-name", "zone_id": r.st()["zone"], "roles": ["adguard"], "method": "bare_metal", "connect_address": IP4, "auto_update": False, "admin_password": pw})
    hx("bash -s", stdin=tok["command"].replace("| sudo bash", "| bash"))
    r.until("the old manager set it up", 300, lambda: [s for s in r.api.get("/api/servers") if s["status"] == "online" and (s.get("agent_state") or {}).get("state") == "ready"])
    s = r.api.get("/api/servers")[0]
    r.api.call("PATCH", f"/api/servers/{s['id']}", {"web_port": 80})
    r.until("its web page is on port 80", 120, lambda: "127.0.0.1:80" in hx("grep address: /opt/AdGuardHome/AdGuardHome.yaml"))
    r.until("ready again", 120, lambda: (r.api.get("/api/servers")[0].get("agent_state") or {}).get("state") == "ready")
    # the old manager had another address, and is gone; its settings are on the host, among them a virtual address
    hx("systemctl stop adguard-admin-agent; sed -i 's#https://[^\"]*#https://old-manager.lab.invalid#' /etc/adguard-admin-agent/agent.json; echo '{\"enabled\":true,\"vip\":\"10.77.0.165\"}' > /var/lib/adguard-admin-agent/desired/ipvs_backend.json; chmod 600 /var/lib/adguard-admin-agent/desired/ipvs_backend.json; systemctl start adguard-admin-agent")
    r.until("the virtual address is there", 60, lambda: "10.77.0.165" in hx("ip -o addr show lo"))
    if "stub" in sys.argv:
        r.until("the old agent gave AdGuard Home the virtual address too", 200, lambda: "- 10.77.0.165" in hx("cat /opt/AdGuardHome/AdGuardHome.yaml"))
        r.until("and is done", 120, lambda: (r.api.get("/api/servers")[0].get("agent_state") or {}).get("state") == "ready")
    r.mgr_stop()
    # FourNine: the receiver, its files, and AdGuard Home serving DoT from them
    hx(f"mkdir -p {CERTS}; chmod 700 {CERTS}; cat > /usr/local/sbin/adguard-cert-deploy; chmod 755 /usr/local/sbin/adguard-cert-deploy", stdin=f"""#!/bin/sh
# stand-in for the FourNine receiver
set -e
for f in fullchain privkey; do install -m 600 /run/in-$f.pem {CERTS}/.$f.new; mv {CERTS}/.$f.new {CERTS}/$f.pem; done
systemctl kill --signal=HUP AdGuardHome
""")
    one = pair(75, -15)
    r.st(one=one)
    fournine(*one[:2])
    y = root / "opt/AdGuardHome/AdGuardHome.yaml"
    hx("systemctl stop AdGuardHome")
    t = y.read_text()
    for k, v in (("server_name", f"'{r.SERVICE}'"), ("port_https", "0"), ("port_dns_over_tls", "853"), ("port_dns_over_quic", "0"), ("certificate_path", CERTS + "/fullchain.pem"), ("private_key_path", CERTS + "/privkey.pem")):
        t, n = re.subn(rf"(?m)^(\s+){k}:.*$", rf"\g<1>{k}: {v}", t, count=1)
        assert n == 1, k
    a, b = t.split("\ntls:", 1)
    b = re.sub(r"enabled: false", "enabled: true", b, count=1)
    a = re.sub(r"(?m)^(\s+)upstream_dns:\n(\s+- .*\n)+", rf"\g<1>upstream_dns:\n\g<1>  - {r.UPSTREAM}\n", a)
    a = re.sub(r"(?m)^(\s+)bootstrap_dns:\n(\s+- .*\n)+", rf"\g<1>bootstrap_dns:\n\g<1>  - {r.UPSTREAM}\n", a)
    # what an operator has set himself and the new manager knows nothing of
    b, n = re.subn(r"(?m)^(\s+)rewrites: \[\]$", r"\g<1>rewrites:\n\g<1>  - domain: own.lab\n\g<1>    answer: 192.0.2.7\n\g<1>    enabled: true", b, count=1)
    a, m = re.subn(r"(?m)^user_rules: \[\]$", "user_rules:\n  - '||blocked.by.operator^'", a + "\ntls:" + b, count=1)
    ck(n == m == 1, "the host has a rewrite and a rule of its own", (n, m))
    y.write_text(a)
    hx("systemctl start AdGuardHome")
    time.sleep(5 * r.SLOW)
    dot("before anything: DoT from FourNine's files", one[2])


def new_manager():
    d = r.W / "old"
    d.mkdir()
    for n in ("data", "keys.json"):
        (r.W / n).rename(d / n)
    r.mgr_start()
    s = r.api.post("/api/certificates/sources", {"name": "npmplus", "ip_allow": [f"{r.V4}.0/24"], "name_allow": r.NAMES, "trust_anchors_pem": (r.LAB / "public-root.pem").read_text()})
    r.st(src=s["id"], srctok=r.S.add("import token", s["token"]))
    imp(*r.st()["one"][:2])
    for n in ("dnshost.py",):
        r.hx(H, f"cat > /root/{n}", stdin=(HERE / n).read_text())
    r.hx(H, "cat > /root/ca.pem", stdin=(r.LAB / "web-ca.pem").read_text())
    shutil.copy(Path(os.environ["AA_AGENT_DIR"]) / "adguard-admin-agent-linux-amd64", r.LAB / "m" / H / "root/agent-r64")


def main():
    if r.MGR_NAME not in Path("/etc/hosts").read_text():                     # this throw-away machine stands in for the container
        with open("/etc/hosts", "a") as f:
            f.write(f"{r.V4}.1 {r.MGR_NAME}\n")
    old_world()
    new_manager()
    one = r.st()["one"]
    f0 = facts()
    out = host(f"look {one[2]}")
    ck(facts() == f0 and "WEB PORT for the manager: 80" in out, "`look` changed nothing, and read the port")
    host("look " + "0" * 64, expect=1)
    host("enrol /root/agent-r64 /root/ca.pem", stdin="x\n", expect=1)
    host("save")
    host("save", expect=1)
    token = mgr("token").strip().splitlines()[-1]
    host("enrol /root/agent-r64 /root/ca.pem", stdin="wrong-token\n", expect=1)
    host("enrol /root/agent-r64 /root/ca.pem", stdin=token + "\n")
    ck(facts() == f0, "up to here the running agent, AdGuard Home, FourNine and the virtual address are as they were")
    mgr("record 80")
    host("switch")
    r.until("the TEST manager sees the host", 200, lambda: r.api.get("/api/servers")[0]["status"] == "online" and (r.api.get("/api/servers")[0].get("agent_state") or {}).get("state") == "ready")
    time.sleep(40 * r.SLOW)                                                  # two routine runs
    f1 = facts()
    keep = lambda t: [x for x in t.splitlines() if "/etc/adguard-admin-agent" not in x and "bin/adguard-admin-agent" not in x]   # noqa: E731
    ck(keep(f1) == keep(f0), "after two routine runs: AdGuard Home not restarted, its file, FourNine and the virtual address as before", f1)
    # an early change of mind: back at once, then once more from the start
    host("back")
    ck(facts() == f0, "`back` right after `switch`: everything as before, AdGuard Home not even restarted", facts())
    mgr("forget")
    r.hx(H, "rm -r /root/aa-stage2")
    host("save")
    host("enrol /root/agent-r64 /root/ca.pem", stdin=mgr("token").strip().splitlines()[-1] + "\n")
    mgr("record 80")
    host("switch")
    r.until("the TEST manager sees the host again", 200, lambda: r.api.get("/api/servers")[0]["status"] == "online" and (r.api.get("/api/servers")[0].get("agent_state") or {}).get("state") == "ready")
    mgr("status")
    dot("after the switch: still FourNine's files", one[2])
    mgr("authorise")
    ck(keep(facts()) == keep(f0), "the authorisation changed nothing on the host", facts())
    mgr("deliver")
    ck(keep(facts()) == keep(f0), "the delivery changed no service, no setting and no FourNine file", facts())
    ck("not the agent's store" in host("show"), "`show`: AdGuard Home still reads FourNine's files")
    mgr(f"cutover {r.SERVICE}")
    s = host("show")
    ck("the agent's store: cut over" in s and "unchanged since `save`: fullchain.pem, privkey.pem, adguard-cert-deploy" in s, "`show`: cut over, FourNine's files unchanged", s)
    dot("after the cut-over: the agent's store", one[2])
    a = r.plain(IP4, "own.lab")["answers"]
    ck(a == ["192.0.2.7"] and "blocked.by.operator" in r.hx(H, "cat /opt/AdGuardHome/AdGuardHome.yaml"), "the operator's own rewrite and rule are still there", a)
    # a renewal that arrives through FourNine first
    two = pair(80)
    fournine(*two[:2])
    r.until("the agent takes FourNine's renewal", 200, lambda: r.served(H, "ipv4")["leaf"] == two[2])
    dot("a renewal through FourNine, before the manager has it", two[2])
    imp(*two[:2])
    mgr("deliver")
    ck("dot ipv4: served" in mgr("status"), "the manager's own delivery of the same renewal is proved")
    # and one through the manager first: FourNine is late
    three = pair(85)
    imp(*three[:2])
    mgr("deliver")
    dot("a renewal through the manager, FourNine still has the older one", three[2])
    time.sleep(70 * r.SLOW)
    dot("and the older files of FourNine do not take it back", three[2])
    fournine(*three[:2])
    # the way back
    mgr("stop")
    dot("after `stop`: clients notice nothing", three[2])
    r.hx(H, "systemctl stop AdGuardHome; sed -i 's/^\\( *\\)blocked_response_ttl: .*/\\1blocked_response_ttl: 33/' /opt/AdGuardHome/AdGuardHome.yaml; systemctl start AdGuardHome; sleep 3")
    ck("blocked_response_ttl: 33" in host("back", expect=1), "`back` names a setting that was changed during the test, and stops")
    s = host("back --anyway")
    ck(facts().splitlines()[1:] == f0.splitlines()[1:], "after `back`: agent, identity, AdGuard Home's file, FourNine and the virtual address are byte for byte as before", facts() + "\n--- before\n" + f0)
    dot("after `back`: FourNine's files again", three[2])
    r.hx(H, "sleep 45; systemctl is-active adguard-admin-agent")
    ck(facts().splitlines()[1:] == f0.splitlines()[1:], "and it stays that way")
    left = r.hx(H, "ls -d /etc/adguard-admin-agent.stage2* /var/lib/adguard-admin-agent.stage2* /var/lib/adguard-admin-agent/before-stage2 /opt/AdGuardHome/*stage2* /opt/AdGuardHome/*.pre-doh-policy /usr/local/bin/*.stage2 2>/dev/null; true")
    ck(left == "", "nothing of the test is left but /root/aa-stage2", left)
    mgr("forget")
    logs = r.hx(H, "journalctl --no-pager -o export") + r.mgr_log().decode(errors="replace")
    ck(not r.S.find("logs", logs), "no key, token or password in the host's journal or the manager's log", r.S.find("logs", logs))
    print(f"checks: {len(rows)}, failed: {rows.count(False)}, IPv6: {r.IPV6}")
    print("RESULT:", "PASSED" if all(rows) else "FAILED")
    return not all(rows)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except BaseException as e:
        if not isinstance(e, SystemExit):
            print("BROKEN:", r.S.redact(f"{type(e).__name__}: {e}")[:1500])
            r.diagnose()
        raise
