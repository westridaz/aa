#!/usr/bin/env python3
"""R6.4 stage 2, on TEST-DNS: look, save, enrol, switch, show, back. Standard library only; run with sudo. Prints no password, token or key.

  dnshost.py look [EXPECTED_SHA256]   reads only: may this host be used, and what would change                READY or NOT READY
  dnshost.py save                     copies what is changed later to /root/aa-stage2 (root only); changes nothing else
  dnshost.py enrol AGENT CA.pem       a second identity for the TEST manager in a directory of its own; the token on standard input
  dnshost.py switch                   the agent works for the TEST manager from now on; AdGuard Home is not restarted
  dnshost.py show                     who is served from where, right now; reads only
  dnshost.py back                     everything as it was before `switch`, whatever happened in between
"""
import hashlib
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import time
from pathlib import Path

E = os.environ.get
OWN4, OWN6 = E("S2_V4", "10.0.1.175"), E("S2_V6", "2a02:a469:614a:1001::175")
URL = E("S2_URL", "https://10.0.10.30:8084")
CONF, STATE, BIN = Path("/etc/adguard-admin-agent"), Path("/var/lib/adguard-admin-agent"), Path("/usr/local/bin/adguard-admin-agent")
AGH = Path("/opt/AdGuardHome")
YAML = AGH / "AdGuardHome.yaml"
RECV = [Path("/etc/adguardhome/certs/fullchain.pem"), Path("/etc/adguardhome/certs/privkey.pem")]
SCRIPT = Path("/usr/local/sbin/adguard-cert-deploy")
SAVE, NEW = Path("/root/aa-stage2"), Path("/etc/adguard-admin-agent.stage2")
ASIDE = ("desired", "status", "activation.json", "cert-delivery.json", "upgrade.json")
STORE = str(STATE / "certs/live/fullchain.pem")
bad = []


def ok(t): print("ok    " + t)
def note(t): print("note  " + t)


def stop(t):
    bad.append(t)
    print("STOP  " + t)


def die(t):
    sys.exit("STOP: " + t)


def sh(*a, check=True, **k):
    r = subprocess.run(a, capture_output=True, text=True, **k)
    if check and r.returncode:
        die(f"{' '.join(a[:3])}: {(r.stderr or r.stdout).strip()[-400:]}")
    return r.stdout.strip()


def sha(p): return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def leaf(p):
    pem = Path(p).read_text()
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem[pem.index("-----BEGIN C"):pem.index("-----END CERTIFICATE-----") + 25])).hexdigest()


def section(text, name):
    """The lines of one top-level section of AdGuardHome.yaml, and the text without it."""
    out, rest, inside = [], [], False
    for line in text.splitlines():
        if re.match(r"\S", line) and not (inside and line.startswith("- ")):
            inside = line.split(":")[0] == name
        (out if inside else rest).append(line)
    return out, rest


def yget(sec, key):
    """A value (or a list) one level below a section; enough for the keys used here."""
    text, _ = section(YAML.read_text(), sec)
    ind = next((len(x) - len(x.lstrip()) for x in text[1:] if x.strip()), 0)
    for i, x in enumerate(text):
        if re.match(r" {%d}%s:" % (ind, re.escape(key)), x):
            v = x.split(":", 1)[1].strip().strip("\"'")
            if v and v != "[]":
                return v
            lst = []
            for y in text[i + 1:]:
                if y.strip().startswith("- ") and len(y) - len(y.lstrip()) >= ind:
                    lst.append(y.strip()[2:].strip().strip("\"'"))
                else:
                    break
            return lst or ""
    return ""


def tls():
    return {k: yget("tls", k) for k in ("enabled", "server_name", "port_https", "port_dns_over_tls", "port_dns_over_quic", "certificate_path", "private_key_path", "certificate_chain", "private_key")}


def rd(p):
    try:
        return json.loads(Path(p).read_text())
    except (OSError, ValueError):
        return {}


def served(address, name, port=853):
    """The leaf a strict client gets, or the reason it gets none."""
    try:
        ctx = ssl.create_default_context(cafile=E("S2_ROOTS"))
        with socket.create_connection((address, port), 8) as raw, ctx.wrap_socket(raw, server_hostname=name) as s:
            return hashlib.sha256(s.getpeercert(binary_form=True)).hexdigest()
    except (OSError, ValueError) as e:
        return "no: " + str(e)[:120]


def pids():
    return {u: sh("systemctl", "show", "-p", "MainPID", "--value", u, check=False) for u in ("AdGuardHome", "unbound")}


def roles():
    return {p.stem: rd(p) for p in sorted((STATE / "desired").glob("*.json"))}


def look(expected=None):
    v = sh("systemctl", "is-active", "AdGuardHome", check=False)
    ok("AdGuard Home runs") if v == "active" else stop("AdGuard Home is not running as the service AdGuardHome")
    if not YAML.is_file():
        stop(f"{YAML} is missing: this is not a native installation")
        return
    addrs = sh("ip", "-o", "addr")
    for a in (OWN4, OWN6):
        if a:
            ok(f"this host has {a}") if f" {a}/" in addrs else stop(f"this host does not have {a}")
    cfg = rd(CONF / "agent.json")
    ok(f"agent {sh(str(BIN), 'version', check=False) or 'without a version'}, belongs to {cfg.get('control_plane_url')}") if cfg else stop("no enrolled agent")
    note(f"it listens on {cfg.get('listen')}; the new identity will use the same")
    up = [p.name for p in STATE.glob("*upgrade*")]
    if any(rd(STATE / n).get("phase") in ("prepared", "installed") for n in up):
        stop("an agent upgrade is not confirmed yet; the agent could put its old program back in the middle of the test")
    # AdGuard Home
    d = roles().get("adguard", {})
    web, binds, port = yget("http", "address"), yget("dns", "bind_hosts") or [], str(yget("dns", "port"))
    if d.get("install_method", "bare_metal") != "bare_metal":
        stop("the agent manages a container, not this native installation")
    host, _, wport = str(web).rpartition(":")
    (ok if host == "127.0.0.1" else stop)(f"web interface on {web}" + ("" if host == "127.0.0.1" else ": the agent refuses DoT unless it is on 127.0.0.1, and this test does not move it"))
    print(f"      WEB PORT for the manager: {wport}")
    if d.get("admin_username") and d["admin_username"] != "admin":
        stop(f"AdGuard Home's account is {d['admin_username']!r}; a new manager can only use the name 'admin'")
    want = expected_binds()
    (ok if sorted(binds) == sorted(want) and port == "53" else stop)(f"plain DNS on {', '.join(binds)} port {port}" + ("" if sorted(binds) == sorted(want) else f"; the new manager would change it to {', '.join(want)} and restart AdGuard Home"))
    t = tls()
    if str(t["port_https"]) not in ("", "0"):
        stop(f"AdGuard Home has HTTPS/DoH itself on port {t['port_https']}: the agent refuses to touch such a file")
    if t["certificate_chain"] or t["private_key"]:
        stop("a certificate or key is written into AdGuardHome.yaml itself")
    print(f"      DoT now: enabled {t['enabled'] or 'false'}, name {t['server_name'] or '-'}, port {t['port_dns_over_tls'] or '-'}, files {t['certificate_path'] or '-'}")
    if str(t["enabled"]) == "true" and str(t["port_dns_over_quic"]) not in ("", "0"):
        stop(f"DoQ is on (port {t['port_dns_over_quic']}): the cut-over would switch it off for the time of the test. Say so to the operator; --doq-off accepts it") if "--doq-off" not in sys.argv else note("DoQ will be off during the test (accepted)")
    # what the old manager left
    on = [n for n, s in roles().items() if s.get("enabled", True) and n not in ("adguard", "activation")]
    note("settings of the old manager: " + (", ".join(on) or "only AdGuard Home") + ". They are set aside, not carried out and not undone")
    if "admin_access" in on or "admin-access" in on:
        note("the management pages served by the agent itself are off during the test")
    if sh("systemctl", "is-active", "adguard-admin-doh-gateway", check=False) == "active":
        note("a DoH gateway runs; it keeps running with the certificate it has loaded and gets no new one during the test")
    lo = [x for x in re.findall(r" lo\s+inet6? (\S+)", addrs) if not x.startswith(("127.", "::1/"))]
    note("virtual addresses on lo: " + (", ".join(lo) or "none") + ". They stay; after a REBOOT during the test they are missing until `back`") if lo else None
    # FourNine
    for p in RECV:
        if not p.is_file():
            stop(f"{p} is missing: the FourNine receiver has not written here")
            return
    m = RECV[1].stat()
    (ok if m.st_uid == 0 and not m.st_mode & 0o077 else note)(f"FourNine's key file is {oct(m.st_mode & 0o777)} uid {m.st_uid}" + ("" if m.st_uid == 0 and not m.st_mode & 0o077 else ": the agent will not read it as a second source"))
    f = leaf(RECV[0])
    print(f"      FourNine's certificate here: {f}, until {sh('openssl', 'x509', '-in', str(RECV[0]), '-noout', '-enddate').split('=')[1]}")
    if expected:
        (ok if f == expected else stop)("it is the certificate of the TEST manager" if f == expected else "it is NOT the certificate of the TEST manager: one of the two is older. Wait for the next FourNine run and look again")
    if SCRIPT.is_file():
        print("      what the receiver does to services (lines of its script; compare with the runbook):")
        for i, x in enumerate(SCRIPT.read_text(errors="replace").splitlines(), 1):
            if re.search(r"systemctl|reload|restart|SIGHUP|kill |s_client|AdGuardHome.yaml|:853", x) and not x.strip().startswith("#"):
                print(f"        {i}: {x.strip()[:150]}")
    else:
        note(f"{SCRIPT} is not there; how does FourNine deliver here?")
    h, p = re.match(r"https://\[?([^/\]]+?)\]?:(\d+)$", URL).groups()
    try:
        socket.create_connection((h, int(p)), 5).close()
        ok(f"{h} port {p} answers")
    except OSError as e:
        stop(f"{h} port {p} cannot be reached: {e}")
    if SAVE.exists():
        note(f"{SAVE} exists: `save` was run before")
    print("READY" if not bad else "NOT READY: nothing was changed; stop here")
    sys.exit(1 if bad else 0)


def expected_binds():
    """What the agent would use for a wildcard: the wildcard, or the host's own addresses when the resolver stub is on port 53."""
    foreign = [x for x in sh("ss", "-H", "-lntup", "sport = :53").splitlines() if "AdGuardHome" not in x]
    if not [x for x in foreign if re.search(r"\s127\.0\.0\.5[34](%lo)?:53\s", x)]:
        return ["0.0.0.0"]
    v4, v6 = [], []
    for line in sh("ip", "-o", "addr").splitlines():
        name, fam, a = line.split()[1:4]
        a = a.split("/")[0]
        if re.match(r"docker|br-|veth|virbr|cni|podman", name) or a.startswith(("fe80", "127.", "::1")) or re.search(r"temporary|deprecated|tentative", line):
            continue
        (v4 if fam == "inet" else v6).append(a)
    return sorted(v4) + ["127.0.0.1"] + sorted(v6) + (["::1"] if os.path.exists("/proc/net/if_inet6") else [])


def save():
    if SAVE.exists():
        die(f"{SAVE} exists already; nothing was changed")
    if "aa-npmplus-test" in str(rd(CONF / "agent.json")) or rd(CONF / "agent.json").get("control_plane_url") == URL:
        die("the agent already belongs to the TEST manager; this would save the wrong state")
    tmp = SAVE.with_suffix(".part")
    tmp.mkdir(mode=0o700)
    for src, name in ((CONF, "conf"), (STATE, "state")):
        sh("cp", "-a", str(src), str(tmp / name))
    for src in (BIN, YAML):
        shutil.copy2(src, tmp / src.name)
    (tmp / "before.json").write_text(json.dumps({"receiver": {str(p): sha(p) for p in (*RECV, *([SCRIPT] if SCRIPT.is_file() else []))}, "yaml": sha(YAML), "pids": pids(), "tls": tls(), "at": time.ctime()}, indent=1))
    if sha(tmp / YAML.name) != sha(YAML) or sha(tmp / BIN.name) != sha(BIN):
        die("a copy differs from the original")
    tmp.rename(SAVE)
    ok(f"saved in {SAVE} (it holds keys and AdGuard Home's login: leave it there, for root only)")


def enrol(agent, ca):
    if not (SAVE / "before.json").is_file():
        die("run `save` first")
    if NEW.exists():
        die(f"{NEW} exists already; nothing was changed")
    agent, ca = Path(agent).resolve(), Path(ca).resolve()
    if E("S2_AGENT_SHA") and sha(agent) != E("S2_AGENT_SHA"):
        die("the agent program does not have the expected checksum")
    token = sys.stdin.readline().strip()
    listen = rd(CONF / "agent.json").get("listen") or "0.0.0.0:8443"
    scratch = Path("/run/aa-stage2-enrol")
    r = subprocess.run([str(agent), "enroll", "--config-dir", str(NEW), "--state-dir", str(scratch), "--url", URL, "--token", token, "--listen", listen, "--address", OWN4, "--name", E("S2_NAME", "test-dns")],
                       capture_output=True, text=True, env={"PATH": os.environ["PATH"], "SSL_CERT_FILE": str(ca)})      # exactly this CA; verification stays on
    if r.returncode:
        shutil.rmtree(NEW, ignore_errors=True)
        die((r.stderr + r.stdout).replace(token, "[token]").strip()[-400:])
    shutil.copy2(agent, SAVE / "agent-new")
    os.chmod(SAVE / "agent-new", 0o755)
    ok("a second identity is ready; the running agent, AdGuard Home and FourNine were not touched")


def switch():
    if not (NEW / "agent.crt").is_file() or not (SAVE / "agent-new").is_file():
        die("run `enrol` first")
    before = pids()
    sh("systemctl", "stop", "adguard-admin-agent")
    old = STATE / "before-stage2"
    old.mkdir(mode=0o700)
    for n in ASIDE:
        if (STATE / n).exists():
            (STATE / n).rename(old / n)
    shutil.rmtree(CONF)                                 # its copy is in SAVE
    NEW.rename(CONF)
    install(SAVE / "agent-new")
    sh("systemctl", "start", "adguard-admin-agent")
    time.sleep(3)
    (ok if sh("systemctl", "is-active", "adguard-admin-agent", check=False) == "active" else stop)("the agent runs for the TEST manager")
    (ok if pids() == before else stop)("AdGuard Home and Unbound were not restarted")
    sys.exit(1 if bad else 0)


def install(src):
    t = BIN.with_suffix(".stage2")
    shutil.copyfile(src, t)
    os.chmod(t, 0o755)
    os.replace(t, BIN)


def show():
    was, t = rd(SAVE / "before.json"), tls()
    print(f"agent works for:       {rd(CONF / 'agent.json').get('control_plane_url')}")
    print(f"AdGuard Home reads:    {t['certificate_path'] or '-'}" + ("   (the agent's store: cut over)" if t["certificate_path"] == STORE else "   (not the agent's store)"))
    print(f"  DoT port {t['port_dns_over_tls'] or '-'}, name {t['server_name'] or '-'}")
    s = leaf(STORE) if os.path.exists(STORE) else None
    r = rd(STATE / "cert-delivery.json").get("status", {})
    print(f"agent's store holds:   {s or 'nothing'}")
    print(f"  last delivery:       {r.get('phase', 'none')} {r.get('reason', '')} generation {r.get('generation', '-')}")
    print(f"FourNine's files hold: {leaf(RECV[0])}")
    if was:
        same = [p for p, h in was["receiver"].items() if sha(p) == h]
        print(f"  unchanged since `save`: {', '.join(Path(p).name for p in same) or 'none'}" + ("" if len(same) == len(was["receiver"]) else "   CHANGED: " + ", ".join(Path(p).name for p in was["receiver"] if p not in same)))
        print(f"AdGuardHome.yaml:      {'as saved' if sha(YAML) == was['yaml'] else 'changed since `save`'}")
    print(f"processes:             {pids()}" + (f"   at `save`: {was['pids']}" if was else ""))
    if t["server_name"] and str(t["enabled"]) == "true":
        for a in filter(None, (OWN4, OWN6)):
            print(f"served on {a}: {served(a, t['server_name'], int(t['port_dns_over_tls'] or 853))}")


def norm(lines):
    """Settings without layout: AdGuard Home and the agent indent differently."""
    return [re.sub(r"\s+", " ", x.strip()).replace('"', "'") for x in lines if x.strip()]


def back():
    was = rd(SAVE / "before.json")
    if not was:
        die(f"there is nothing saved in {SAVE}")
    a, b = norm(section((SAVE / YAML.name).read_text(), "tls")[1]), norm(section(YAML.read_text(), "tls")[1])
    if a != b and "--anyway" not in sys.argv:
        for x in [f"- {x}" for x in a if x not in b][:15] + [f"+ {x}" for x in b if x not in a][:15]:
            if not re.search("password|hash", x):
                print("      " + x[:120])
        die("AdGuard Home's settings changed outside the encryption part since `save` (above). Going back loses those changes; `back --anyway` accepts that. Nothing was changed")
    changed = sha(YAML) != was["yaml"]
    sh("systemctl", "stop", "adguard-admin-agent")
    if changed:
        sh("systemctl", "stop", "AdGuardHome")
    fresh = STATE.with_name(STATE.name + ".stage2-restore")
    shutil.rmtree(fresh, ignore_errors=True)
    sh("cp", "-a", str(SAVE / "state"), str(fresh))
    gone = STATE.with_name(STATE.name + ".stage2-test")
    shutil.rmtree(gone, ignore_errors=True)
    STATE.rename(gone)
    fresh.rename(STATE)
    shutil.rmtree(CONF)
    sh("cp", "-a", str(SAVE / "conf"), str(CONF))
    install(SAVE / BIN.name)
    if changed:
        st, t = YAML.stat(), YAML.with_suffix(".stage2")
        shutil.copyfile(SAVE / YAML.name, t)
        os.chown(t, st.st_uid, st.st_gid)
        os.chmod(t, 0o600)
        os.replace(t, YAML)
        sh("systemctl", "start", "AdGuardHome")
    sh("systemctl", "start", "adguard-admin-agent")
    shutil.rmtree(gone)                                 # it holds the certificate and key the TEST manager delivered
    shutil.rmtree(NEW, ignore_errors=True)
    for p in (YAML.with_name(YAML.name + ".pre-doh-policy"),):
        if p.exists() and p.stat().st_mtime > SAVE.stat().st_mtime:
            p.unlink()
    for _ in range(30):
        time.sleep(1)
        if sh("systemctl", "is-active", "AdGuardHome", check=False) == "active" and str(tls()["enabled"]) != "true":
            break
        n = tls()["server_name"]
        if n and not served(OWN4, n).startswith("no:"):
            break
    (ok if sh("systemctl", "is-active", "adguard-admin-agent", check=False) == "active" else stop)("the agent runs with its old identity, program and settings")
    (ok if tls() == was["tls"] else stop)("AdGuard Home's encryption settings are as saved")
    ok("AdGuard Home was " + ("restarted once" if changed else "not restarted"))
    note(f"{SAVE} is kept; delete it when everything is right: rm -r {SAVE}")
    show()
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    if os.geteuid() != 0:
        die("run it with sudo")
    cmd, arg = (sys.argv + [""])[1], [x for x in sys.argv[2:] if not x.startswith("--")]
    if cmd not in ("look", "save", "enrol", "switch", "show", "back"):
        sys.exit(__doc__)
    globals()[cmd](*arg)
