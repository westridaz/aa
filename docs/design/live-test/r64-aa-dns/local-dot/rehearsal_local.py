"""The local DoT test rehearsed in the lab of ../../r64-final with the operator's own two files. First AA-DNS is brought to where it is today
(certificate imported and delivered, managed Unbound as the plain upstream, client DoT), with the tools of the fresh deployment."""
import os
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import rehearsal as R  # noqa: E402

r, H, ck, aa, on = R.r, R.H, R.ck, R.aa, R.on
R.NEWPORT = r.PORT                                   # one manager is enough here


def ld(cmd, expect=0):
    env = {**{k: v for k, v in os.environ.items() if "proxy" not in k.lower()}, "AA_LIB": str(HERE.parent), "AA_BASE": f"https://{r.MGR_NAME}:{r.PORT}", "AA_CA": str(r.LAB / "web-ca.pem"),
           "AA_ENV": str(r.W / "secrets.env"), "AA_SLOW": str(r.SLOW)}
    p = subprocess.run([sys.executable, "-", *cmd.split()], capture_output=True, text=True, env=env, stdin=open(HERE / "localdot.py"))
    R.show(p)
    ck((p.returncode == 0) == (expect == 0), f"localdot.py {cmd.split()[0]}" + ("" if expect == 0 else " refuses"), p.stdout + p.stderr)
    return p.stdout + p.stderr


def lc(cmd, when, expect=0):
    out = on(H, f"AA_OK={r.MARK} AA_FRESH={r.MARK} python3 /root/localcheck.py {cmd}", f"localcheck.py {cmd.split()[0]}, {when}", expect=expect)
    if not expect:
        ck("ALL PASS" in out, "all of it")
    return out


def last(out): return out.strip().splitlines()[-1]


def today():
    if r.MGR_NAME not in Path("/etc/hosts").read_text():
        with open("/etc/hosts", "a") as f:
            f.write(f"{r.V4}.1 {r.MGR_NAME}\n")
    r.prepare()
    r.importer()
    r.lab("start", H)
    r.hx(H, f"echo '{r.V4}.1 {r.MGR_NAME}' >> /etc/hosts")
    subprocess.run(["cp", os.environ.get("AA_AGH_TAR", "/tmp/aghbin/v1.0.2/agh.tar.gz"), str(r.LAB / "m" / H / "root/agh.tar.gz")], check=True)
    R.put(H, "aghome.sh")
    r.hx(H, "cat > /root/localcheck.py", stdin=(HERE / "localcheck.py").read_text())
    on(H, "bash /root/aghome.sh install /root/agh.tar.gz", "aghome.sh install")
    r.st(agh=r.S.add("AdGuard Home password", "Agh-" + r.secrets.token_urlsafe(15)))
    r.st(**{"pw-" + H: r.st()["agh"]})
    tok = r.S.add("enrolment token", last(aa("token", hide=True)))
    on(H, f"curl -fsS https://{r.MGR_NAME}:{r.PORT}/api/provision/{tok}/install.sh | bash", "enrolment")
    aa("ready")
    r.agh(H, "dns_config", {"upstream_dns": [r.UPSTREAM], "bootstrap_dns": [r.UPSTREAM], "fallback_dns": []})
    on(H, "bash /root/aghome.sh no-https", "aghome.sh no-https")
    aa("ready")
    aa("unbound-install " + last(aa("unbound-plan")))
    aa("upstream-apply " + last(aa("upstream-plan")))
    aa("authorise 7")
    aa("deliver")
    aa(f"dot {r.SERVICE}")


def main():
    today()
    fp = r.st()["fp1"]
    n = len(R.rows)
    print("======== AA-DNS is as it is today; from here the test itself", flush=True)
    s = ld("status")
    name = s.split(", name ")[1].split(";")[0]
    ck(name.endswith(".unbound.fournine.ltd"), "a name of its own in the namespace", name)
    lc("plain", "before")
    R.dot("before", fp)
    ld("to-dot", expect=1)
    ld("trust-plan", expect=1)
    pid = r.hx(H, "systemctl show -p MainPID --value AdGuardHome")
    ld("listen")
    ck(r.hx(H, "systemctl show -p MainPID --value AdGuardHome") == pid, "AdGuard Home was not restarted by it")
    lc("plain", "with the listener on")
    out = ld("trust-plan")
    ld("trust-apply " + "0" * 64, expect=1)
    ck(r.hx(H, "systemctl show -p MainPID --value AdGuardHome") == pid, "nor by the plan or a wrong hash")
    ld("trust-apply " + last(out))
    ck(r.hx(H, "systemctl show -p MainPID --value AdGuardHome") != pid, "now it was, once")
    R.dot("after the restart for the trust", fp)
    out = ld("to-dot", expect=1)                     # the name is not in /etc/hosts yet
    ck("AdGuard Home asks: 127.0.0.1:5335" in out, "without the line in /etc/hosts it goes back to plain by itself", out)
    lc("plain", "after that refusal")
    on(H, f"echo '127.0.0.1 {name}' >> /etc/hosts" + (f"; echo '::1 {name}' >> /etc/hosts" if r.IPV6 else ""), "the operator's lines in /etc/hosts")
    ld("to-dot")
    lc(f"dot {name}", "AdGuard Home asks Unbound over DoT")
    R.dot("with the local DoT link", fp)
    ld("listen-off", expect=1)
    ld("untrust-plan", expect=1)
    r.lab("stop", H)
    r.lab("start", H)
    r.until("AdGuard Home is back", 120, lambda: r.hx(H, "ss -H -lnt 'sport = :853'") != "")
    time.sleep(20 * r.SLOW)
    lc(f"dot {name}", "after a restart of AA-DNS")
    R.dot("after a restart of AA-DNS", fp)
    r.mgr_stop()
    lc(f"dot {name}", "with the manager stopped")
    r.mgr_start()
    # ---- what an ended authorisation does while AdGuard Home depends on the link
    r.api.call("DELETE", "/api/encrypted-dns/authorization/dot")
    r.until("the agent took the listener away", 300, lambda: r.hx(H, "ss -H -lnt 'sport = :8535'") == "")
    out = lc(f"dot {name}", "after the authorisation ended", expect=1)
    ck("FAIL  DNSSEC through AdGuard Home" in out, "an ended authorisation leaves AdGuard Home without an upstream: it must go back to plain before")
    ld("to-plain")
    lc("plain", "the way back works even then")
    r.until("the host has settled", 200, lambda: r.api.get("/api/servers")[0]["status"] == "online")
    aa("authorise 7")
    r.until("the listener is back", 300, lambda: r.hx(H, "ss -H -lnt 'sport = :8535'") != "")
    ld("to-dot")
    lc(f"dot {name}", "and forth again")
    # ---- by hand on the host, without the manager, and back to what it was
    hand = "systemctl stop AdGuardHome; sed -i 's#%s#%s#' /opt/AdGuardHome/AdGuardHome.yaml; systemctl start AdGuardHome; sleep 5"
    on(H, hand % (f"tls://{name}:8535", "127.0.0.1:5335"), "the commands for by hand")
    lc("plain", "after the commands for by hand")
    on(H, hand % ("127.0.0.1:5335", f"tls://{name}:8535"), "and undone")
    # ---- the normal way back
    ld("to-plain")
    lc("plain", "the way back")
    R.dot("after the way back", fp)
    ld("untrust-apply " + last(ld("untrust-plan")))
    ld("listen-off")
    r.hx(H, f"grep -v ' {name}$' /etc/hosts > /tmp/h; cat /tmp/h > /etc/hosts")
    lc(f"off {name}", "everything taken off")
    R.dot("at the end", fp)
    ld("status")
    rows = R.rows[n:]
    print(f"\n{sum(rows)} passed, {len(rows) - sum(rows)} FAILED (and {n} steps before it to get there, {n - sum(R.rows[:n])} failed); IPv6 {'yes' if r.IPV6 else 'NOT TESTED (no IPv6 in this kernel)'}")
    sys.exit(0 if all(R.rows) else 1)


if __name__ == "__main__":
    main()
