#!/usr/bin/env python3
"""Read-only: can TEST-DNS's agent-managed AdGuard Home move to another manager WITHOUT a single change?

Run as root on TEST-DNS. Changes nothing, prints no password, no hash and no private key.

  dns-migration-precheck.py --dev-expose-web yes|no --dev-web-port <port> [--dev-dns-port 53] [--zone-mode ipvs|plain]

What it compares (all from the agent's source, see docs/design/encrypted-dns-phase4b-live-test-procedure.md 3.4):
  * what the agent has persisted from its current manager (state/desired/*.json, state/status/*.json)
  * what AdGuardHome.yaml says right now (http.address, dns.bind_hosts, dns.port, users, tls)
  * what the NEW manager will send, derived exactly like backend/app/hosts.py adguard_spec():
      web_bind = 0.0.0.0 if expose_web_ui else 127.0.0.1        web_port = Server.web_port
      IPVS zone:  dns_bind ["0.0.0.0"], dns_port 53             plain zone: ["0.0.0.0"], Server.dns_port
The agent rewrites AdGuardHome.yaml and RESTARTS AdGuard Home only when http.address, dns.port or dns.bind_hosts
differ from that spec. Exit 0 = nothing would change; 1 = something would change (do not migrate as is); 2 = cannot tell.
"""
import argparse, json, os, re, sys

def load_yaml(path):
    raw = open(path, encoding="utf-8").read()
    if not os.environ.get("AA_NO_YAML"):
        try:
            import yaml  # type: ignore
            return yaml.safe_load(raw) or {}
        except ImportError:
            pass
    # Fallback: AdGuard writes two-space-indented block YAML; read only the keys we need.
    doc, top, sub = {}, None, None
    for line in raw.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        ind = len(line) - len(line.lstrip(" "))
        s = line.strip()
        if ind == 0 and s.endswith(":"):
            top, sub = s[:-1], None; doc[top] = {}; continue
        if ind == 2 and top and not s.startswith("- "):
            k, _, v = s.partition(":"); v = v.strip(); sub = k
            if top == "users": pass
            doc[top][k] = v.strip("'\"") if v else []; continue
        if top and sub and s.startswith("- ") and isinstance(doc[top].get(sub), list):
            doc[top][sub].append(s[2:].strip().strip("'\""))
        elif top == "users" and s.startswith("- name:"):
            doc.setdefault("_users", []).append(s.split(":", 1)[1].strip())
    if "_users" in doc:
        doc["users"] = [{"name": n} for n in doc.pop("_users")]
    return doc

def rd(path):
    try:
        return json.load(open(path))
    except Exception:
        return None

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--yaml", default="/opt/AdGuardHome/AdGuardHome.yaml")
    ap.add_argument("--state", default="/var/lib/adguard-admin-agent")
    ap.add_argument("--config", default="/etc/adguard-admin-agent")
    ap.add_argument("--dev-expose-web", choices=["yes", "no"], required=True, help="the 'expose web UI' value the new manager will have")
    ap.add_argument("--dev-web-port", type=int, required=True, help="the web port the new Server will carry; the provisioning token defaults to 3000, TEST-DNS uses 80")
    ap.add_argument("--dev-dns-port", type=int, default=53)
    ap.add_argument("--zone-mode", choices=["ipvs", "plain"], default="ipvs")
    a = ap.parse_args()

    problems, notes = [], []
    y = load_yaml(a.yaml)
    http_addr = (y.get("http") or {}).get("address", "")
    dns = y.get("dns") or {}
    bind_hosts = dns.get("bind_hosts") or []
    dns_port = int(dns.get("port") or 0)
    users = [u.get("name") for u in (y.get("users") or []) if isinstance(u, dict)]
    tls = y.get("tls") or {}

    want_web = ("0.0.0.0" if a.dev_expose_web == "yes" else "127.0.0.1") + ":" + str(a.dev_web_port)
    want_hosts = ["0.0.0.0"]
    want_port = 53 if a.zone_mode == "ipvs" else a.dev_dns_port

    print("AdGuardHome.yaml now      : http.address=%r  dns.bind_hosts=%r  dns.port=%r  users=%r" % (http_addr, bind_hosts, dns_port, users))
    print("new manager would send    : http.address=%r  dns.bind_hosts=%r  dns.port=%r  (zone %s, expose web UI %s)" % (want_web, want_hosts, want_port, a.zone_mode, a.dev_expose_web))
    if http_addr != want_web:
        problems.append("http.address differs (%r vs %r): the agent would move AdGuard's web UI and restart it. Fix by setting the new Server's 'expose web UI' and 'web port' to match; an address other than 0.0.0.0:<port> or 127.0.0.1:<port> cannot be expressed." % (http_addr, want_web))
    if sorted(bind_hosts) != sorted(want_hosts):
        problems.append("dns.bind_hosts differs (%r vs %r): the agent would rewrite it and restart AdGuard (DoT/DoQ/plain DNS share these binds). The manager cannot express specific bind addresses." % (bind_hosts, want_hosts))
    if dns_port != want_port:
        problems.append("dns.port differs (%r vs %r)" % (dns_port, want_port))

    d_ag = rd(os.path.join(a.state, "desired", "adguard.json"))
    if d_ag is None:
        problems.append("no persisted adguard spec: this agent was never given one (or the state dir is not %s)" % a.state)
    else:
        im = d_ag.get("install_method")
        print("persisted adguard spec    : install_method=%r network=%r web=%s:%s dns=%r:%r admin_username=%r password=%s hash=%s" % (
            im, d_ag.get("network"), d_ag.get("web_bind"), d_ag.get("web_port"), d_ag.get("dns_bind"), d_ag.get("dns_port"),
            d_ag.get("admin_username"), "present" if d_ag.get("admin_password") else "ABSENT", "present" if d_ag.get("admin_password_hash") else "absent"))
        if im != "bare_metal":
            problems.append("install_method is %r; the new token must say the same, or the agent would start a second AdGuard (docker) on port 53 / 3000" % im)
        if im == "bare_metal" and not os.path.exists(os.path.join(os.path.dirname(a.yaml), "AdGuardHome")):
            problems.append("bare-metal spec but no AdGuardHome binary next to the yaml: the agent would run AdGuard's installer")
        if d_ag.get("admin_username") not in users:
            problems.append("persisted admin_username %r is not a user in AdGuardHome.yaml %r: login would be rejected" % (d_ag.get("admin_username"), users))
        if d_ag.get("admin_username") != "admin":
            notes.append("the provisioning token hard-codes username 'admin'; edit the new Server's username to %r BEFORE the agent starts" % d_ag.get("admin_username"))
        if not d_ag.get("admin_password"):
            problems.append("no plaintext admin password persisted: you must supply the real one in the new token")
        for k, want in (("web_bind", want_web.rsplit(":", 1)[0]), ("web_port", a.dev_web_port), ("dns_port", want_port)):
            if d_ag.get(k) != want:
                notes.append("persisted %s=%r will be replaced by %r on the first push (harmless only if the yaml already has it)" % (k, d_ag.get(k), want))
    d_vip = rd(os.path.join(a.state, "desired", "ipvs_backend.json"))
    print("persisted ipvs_backend    : %s" % (json.dumps({k: d_vip.get(k) for k in ("enabled", "vip", "vip6")}) if d_vip else "none"))
    if d_vip is None:
        notes.append("no ipvs_backend spec: this host does not hold a loopback VIP through the agent today")
    for f in sorted(os.listdir(os.path.join(a.state, "status"))) if os.path.isdir(os.path.join(a.state, "status")) else []:
        s = rd(os.path.join(a.state, "status", f)) or {}
        print("status %-18s: state=%r applied_hash=%s" % (f, s.get("state"), (s.get("applied_hash") or "")[:12]))
    cfg = rd(os.path.join(a.config, "agent.json")) or {}
    print("agent.json                : name=%r listen=%r address=%r agent_id=%r control_plane_url=%r" % (cfg.get("name"), cfg.get("listen"), cfg.get("address"), cfg.get("agent_id"), cfg.get("control_plane_url")))
    notes.append("enrol the new identity with --listen %r --address %r so firewall rules and the SAN stay the same" % (cfg.get("listen"), cfg.get("address")))

    print("tls (never written by the agent or by the manager's sync): enabled=%r server_name=%r port_https=%r port_dns_over_tls=%r port_dns_over_quic=%r" % (
        tls.get("enabled"), tls.get("server_name"), tls.get("port_https"), tls.get("port_dns_over_tls"), tls.get("port_dns_over_quic")))
    for k in ("certificate_path", "private_key_path"):
        p = tls.get(k)
        print("  %s = %r %s" % (k, p, "(exists)" if p and os.path.exists(p) else "(MISSING)" if p else ""))

    for n in notes: print("note: " + n)
    if problems:
        print("\nRESULT: CHANGES WOULD OCCUR - do not migrate until each of these is resolved:")
        for p in problems: print("  - " + p)
        return 1
    print("\nRESULT: NO CHANGE EXPECTED to AdGuardHome.yaml or to the AdGuard service from the new manager's first push.")
    return 0

if __name__ == "__main__":
    sys.exit(main())
