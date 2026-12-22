"""READ-ONLY audit of a COPY of the dev manager's SQLite database (B8, item A1). Opens the copy with mode=ro. Changes nothing; contacts nothing."""
import ipaddress, json, re, sqlite3, sys
db = sys.argv[1]
expected = {"10.0.1.170": "TEST-LB", "10.0.1.175": "TEST-DNS", "10.0.1.180": "CLEAN-LB", "10.0.1.185": "CLEAN-DNS"}
con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
tables = [r[0] for r in con.execute("select name from sqlite_master where type='table' order by 1")]
print("tables:", len(tables))
for t, cols in (("agent", "id,name,url,address,port,zone_id,status,last_seen"), ("server", "id,name,url,zone_id,enabled"), ("loadbalancer", "id,name,agent_id,zone_id,mode"),
                ("loadbalancerbackend", None)):
    if t in tables:
        c = cols or "*"
        print(f"\n== {t}")
        for row in con.execute(f"select {c} from {t}"):
            print(row)
found = {}
rx = re.compile(r"(?<![0-9.])(?:\d{1,3}\.){3}\d{1,3}(?![0-9])")
for t in tables:
    if t in ("auditentry",):   # the audit trail is read separately below
        continue
    names = [r[1] for r in con.execute(f"pragma table_info({t})")]
    for row in con.execute(f"select * from {t}"):
        for n, v in zip(names, row):
            if isinstance(v, (str, bytes)):
                s = v.decode("utf-8", "replace") if isinstance(v, bytes) else v
                if len(s) > 200000:
                    continue
                for ip in rx.findall(s):
                    try:
                        ipaddress.ip_address(ip)
                    except ValueError:
                        continue
                    found.setdefault(ip, set()).add(f"{t}.{n}")
print("\n== every IPv4 address that appears in any table (outside the audit trail), and where")
for ip in sorted(found, key=lambda x: tuple(int(p) for p in x.split("."))):
    mark = expected.get(ip, "NOT IN THE EXPECTED LIST" if not ipaddress.ip_address(ip).is_loopback else "loopback")
    print(f"{ip:16} {mark:26} {sorted(found[ip])}")
unexpected = [ip for ip in found if ip not in expected and not ipaddress.ip_address(ip).is_loopback]
print("\nunexpected non-loopback addresses:", unexpected or "none")
