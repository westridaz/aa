#!/usr/bin/env python3
"""C5 live acceptance: start a REAL AdGuard Home (the pinned release fetched by .github/scripts/fetch_adguardhome.sh) under systemd, with a
throwaway configuration (owned by the run user, started as that user with only the capability to bind port 53): web 127.0.0.1:3000, DNS 127.0.0.1:53, two operator upstreams, no filter lists, query log on. Disposable hosts only.
  usage: agh-start.py <AdGuardHome binary> <workdir> <password>
"""
import json, os
import subprocess
import sys
import time
import urllib.request
import base64

import bcrypt

binary, work, password = sys.argv[1], sys.argv[2], sys.argv[3]
os.makedirs(os.path.join(work, "work"), exist_ok=True)
hashed = bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=5)).decode()
yaml = os.path.join(work, "AdGuardHome.yaml")
open(yaml, "w").write(f"""http:
  address: 127.0.0.1:3000
users:
  - name: admin
    password: {hashed}
dns:
  bind_hosts:
    - 127.0.0.1
  port: 53
  upstream_dns:
    - 9.9.9.9
  bootstrap_dns:
    - 9.9.9.9
  ratelimit: 0
  upstream_mode: load_balance
filtering:
  enabled: false
filters: []
querylog:
  enabled: true
  file_enabled: false
  interval: 1h
  size_memory: 200
statistics:
  enabled: false
schema_version: 34
""")
os.chmod(yaml, 0o600)
subprocess.run(["sudo", "systemd-run", f"--uid={os.getuid()}", "--unit=c5-agh", "--collect", "--property=Restart=no", "--property=AmbientCapabilities=CAP_NET_BIND_SERVICE", binary, "--no-check-update", "-c", yaml, "-w", os.path.join(work, "work"), "--no-permcheck"], check=True)
auth = "Basic " + base64.b64encode(f"admin:{password}".encode()).decode()
for _ in range(60):
    try:
        r = urllib.request.Request("http://127.0.0.1:3000/control/status", headers={"Authorization": auth})
        print(urllib.request.urlopen(r, timeout=3).read().decode())
        break
    except Exception:  # noqa: BLE001
        time.sleep(1)
else:
    raise SystemExit("the real AdGuard Home did not answer")
# The scoped upstream is set through AdGuard Home's own API (not the file), so what the manager reads back is exactly what AdGuard Home keeps.
cfg = json.loads(urllib.request.urlopen(urllib.request.Request("http://127.0.0.1:3000/control/dns_info", headers={"Authorization": auth}), timeout=5).read().decode())
cfg["upstream_dns"] = ["9.9.9.9", "[/corp.lan/]10.0.0.53"]
req = urllib.request.Request("http://127.0.0.1:3000/control/dns_config", data=json.dumps(cfg).encode(), method="POST", headers={"Authorization": auth, "Content-Type": "application/json"})
print("setup write:", urllib.request.urlopen(req, timeout=10).status)
