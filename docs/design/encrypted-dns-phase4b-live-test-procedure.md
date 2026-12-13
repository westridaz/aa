# Encrypted DNS — Phase 4B: live TEST deployment and acceptance procedure

Status: **prepared, not executed.** Nothing in this document has been run against any server.
It refines `encrypted-dns-phase4a-live-acceptance.md` for the real TEST environment. The
operator (you) runs every command by hand. Nothing deploys itself.

Scope limits, unchanged: no merge, no stable publish, no production agent update, no encrypted
service activation, no QUIC/DoQ/DoH/telemetry work. `main` stays at `7f965a56`.

Helper files referenced below live in `docs/design/live-test/` (copy that folder to each host
you work from): `env.sh`, `dnsload.py`, `lb-snap.sh`, `lb-counters-check.sh`, `lb-shims.sh`,
`host-backup.sh`, `host-restore.sh`, `dns-vip-lo.sh`, `dev-manager/`. They contain no secrets.
`dnsload.py`, `lb-shims.sh`, `lb-counters-check.sh`, `host-backup.sh` and `host-restore.sh` were
exercised locally against stand-ins (mock DNS server, fake binaries, a scratch archive).
`lb-snap.sh`, `dns-vip-lo.sh` and the dev-manager compose file were only syntax-checked: they
touch systemd, `ip`, `ipvsadm` and Docker, which the build sandbox does not have. **Read each
script before you run it.** They are short on purpose.

Conventions: `[LB]` = run as root on TEST-LB, `[DNS]` = root on TEST-DNS, `[DEV]` = the Docker host
that runs the isolated dev manager, `[KMS]` = the external test client, `[OPS]` = your workstation.
Variables come from `. ./env.sh`.

| Marker | Meaning |
|---|---|
| **[INTERRUPTS DNS]** | Queries to the VIP fail for a bounded time by design. Marked in the traffic log. |
| **[INTERRUPTS VIP]** | keepalived stops or restarts; the VIPs leave and return. TEST-LB is a single director, so there is no standby to cover this. |
| **[DESTRUCTIVE]** | Removes or changes state that only a backup or snapshot brings back. |

---

## 0. Identity of what is being tested

### 0.1 Image (run 49173808840, workflow "Build and publish image", success)

| | |
|---|---|
| Built from commit | `438d9858e3085f144956dd739dadc327d1d2bb13` (`org.opencontainers.image.revision`) |
| Repository | `ghcr.io/westridaz/aa` (private repository; the package needs a token with `read:packages`) |
| Tags pushed by that run | `testing-encrypted-dns` and `sha-438d985` |
| **Immutable digest (OCI index)** | `sha256:9c015ba3e9cc105d43759957458a9115fd6e4cab5a138eb261d3db9735eac1b4` |
| Pin to use | `ghcr.io/westridaz/aa@sha256:9c015ba3e9cc105d43759957458a9115fd6e4cab5a138eb261d3db9735eac1b4` |
| Platform | built on the runner (linux/amd64); the agent binaries inside cover amd64, arm64 and arm |

**Use the digest, not a tag.** `testing-encrypted-dns` is a moving tag: every push to the branch
re-points it, including the push that adds this document (a docs-only commit gives a new image
digest with identical agent binaries). `sha-438d985` is stable but still a tag. `latest` is only
ever pushed from the default branch (`main`, unchanged), so `latest` has not moved.

The digest above is taken from the job log of run 49173808840 (`pushing manifest for
...@sha256:9c015b...`, `containerimage.digest`). The sandbox cannot query GHCR, so **step A1 below
re-verifies it from the registry** before anything else depends on it.

### 0.2 Agent version and artifacts

The agent version is `git log -1 --format=%H -- agent` (see `.github/workflows/docker.yml`): the last
commit that touched `agent/`. For this image that is **`7e9f6b53da528085206ee8e9329e1f903de21978`**
(the Phase 4A implementation commit; `438d985` is docs only). It is linked into every binary
(`-X ...server.Version=`) and written to `/app/agent-bin/VERSION`.

This document adds files under `docs/` only, so **the agent version stays `7e9f6b5…` for as long as
no later commit touches `agent/`.** Any later `agent/` change (including a test-only one) produces
a new version and a different binary; see 9.4.

Artifacts inside the image, served by the manager at `/api/agents/download/…`:

| Path in image | Served as |
|---|---|
| `/app/agent-bin/adguard-admin-agent-linux-amd64` | `linux/amd64` |
| `/app/agent-bin/adguard-admin-agent-linux-arm64` | `linux/arm64` |
| `/app/agent-bin/adguard-admin-agent-linux-arm` | `linux/arm` (armv7) |
| `/app/agent-bin/VERSION` | manifest `version` |

Per-binary SHA-256 values are produced by the build and appear in the manager's manifest
(`GET /api/agents/download/manifest`). They are **recorded in step A1** and again in the evidence
template; this document does not state them because the sandbox cannot read the image.

### 0.3 Assumptions I could not verify from here (confirm in the preflight, step A3)

1. TEST-LB and TEST-DNS are Debian/Ubuntu-family systemd hosts (`apt`). The agent installs
   packages with the host's package manager; commands below use `apt`/`dpkg`.
2. TEST-LB is amd64. (`uname -m` in A3.)
3. TEST-LB currently runs a **stable agent enrolled in the production manager**, or no agent. A3
   tells you which. The procedure covers both.
4. TEST-DNS is **not** agent-managed (see decision D1 in section 3.4). If it is, say so before
   going on: moving an agent-managed AdGuard Home between managers has one unverified step.
5. AdGuard Home on TEST-DNS can serve DoT on 853 with a certificate for
   `dns-test.fournine.cloud` that chains to a CA in TEST-LB's system trust store. A3 and T17 check.
6. KMS is a Linux host with `python3` (3.8+) and `dig`. The traffic tool needs only Python.
7. VM snapshots are available for both TEST hosts (the `ens33` interface name suggests VMware).

---

## 1. Safety rules for the whole exercise

1. **Take a VM snapshot of TEST-LB and TEST-DNS, and run `host-backup.sh` on both, before step C.**
   Keep the archives off the hosts (they contain the agent private key; mode 0600).
2. The dev manager is a **new** deployment: new database volume, new `SECRET_KEY`, new
   `FERNET_KEY`, new admin credentials, new CA. Nothing from the production `.env`, database,
   backups, PKI directory or provisioning tokens is reused.
3. Order matters on an already-enrolled host: **stop the agent → back up → swap binary → enrol
   with the dev manager → start.** An agent that is started with the production-era certificate
   and the new binary will be offered the production manager's shipped build and (with the
   default `AGENT_AUTO_UPDATE=true` there) pulled back down to it.
4. Leave production alone. Do not delete the TEST hosts from the production manager; expect them to
   show offline there once they trust the dev CA. Silence any alert you do not want.
5. Never run `lb-shims.sh install` anywhere except TEST-LB. Never arm a fault flag without writing
   down the matching disarm step first.
6. **Global abort**: stop and go to section 8 (return to stable) if any of these happens outside a
   test that expects it: the VIP does not answer for more than 60 s; keepalived is inactive and has
   not recovered after two reconcile cycles (about 60 s); the agent restarts in a loop; a snapshot
   shows an IPVS service on port 443, 853 or 8853 (encrypted services must never appear).
7. Run `mark` in the traffic log at the start and end of every test so results can be attributed.

---

## 2. Isolated development manager

### 2.1 Why it cannot touch production agents

These are mechanics of the existing code, plus one test (A2.4) that proves the main one on a real
host before anything is enrolled.

- **Self-update is a push from a manager to agents it owns.** `hosts._self_update_if_due` runs only
  against agents in that manager's own database, over mTLS to the address recorded at enrolment.
  The dev manager starts with an empty database: zero agents.
- **An agent serves only clients that present a certificate signed by the CA it was enrolled with**
  (`/etc/adguard-admin-agent/ca.crt`; the manager's client certificate has EKU clientAuth and is
  required for every request). The dev manager generates its **own CA** on first use. Its
  certificate is rejected by every agent enrolled in the production manager. A2.4 shows this against
  TEST-LB while it is still a production-enrolled host.
- **`AGENT_AUTO_UPDATE=false`** in the dev compose file: even for the two agents it will own, it does
  not push binaries unprompted. `AUTO_UPDATE_ENABLED=false` additionally stops it upgrading AdGuard
  Home on TEST-DNS, and `DEFAULT_PRUNE=false` stops it deleting settings made by hand there.
- **The shipped binary is whatever is in the dev image.** Production keeps running its own image
  (`:latest`, moved only by `main`). The dev image is referenced by digest.
- **No shared credentials**: the dev manager has none of production's tokens, keys or certificates.

Limits of this claim: it covers the manager software. It does not stop *you* from pasting a
production token into the dev manager, or a dev install one-liner onto a production host. The
one-liner is single-use and tied to the dev manager's URL; check the hostname on every host before
you run it.

### 2.0 Step A1 — pull, pin and unpack the image `[DEV]`

```bash
. ./env.sh
echo "$GHCR_TOKEN" | docker login ghcr.io -u westridaz --password-stdin     # token with read:packages only; never paste it into a file
docker pull "$AA_IMAGE"
docker image inspect "$AA_IMAGE" --format '{{index .RepoDigests 0}}  {{.Os}}/{{.Architecture}}  rev={{index .Config.Labels "org.opencontainers.image.revision"}}'
#   expect: ghcr.io/westridaz/aa@sha256:9c015ba3e9cc105d43759957458a9115fd6e4cab5a138eb261d3db9735eac1b4  linux/amd64  rev=438d9858e3085f144956dd739dadc327d1d2bb13
mkdir -p ~/aa-artifacts && cd ~/aa-artifacts
CID=$(docker create "$AA_IMAGE") && docker cp "$CID:/app/agent-bin/." ./agent-bin && docker rm "$CID"
cat agent-bin/VERSION                      # expect 7e9f6b53da528085206ee8e9329e1f903de21978
sha256sum agent-bin/adguard-admin-agent-linux-*     # RECORD these three values
chmod +x agent-bin/adguard-admin-agent-linux-amd64 && ./agent-bin/adguard-admin-agent-linux-amd64 version   # same value as VERSION
```

PASS: the digest and revision match exactly and `VERSION` is `7e9f6b5…`. **FAIL (stop): any difference.** In that case the digest in this
document is wrong or the registry content changed; do not continue until it is explained. The amd64 binary is also what you copy to TEST-LB
for T17 (`scp agent-bin/adguard-admin-agent-linux-amd64 <LB>:`).

### 2.2 Bring-up

```bash
# [DEV]  a Docker host that is not the production manager's host, or at least a separate directory
. ./env.sh
sudo install -d -m 0750 /opt/aa-dev && cd /opt/aa-dev
cp <repo>/docs/design/live-test/dev-manager/docker-compose.yml .
cp <repo>/docs/design/live-test/dev-manager/env.example .env && chmod 600 .env
# fill the four secrets; every value is new:
openssl rand -base64 48 | tr -d '\n'                      # DEV_SECRET_KEY
openssl rand -base64 32 | tr '+/' '-_' | tr -d '\n'       # DEV_FERNET_KEY
openssl rand -base64 18                                    # DEV_ADMIN_PASSWORD
$EDITOR .env      # set DEV_PUBLIC_BASE_URL (2.3), DEV_BIND, DEV_TRUSTED_PROXIES
docker compose -p aa-dev --env-file .env up -d
docker logs aa-dev-manager 2>&1 | tail -20
```

Expected: the container is `Up`; the log shows the agent binary directory as available and a fresh
database being created; no errors about keys. `restart: "no"` is deliberate.

### 2.3 Reachability (choose one, record the choice)

TEST-LB must reach the manager at `DEV_PUBLIC_BASE_URL` (token, certificate request and binary
download) and the manager must reach `https://10.0.1.170:8443` (the agent).

- **A. Behind NPMplus (recommended):** add one proxy host `aa-dev.fournine.cloud` →
  `http://<DEV host>:8081` with a certificate; set `DEV_PUBLIC_BASE_URL=https://aa-dev.fournine.cloud`,
  `DEV_BIND=<DEV host LAN address>`, `DEV_TRUSTED_PROXIES=10.0.10.115/32`. This is the only change to
  shared infrastructure in the whole procedure; undo it by deleting that proxy host.
- **B. Direct, LAN only:** `DEV_PUBLIC_BASE_URL=http://<DEV host>:8081`, `DEV_BIND=<DEV host LAN
  address>`, and a firewall rule that allows only TEST-LB, TEST-DNS and your workstation. The install
  script warns about plain HTTP (the token and issued certificate cross the wire); accept that only
  for a single-use token on a closed segment.

Firewall for the dev manager host, both options: allow outbound to `10.0.1.170:8443` and
`10.0.1.175` (AdGuard API/UI port) only; deny it everything else on the LAN if you can.

### 2.4 Isolation checks (all read-only for production)

```bash
# A2.1 [DEV] the manager is the pinned image and serves its own agent build
docker inspect aa-dev-manager --format '{{.Image}} {{.Config.Image}}'
curl -s "$DEV_PUBLIC_BASE_URL/api/agents/download/manifest"
#   expect: "version":"7e9f6b53da528085206ee8e9329e1f903de21978" and three linux/* entries. Record sha256 + size.

# A2.2 [DEV] separate data
docker volume ls | grep aa_dev_data          # the dev volume exists
docker inspect aa-dev-manager --format '{{json .Mounts}}'   # exactly one mount: aa_dev_data -> /data
#   and: it is not the production volume (compare the name and a `docker volume inspect` mountpoint).

# A2.3 sign in at $DEV_PUBLIC_BASE_URL with DEV_ADMIN_USERNAME / DEV_ADMIN_PASSWORD
#   expect: no servers, no hosts, no zones, no tokens, no users except yours.

# A2.4 negative test: the dev CA is refused by an agent from another manager.
#      Run it BEFORE enrolling anything. TEST-LB still trusts the production CA here.
mkdir -p ~/aa-mtls && chmod 700 ~/aa-mtls
docker cp aa-dev-manager:/data/pki/ca.crt     ~/aa-mtls/ca.crt
docker cp aa-dev-manager:/data/pki/client.crt ~/aa-mtls/client.crt
docker cp aa-dev-manager:/data/pki/client.key ~/aa-mtls/client.key && chmod 600 ~/aa-mtls/*
curl -sS --max-time 8 --cacert ~/aa-mtls/ca.crt --cert ~/aa-mtls/client.crt --key ~/aa-mtls/client.key \
     https://10.0.1.170:8443/v1/info ; echo "exit=$?"
#   PASS: it FAILS (TLS error, e.g. "certificate verify failed" or "unknown ca"; exit != 0) and no JSON.
#   FAIL: any JSON from the agent. Stop: the isolation assumption is wrong. Do not enrol anything.
```

(If `docker cp` leaves the files unreadable, `sudo chown "$USER" ~/aa-mtls/*`. These dev-CA files are
secrets of a throwaway manager; delete them in section 9.)

---

## 3. Moving only TEST-LB and TEST-DNS into the dev manager

### 3.1 Step A3 — preflight on the hosts (read-only)

```bash
# [LB]
uname -m; . /etc/os-release; echo "$PRETTY_NAME"
ip -br addr show dev ens33                       # 10.0.1.170 and 2a02:a469:614a:1001::170 present
/usr/local/bin/adguard-admin-agent version 2>&1  # stable agent version, or "No such file"
systemctl is-active adguard-admin-agent; systemctl is-active keepalived
dpkg -l keepalived ipvsadm 2>&1 | tail -3; keepalived --version 2>&1 | head -2
keepalived --use-file=/etc/keepalived/keepalived.conf --config-test; echo "config-test exit=$?"   # T01
ls -l /etc/adguard-admin-agent /var/lib/adguard-admin-agent 2>&1
sysctl net.ipv6.conf.ens33.disable_ipv6          # must be 0 for the IPv6 VIP
timeout 12 tcpdump -ni ens33 -c 20 'ip proto 112 or ip6 proto 112' 2>&1 | tail -8
#   record every VRRP advertisement: vrid values already in use on this segment.
# [DNS]
ip -br addr; ss -lntup | grep -E ':(53|853|443|3000) ' ; systemctl is-active adguard-admin-agent 2>&1
# [OPS] who currently manages TEST-LB? Its recorded address and the manager URL are in /etc/adguard-admin-agent/agent.json on the LB
sudo cat /etc/adguard-admin-agent/agent.json | grep -E 'control_plane_url|agent_id|name'   # [LB]
```

Choose the VRRP router id for the TEST zone from values **not** seen in the capture (and not the
production balancers' ids). Both address-family instances use the same `virtual_router_id`
(`keepalived.go` renders `s.RouterID` for each). This document uses **165**; change it if 165 is
taken.

### 3.2 Backups and snapshots (before any change)

```bash
# [LB]  and  [DNS]  (on DNS add the AdGuard Home conf directory as an extra path)
sudo ./host-backup.sh /root/aa-backups                       # LB
sudo ./host-backup.sh /root/aa-backups /opt/AdGuardHome/conf # DNS (path is an example: find yours)
#   expect: "<name>: OK" for the .sha256 line, a listing that includes etc/keepalived and etc/adguard-admin-agent on the LB
scp /root/aa-backups/*.tar.gz* <off-box location>            # keep a copy off both hosts
# [OPS] take VM snapshots of TEST-LB and TEST-DNS (no memory), named "pre-phase4b".
```

What each archive holds, and therefore what it restores:

| Asset | Where | In archive |
|---|---|---|
| Enrolment credentials (key, cert, CA, `agent.json`) | `/etc/adguard-admin-agent/` | yes |
| Persisted specifications and status, drain state, LKG/journal | `/var/lib/adguard-admin-agent/` | yes |
| Agent binary (stable build) | `/usr/local/bin/adguard-admin-agent` | yes |
| Agent unit and drop-ins | `/etc/systemd/system/adguard-admin-agent.service{,.d}` | yes |
| Keepalived configuration and drop-ins | `/etc/keepalived`, `/etc/systemd/system/keepalived.service.d` | yes |
| IPVS boot files | `/etc/modules-load.d/adguard-admin-ipvs.conf`, `/etc/sysctl.d/91-adguard-admin-ipvs-director.conf` | yes if present |
| Live IPVS table and addresses | `ipvsadm-save`, `ip addr` | yes (information only) |
| Package versions and module/sysctl state | `manifest.txt` | yes |
| Files that did **not** exist | `absent.txt` | restore removes them again |

Dev manager state (take this after A2 and again after any configuration you want to keep):

```bash
# [DEV]  stop first so SQLite is quiescent; the volume holds the database, CA, issued certs, backups
cd /opt/aa-dev && docker compose -p aa-dev stop
docker run --rm -v aa-dev_aa_dev_data:/data:ro -v "$PWD/backup:/backup" busybox \
  tar czf /backup/aa-dev-data-$(date +%Y%m%dT%H%M%S).tar.gz -C /data .
cp -p .env backup/aa-dev-env-$(date +%Y%m%dT%H%M%S) && chmod 600 backup/*
( cd backup && sha256sum * > SHA256SUMS )
docker compose -p aa-dev --env-file .env up -d
# The volume's real name is "<project>_<volume>"; check with: docker volume ls | grep aa_dev_data
```

The `.env` copy is required: the manager's built-in backups deliberately omit `SECRET_KEY` and
`FERNET_KEY`, and without `FERNET_KEY` the stored CA key and agent secrets cannot be decrypted.

Restore of the dev manager: `docker compose -p aa-dev down` (not `-v`), restore the volume tar into
`aa-dev_aa_dev_data` with the same `busybox tar xzf`, restore `.env`, `up -d`. To destroy it
completely: `docker compose -p aa-dev down -v`.

**Backup verification (mandatory):** `sha256sum -c` each archive, `tar -tzf` it, and on one scratch
directory extract `etc/adguard-admin-agent/agent.json` and compare its `agent_id`/`name` with the
live file. A backup you have not read back is not a backup.

### 3.3 Create the TEST zone and TEST-DNS in the dev manager

In the dev manager UI (labels as in `docs/load-balancing.md`):

1. **Zones → new zone** `aa-test`: mode **IPVS**; VIP `10.0.1.165/24`; IPv6 VIP
   `2a02:a469:614a:1001::165/64`; VRRP router id `165`; scheduler `wlc`. Leave everything else at
   its default. (IPVS zones render the legacy ports × protocols form: port 53, UDP and TCP.)
2. **Servers → + Add server** (by URL, see D1): TEST-DNS's AdGuard URL and credentials, zone
   `aa-test`, **IPv6 address** `2a02:a469:614a:1001::175`, DNS port 53.

### 3.4 Decision D1 — how TEST-DNS joins (default: not enrolled)

The existing AdGuard Home and Unbound on TEST-DNS were not set up by this manager. The agent does
not adopt an existing AdGuard install (`docs/provisioning.md`): it cannot sign in and reports
"configured before this agent managed it". Enrolling TEST-DNS with the AdGuard role would mean
either wiping its AdGuard (`Reinstall AdGuard (wipe)`) or typing the existing AdGuard admin
password into the provisioning token. I have **not verified** that the second path adopts cleanly.

So the default is **Option A: register TEST-DNS as an agent-less server (above) and hold the VIPs on
its loopback by hand** — the documented procedure for non-agent IPVS backends:

```bash
# [DNS]  install the helper, bring the VIPs up on lo, check
sudo install -d /opt/aa-test && sudo cp dns-vip-lo.sh env.sh /opt/aa-test/ && cd /opt/aa-test
sudo ./dns-vip-lo.sh up && sudo ./dns-vip-lo.sh status
#   expect lo: 10.0.1.165/32 and 2a02:a469:614a:1001::165/128; arp_ignore=1, arp_announce=2 (all + the default-route interface)
ss -lunp | grep ':53 '        # AdGuard must listen on a wildcard address ('*:53' or '[::]:53'), not only on 10.0.1.175
# Persisting across a reboot is needed only for T15:  sudo ./dns-vip-lo.sh persist
```

Undo: `sudo ./dns-vip-lo.sh unpersist; sudo ./dns-vip-lo.sh down` (it restores the saved sysctl values).
While the VIPs are on `lo` with `arp_ignore=1`, TEST-DNS still answers on its own address
`10.0.1.175` as before.

**Option B (not recommended; only on your explicit decision):** enrol TEST-DNS as a managed host.
That brings the agent's `ipvs_backend` role and removes the manual `lo` setup, but needs the
AdGuard-adoption question answered first. If TEST-DNS already runs a stable agent from production,
treat it like TEST-LB in 3.5 (same backup/stop/enrol order). Say which you choose before step C.

Either way the dev manager's sync will write the zone's settings into TEST-DNS's AdGuard. With
`DEFAULT_PRUNE=false` it only adds. Back up the AdGuard config first (3.2) and keep the zone's
records/filters empty for this test.

### 3.5 Enrolling TEST-LB

Create the dev token: **Provisioning → + Provision new host**: name `test-lb`, zone `aa-test`,
role **balancer**, connect address `10.0.1.170`, agent port `8443`, VRRP priority `150`,
auto-update **off**. Copy the one-liner. Check its hostname is your **dev** manager before you run it.

```bash
# [LB]  — only for a host that already runs a stable agent (skip the first three lines if no agent exists)
sudo systemctl stop adguard-admin-agent                    # a stopped agent cannot be updated or reconfigured
sudo mv /etc/adguard-admin-agent  /etc/adguard-admin-agent.stable-bak     # also in the 3.2 archive
sudo mv /var/lib/adguard-admin-agent /var/lib/adguard-admin-agent.stable-bak
# keepalived keeps running from /etc/keepalived/keepalived.conf; it is not touched.
curl -fsSL "https://<dev manager>/api/provision/<token>/install.sh" | sudo bash
#   installs the dev agent to /usr/local/bin, enrols (new key, dev CA cert), writes the unit, starts the agent
/usr/local/bin/adguard-admin-agent version           # expect 7e9f6b53da528085206ee8e9329e1f903de21978
sudo grep control_plane_url /etc/adguard-admin-agent/agent.json   # expect the DEV manager URL
systemctl is-active adguard-admin-agent
```

Then `[DEV]`: the TEST-LB host appears under Hosts; fetch status with the dev client certificate:

```bash
# [DEV]/[OPS] helper used by every test below
aa() { curl -sS --max-time 10 --cacert ~/aa-mtls/ca.crt --cert ~/aa-mtls/client.crt --key ~/aa-mtls/client.key "https://10.0.1.170:8443$1"; }
aa /v1/info | jq '{agent_version, arch, capabilities}'
#   expect agent_version = 7e9f6b5…; capabilities contains "ipvs.services.v1" and does NOT contain "ipvs.dot-probe.v1"
aa /v1/keepalived | jq '.. | objects | select(has("config_transaction")) | .config_transaction'
```

Do not start traffic or any test until the first convergence (section 5, T02) is understood: the dev
manager generates its own VRRP password, and a different `auth_pass` or router id than the stable
configuration makes the first change a **restart-class** change (an expected VIP interruption).

---

## 4. Test harness

```bash
# [KMS] traffic: four streams (UDP/TCP × IPv4/IPv6), 10 qps each, one log per stream
. ./env.sh; mkdir -p ~/aa-evidence/traffic
python3 dnsload.py run --v4 $VIP4 --v6 $VIP6 --out ~/aa-evidence/traffic --rate 10 &
python3 dnsload.py mark --out ~/aa-evidence/traffic "T00 baseline start"
# ... later ...
python3 dnsload.py report --out ~/aa-evidence/traffic     # ok/fail per phase and stream, first/last failure time
# a single TCP connection held open through a change (T04/T06):
python3 dnsload.py hold --addr $VIP4 --out ~/aa-evidence/hold4.log --duration 600 &   # and --addr $VIP6 -> hold6.log
```

`dnsload.py` counts a query as OK only if a response with the right id arrives within 1 s with rcode
NOERROR or NXDOMAIN. Before any VIP exists, point it at TEST-DNS (`--v4 10.0.1.175 --v6 …175`) for a
baseline of the client path. `hold` never reconnects: its log shows the first failure of one
connection, and prints the client port so the entry can be found with `ipvsadm -Lnc`.

```bash
# [LB] evidence snapshot (read-only; always the real ipvsadm) and counter comparison
sudo ./lb-snap.sh ~/aa-evidence/lb T04-before
sudo ./lb-snap.sh ~/aa-evidence/lb T04-after
./lb-counters-check.sh ~/aa-evidence/lb/<before-dir> ~/aa-evidence/lb/<after-dir>
# [LB] VIP address events, kept running for the whole session
sudo sh -c 'ip -ts monitor address > ~/aa-evidence/vipmon.log 2>&1 &'
# [LB] fault injection (TEST-LB only). Installing it restarts the AGENT, not keepalived.
sudo ./lb-shims.sh install     # status | arm <flag> [value] | disarm <flag|all> | remove
```

How the shims work (so you know what you are testing): the agent runs `keepalived` and `ipvsadm` from
its `PATH`; a drop-in puts `/opt/aa-test/bin` first for the **agent only**, with wrappers that pass
everything through unless a flag file exists under `/run/aa-test`. They never touch the real files.
keepalived's own `ExecReload` is replaced by a wrapper that either fails or sends `SIGHUP` exactly like
the stock unit. The injected faults are keyed on the **active file's scheduler** (`lvs_sched rr`), so
a rollback to the previous file ends the fault by itself. Flags live on tmpfs and vanish on reboot.

Check before relying on it: `systemctl cat keepalived | sed -n '/aa-test/,$p'` and
`systemctl cat keepalived | grep ExecReload` (the stock reload must have been `/bin/kill -HUP $MAINPID`;
if your unit differs, the wrapper is not equivalent — stop and tell me).

Reading agent decisions: `journalctl -u adguard-admin-agent -f` on TEST-LB, and the structured
`config_transaction` (`result`: `verified | unchanged | rejected | rolled_back | rollback_failed`,
`class`, `detail`, `failures`, `retry_at`) from `aa /v1/keepalived`. On-box files:
`/var/lib/adguard-admin-agent/keepalived/{txn.json,lkg.conf,lkg.json,prev.conf,failed.json,drained.json}`.

**How to trigger a change from the dev manager** (all are ordinary UI edits, nothing custom):
scheduler `wlc ↔ rr` = zone setting (service-only reload); backend **weight** = load-balancer backend
detail (service-only reload); VRRP priority = balancer setting (restart class). Wait one sync cycle
(60 s) or press the save button; the agent converges within seconds of receiving the spec.

---

## 5. Live acceptance tests

Run in this order. Each test ends with a snapshot and a `mark`. "Restore" lists what undoes it.

### T01 — Installed Keepalived configuration-test support

Needs no agent. Run it on TEST-LB in the preflight, and again after the agent has written a config.

```bash
# [LB]
keepalived --version 2>&1 | head -1
keepalived --help 2>&1 | grep -i -- config-test
keepalived --use-file=/etc/keepalived/keepalived.conf --config-test; echo "good exit=$?"
printf 'global_defs {\n  bogus_keyword 1\n}\n' > /tmp/bad.conf
keepalived --use-file=/tmp/bad.conf --config-test; echo "bad exit=$?"; rm -f /tmp/bad.conf
```

PASS: `--config-test` is listed; the good file exits 0, the bad file exits non-zero with a readable
message and **does not start a daemon**; neither run changes `systemctl show keepalived -p MainPID`.
FAIL: the option is unrecognised (then every Phase 4A change is refused by design: record the exact
text, because the agent matches "unrecognized/invalid/unknown/illegal option"); or the good file is
rejected (the agent would refuse every change: record the message); or the run starts or signals a daemon.
Record also whether a config that references a missing script/interface passes (`--config-test`
cannot see runtime state; that is a documented limit).
Restore: none.

### T02 — First install on a clean TEST-LB (real package, kernel-module and first-install behaviour) [DESTRUCTIVE] [INTERRUPTS VIP]

This is the live evidence for what `TestConvergeInstallsIpvsadmAndModule` asserts only against a
mocked service manager (see 9.4). Best done on a **restored "no keepalived" snapshot or a fresh clone**
of TEST-LB. If you must reuse TEST-LB, do it right after enrolment and backups:

```bash
# [LB] remove what the agent is supposed to install, so it is installed for real
sudo systemctl stop keepalived 2>/dev/null; sudo systemctl disable keepalived 2>/dev/null
sudo apt-get purge -y keepalived ipvsadm            # purge removes /etc/keepalived (it is in the 3.2 archive)
sudo rm -f /etc/modules-load.d/adguard-admin-ipvs.conf /etc/sysctl.d/91-adguard-admin-ipvs-director.conf
sudo rmmod ip_vs_wlc ip_vs_rr ip_vs_wrr ip_vs_lc ip_vs_sh ip_vs 2>&1 | tail -3   # ignore "not currently loaded"
lsmod | grep '^ip_vs' || echo "ip_vs not loaded"
sudo systemctl stop adguard-admin-agent; sudo rm -rf /var/lib/adguard-admin-agent/keepalived /var/lib/adguard-admin-agent/desired /var/lib/adguard-admin-agent/status
sudo systemctl start adguard-admin-agent            # dev agent, enrolled; dev manager pushes the zone spec
# [LB] watch
journalctl -u adguard-admin-agent -f
```

Expected in order (within about one reconcile, 30–60 s after the spec arrives):
1. `installing the keepalived package` then `installing the ipvsadm package`; `dpkg -l keepalived ipvsadm`
   shows both installed (record the versions).
2. `/etc/modules-load.d/adguard-admin-ipvs.conf` contains `ip_vs`; `lsmod | grep ^ip_vs` shows `ip_vs`
   (and scheduler modules loaded on demand); `sysctl net.ipv4.vs.backup_only` = 1;
   `/etc/sysctl.d/91-adguard-admin-ipvs-director.conf` exists.
3. `systemctl enable --now keepalived` is the **only** service command: `journalctl -u keepalived` shows
   one start and **no** stop/restart.
4. `keepalived.conf` equals `lkg.conf` (`sha256sum`), `lkg.json` holds the same sha, no `txn.json`, no
   `.candidate-*` files next to `keepalived.conf`; `config_transaction.result = verified`, `class = start`.
5. `ipvsadm -Ln` lists a UDP and a TCP service on `10.0.1.165:53` and on `[2a02:a469:614a:1001::165]:53`,
   scheduler `wlc`, real server `10.0.1.175:53` / `[…::175]:53` with `Route` forwarding and weight > 0 once the
   health check passes. VIPs are on `ens33` on exactly one node (this one).
6. No service on 443/853/8853.

FAIL: any of 1–6 differs; a restart on first install; the agent reports `verified` while `ipvsadm -Ln`
disagrees; the package manager fails and the agent does not report it. Record apt output and the verbatim status.
Note what the Debian keepalived package does at install time (it normally tries to start without a config
and fails); that is a package behaviour, not an agent defect, but record it.
Restore: section 8, or the VM snapshot.

### T03 — Identical configuration reconciles without interruption [non-interrupting]

```bash
# [LB] snapshot, then let ≥3 reconcile cycles pass (≈2 min) with traffic running
sudo ./lb-snap.sh ~/aa-evidence/lb T03-before; python3 dnsload.py mark --out ~/aa-evidence/traffic "T03 identical"   # [KMS]
sleep 130
# also: press save on the zone in the dev manager without changing anything, and: sudo systemctl restart adguard-admin-agent
sudo ./lb-snap.sh ~/aa-evidence/lb T03-after
diff <(grep -E 'MainPID|ActiveEnterTimestamp' ~/aa-evidence/lb/*T03-before/keepalived-unit.txt) \
     <(grep -E 'MainPID|ActiveEnterTimestamp' ~/aa-evidence/lb/*T03-after/keepalived-unit.txt) && echo same
journalctl -u keepalived --since "-3min" --no-pager | grep -Ei 'reload|stopp|start|SIGHUP' || echo "no keepalived lifecycle events"
```

PASS: `MainPID` and `ActiveEnterTimestamp` unchanged; no keepalived reload/stop/start in its journal; no
`--config-test` run for the repeated identical spec (`journalctl -u adguard-admin-agent` shows `unchanged`);
`config_transaction.result = unchanged`; zero failed queries in the phase; `lb-counters-check.sh` passes.
FAIL: any reload or restart, any failed query, a changed `MainPID`.
Restore: none.

### T04 — Validated service-only reload under continuous traffic [non-interrupting expected]

Changes the scheduler `wlc → rr`. Keep four `dnsload` streams and both `hold` connections running.

```bash
# [KMS] python3 dnsload.py mark --out ~/aa-evidence/traffic "T04 reload wlc->rr"; start hold4/hold6 (section 4)
# [LB]  sudo ./lb-snap.sh ~/aa-evidence/lb T04-before; start: sudo sh -c 'while :; do echo "$(date +%s.%N) $(/usr/sbin/ipvsadm -Ln | grep -m1 -oE "wlc|rr")"; sleep 0.1; done > ~/aa-evidence/sched-watch.log' &
# [DEV] change the zone scheduler to rr and save
# [LB]  after it settles: sudo ./lb-snap.sh ~/aa-evidence/lb T04-after; ./lb-counters-check.sh <before> <after>
journalctl -u keepalived --since "-2min" --no-pager; aa /v1/keepalived | jq '.. | objects | select(has("config_transaction")) | .config_transaction'
```

PASS (all):
- `config_transaction`: `result=verified`, `class=reload`, `detail` mentions `parameters changed`.
- Exactly one `--config-test` (agent journal) and exactly one `systemctl reload keepalived`; **no** stop/start/restart;
  `MainPID` and `ActiveEnterTimestamp` unchanged.
- `ipvsadm -Ln` shows scheduler `rr`; `keepalived.conf` = `lkg.conf` = the new text.
- `lb-counters-check.sh` passes: Conns/InPkts did not decrease, no service disappeared.
- `vipmon.log` shows no VIP delete/add during the window; `keepalived` journal shows no state change.
- `hold4`/`hold6` report "connection survived" **where IPVS supports it** (see below); `dnsload report`: 0 failed queries in the phase.
- `sched-watch.log` gives the reload→table latency (feeds 9.2).

Recording rule for the two judgement calls: if a counter decreased, keepalived deleted and re-created the
service on reload; if a held TCP connection broke, record the exact time and the `ipvsadm -Lnc` entry. Neither
is a *Phase 4A agent* bug, but both contradict "unchanged counters / connections preserved" and go in the report
as findings about real keepalived. FAIL on agent behaviour: a restart, a missing `--config-test`, `verified`
without the new scheduler in `ipvsadm`.
Restore: set the scheduler back to `wlc` in the dev manager (a second reload; also useful as the T05 pair).

### T05 — Reload latency series (evidence for the ten-second window)

Ten service-only reloads: flip `wlc ↔ rr` ten times, five minutes apart is not needed; wait for each
`verified` before the next. Keep `sched-watch.log` running. For each flip compute
`t_table_change − t_systemctl_reload` (agent journal timestamp of the reload; first line in `sched-watch.log`
with the new scheduler). Record min/median/max. Repeat five flips while `dnsload` runs at 10× the rate
(`--rate 100`). PASS: every flip `verified`, zero rollbacks, max latency recorded. Used only for 9.2.

### T06 — Weight change (service-only reload with a held connection)

Change the backend weight `1 → 2` in the dev manager, repeat T04's checks. PASS: as T04; `ipvsadm -Ln` shows
weight 2 on both families. (Single backend, so this is the nearest membership-adjacent change; true membership
changes are deferred, section 9.3.) Restore: weight back to 1.

### T07 — Administrative drain preservation [INTERRUPTS DNS by design]

With **one** backend, draining it leaves nothing to serve. DNS to the VIP fails for the marked window; that is the
expected result, not a failure. Do this to prove the agent keeps weight 0 across a reload and a rollback.

```bash
# [KMS] mark "T07 drain start"
# [DEV] Load balancers → backend → Drain       (or POST /api/loadbalancers/<lb>/backends/<server>/drain)
# [LB]  /usr/sbin/ipvsadm -Ln          # expect weight 0 on all four services; cat /var/lib/adguard-admin-agent/keepalived/drained.json
# [DEV] change scheduler rr -> wlc (reload) ; [LB] ipvsadm -Ln again           # still 0
# [LB]  sudo ./lb-shims.sh arm fail-reload-sched rr ; [DEV] scheduler wlc -> rr   # reload fails, rolls back (see T09)
# [LB]  ipvsadm -Ln                    # still 0 after the rollback; sudo ./lb-shims.sh disarm all
# [DEV] Undrain ; [LB] ipvsadm -Ln     # weight returns to the configured value ; [KMS] mark "T07 drain end"
```

PASS: weight 0 after the drain, after the reload and after the rollback; `drained.json` persisted; after undrain
weight = configured weight (health permitting) and queries recover within one health-check interval (`dnsload
report` shows failures only inside the T07 window). Also restart the agent while drained and check weight stays 0
after it converges. FAIL: weight returns above 0 while drained at any point (even briefly: look at `sched-watch`
style sampling, `watch -n0.2 '/usr/sbin/ipvsadm -Ln'`), or the drain is lost across an agent restart.
Restore: undrain; `lb-shims.sh disarm all`.

### T08 — Invalid configuration rejection [non-interrupting]

```bash
# [LB] sudo ./lb-snap.sh ~/aa-evidence/lb T08-before ; sudo ./lb-shims.sh arm reject-config
# [DEV] change the scheduler wlc -> rr and save (a valid change that the validator will refuse)
# wait ≈20 s, then:
sha256sum /etc/keepalived/keepalived.conf        # must equal the T08-before hash
ls -a /etc/keepalived | grep candidate || echo "no candidate files"
journalctl -u adguard-admin-agent --since "-2min" --no-pager | grep -Ei 'reject|config-test|retry'
aa /v1/keepalived | jq '.. | objects | select(has("config_transaction")) | .config_transaction'
sudo grep -rIl 'TESTSECRET1' /var/lib/adguard-admin-agent /var/log/journal /run/log/journal 2>/dev/null || echo "secret not stored"
journalctl -u adguard-admin-agent --no-pager | grep -c TESTSECRET1
# watch ≥5 minutes: count validations
journalctl -u adguard-admin-agent --since "-5min" --no-pager | grep -c 'config-test'
```

PASS: `keepalived.conf` byte-identical to before; no reload/restart; `result=rejected`, `failures` ≥ 1, `retry_at`
present; the message names a validation failure but **contains neither `TESTSECRET1` nor the candidate path** (the
wrapper's output deliberately includes both; they must appear as `***` / `<candidate>`); the same candidate is
validated **once per backoff window** (1 min, then 2, 4… up to 15), not every 30 s; no `.candidate-*` files;
traffic unaffected. FAIL: any change to the active file, any service operation, the secret or path in
status/journal/state files, validation on every reconcile.
Restore: `sudo ./lb-shims.sh disarm reject-config`; in the dev manager set the scheduler back to `wlc` (the spec that
failed is superseded; the agent applies the new spec without waiting out the old backoff because the sha differs).
Then change to `rr` again and confirm it now **applies** (proves the rejection did not wedge the agent).

### T09 — Failed application → verified rollback [non-interrupting expected]

```bash
# [LB] sudo ./lb-shims.sh arm fail-reload-sched rr          # reload fails only while the ACTIVE file says rr
# [DEV] scheduler wlc -> rr
journalctl -u adguard-admin-agent --since "-2min" --no-pager | grep -Ei 'reload|rolled back|rollback|verify'
journalctl -u keepalived --since "-2min" --no-pager
sha256sum /etc/keepalived/keepalived.conf /var/lib/adguard-admin-agent/keepalived/lkg.conf
aa /v1/keepalived | jq '.. | objects | select(has("config_transaction")) | .config_transaction'
/usr/sbin/ipvsadm -Ln | head
```

PASS: the reload fails once (injected), the file is restored to the previous good text, the rollback reload
succeeds and is verified (`ipvsadm` still `wlc`), `result=rolled_back`, `class=reload`, **no restart** anywhere in the
keepalived journal (no silent reload→restart), `Converge` reported an error (the dev manager shows the balancer
as not converged/error, not `ready`), `lkg.conf` still the old text, the same spec is not retried inside its
backoff window, `txn.json` removed, no candidate files, zero query failures.
FAIL: `ready`/converged reported for the failed spec; a restart; active file ≠ LKG afterwards.
Restore: `sudo ./lb-shims.sh disarm all`; set the scheduler to `wlc`.

### T10 — Runtime-verification timeout [non-interrupting expected]

```bash
# [LB] sudo ./lb-shims.sh arm distort-sched rr        # agent's `ipvsadm -Ln` hides all real servers while the active file says rr
# [DEV] scheduler wlc -> rr ; note the dev-manager time
journalctl -u adguard-admin-agent --since "-2min" -o short-precise --no-pager | grep -Ei 'verif|rolled back|reload'
```

PASS: the reload is sent and applied (the real table shows `rr` for a moment), runtime verification does not
succeed, **fails after about the configured 10 s** (record the real elapsed time from the journal timestamps:
accept 9–12 s), the file is rolled back and the rollback is verified (the distortion ends because the active file is
`wlc` again), `result=rolled_back`, message says `runtime verification failed after 10s` and names what did not
match. `lkg.conf` unchanged. FAIL: it waits longer than ~15 s, never gives up, commits the unverified file as LKG,
or reports success.
Restore: `sudo ./lb-shims.sh disarm all`; scheduler back to `wlc`.
(Do **not** change the 10 s now; see 9.2.)

### T11 — Rollback failure is critical, never convergence [DESTRUCTIVE] [INTERRUPTS VIP] [INTERRUPTS DNS]

Take a fresh `lb-snap` and be ready to run the restore line first. This stops keepalived.

```bash
# [LB]
sudo ./lb-shims.sh arm fail-reload-all ; sudo ./lb-shims.sh arm fail-start
# [DEV] scheduler wlc -> rr
journalctl -u adguard-admin-agent --since "-3min" --no-pager | grep -Ei 'CRITICAL|rollback'
aa /v1/keepalived | jq '.. | objects | select(has("config_transaction")) | .config_transaction'
cat /var/lib/adguard-admin-agent/keepalived/txn.json ; systemctl is-active keepalived
```

Expected: reload fails, the agent restores the old file, tries the rollback reload (fails), escalates to a **logged**
restart (fails at `ExecStartPre`), and ends with `result=rollback_failed`, a `CRITICAL: … rollback … also failed`
error, `txn.json` phase `rollback_failed`, keepalived inactive, VIP gone, DNS to the VIP failing. The dev manager
shows the balancer in error, not ready.
**Recovery (do this now):**
```bash
sudo ./lb-shims.sh disarm all
# the agent retries recovery on its next reconcile (≤30 s). If it has not: sudo systemctl restart keepalived
systemctl is-active keepalived; ip -br addr show dev ens33; /usr/sbin/ipvsadm -Ln | head
cat /var/lib/adguard-admin-agent/keepalived/txn.json 2>&1       # gone
```
PASS: the failure is reported as critical on every channel; **not** `ready`; recovery restores the last known good
without being asked, closes the journal, VIP and IPVS return; the failed `rr` spec is **not** reported converged by the
recovery pass (`Converge` still returns an error for it until a valid change or the backoff passes).
FAIL: `ready` while keepalived is down; an unlogged restart; no automatic recovery after the faults are removed.
Restore: as above, then set the scheduler to `wlc`.

### T12 — Agent process restart recovery [INTERRUPTS the agent only]

Three crash points, each followed by a normal converge. `kill -9` is `sudo systemctl kill -s KILL adguard-admin-agent`
(systemd restarts it after 3 s).

| Point | Arm | Do | Kill when | State left | Expect after restart |
|---|---|---|---|---|---|
| a. during validation | `arm slow-config-test 25` | scheduler → rr | 5 s after the change appears in the agent log | no journal (`validated` not yet written), `.candidate-*` file | stale candidate removed, active file unchanged, change then applies normally |
| b. after the file replaced, during reload | `arm slow-reload 25` | scheduler → rr | 5–10 s in | `txn.json` phase `replaced`; the new text is in `keepalived.conf` | agent rolls back to LKG **before anything else**; the delayed reload fires and the next reload restores the old text; final table `wlc`; then the pending `rr` spec applies cleanly |
| c. after apply, before verification | `arm slow-ipvsadm 20` | scheduler → rr | 5–10 s in | `txn.json` phase `applied` | rolled back to LKG, then `rr` applies cleanly |

```bash
cat /var/lib/adguard-admin-agent/keepalived/txn.json     # run just before the kill: records the phase
sudo systemctl kill -s KILL adguard-admin-agent
sleep 5; journalctl -u adguard-admin-agent --since "-1min" --no-pager | grep -Ei 'recover|rolled back|interrupted'
```

PASS for each: the new agent process recovers from the journal without manual action, active file and LKG agree,
no `txn.json` or `.candidate-*` left, keepalived never restarts for a/b/c (b: the *late* reload is one extra
`SIGHUP`, not a restart), the pending spec then reaches `verified`, VIPs never move. FAIL: a manual cleanup
is needed, a candidate file is left, the old journal is applied again, a restart occurs, or a spec the manager
no longer wants is applied (the manager replaced it while the agent was down).
Restore: `sudo ./lb-shims.sh disarm all`; scheduler back to `wlc`.

### T13 — Durable last-known-good state

```bash
# [LB]
stat -c '%a %U:%G %n' /var/lib/adguard-admin-agent/keepalived/*      # state files 600 root:root; keepalived.conf keeps its original mode/owner
sha256sum /etc/keepalived/keepalived.conf /var/lib/adguard-admin-agent/keepalived/lkg.conf; cat /var/lib/adguard-admin-agent/keepalived/lkg.json
# durability: after T12 b/c and T15, lkg.conf is the last VERIFIED text, never a rolled-back candidate
# damaged LKG: append a line, then run the T09 fault (arm fail-reload-sched rr, scheduler → rr)
echo '# damaged' | sudo tee -a /var/lib/adguard-admin-agent/keepalived/lkg.conf >/dev/null
```

PASS: file modes as above; `lkg.conf` = `keepalived.conf` = the sha in `lkg.json` after every verified change; with the
damaged LKG, the agent does **not** roll back to it (the failed `rr` is rolled back to the previous active text), and
the damaged LKG is replaced by the next verified change. FAIL: the damaged file becomes the active config, or LKG is
ever a candidate that was not verified.
Restore: next successful change rewrites LKG (or restore `lkg.conf`/`lkg.json` from the 3.2 archive).

### T14 — VRRP change is an explicit, classified restart [INTERRUPTS VIP] [INTERRUPTS DNS]

```bash
# [KMS] mark "T14 restart" ; [LB] snapshot
# [DEV] change the balancer VRRP priority 150 -> 140 and save
journalctl -u adguard-admin-agent --since "-2min" --no-pager | grep -Ei 'restart|class|global'
journalctl -u keepalived --since "-2min" --no-pager
aa /v1/keepalived | jq '.. | objects | select(has("config_transaction")) | .config_transaction'
```

PASS: `class=restart`, `detail` says `global or VRRP configuration changed`, exactly one `systemctl restart`, `--config-test`
ran first, the VIP drops and returns (`vipmon.log`), the table is complete again, `verified`. Record the outage length from the
traffic report (single director: expect a few seconds). FAIL: a reload for a VRRP change, a restart for a scheduler change,
more than one restart. Restore: priority back to 150 (a second restart).

### T15 — Host reboot recovery [INTERRUPTS VIP] [INTERRUPTS DNS]

(a) Clean reboot; (b) hard reset with a transaction in flight. Needs the TEST-DNS VIP unit persisted
(`dns-vip-lo.sh persist`) if you reboot TEST-DNS; a TEST-LB reboot does not need it.

```bash
# (a) [LB] mark; sudo ./lb-snap.sh … T15a-before ; sudo systemctl reboot
#     after boot: systemctl is-active keepalived adguard-admin-agent ; ip -br addr show dev ens33 ; /usr/sbin/ipvsadm -Ln
#     wait 2 reconcile cycles; sudo ./lb-snap.sh … T15a-after ; journalctl -u keepalived -b ; confirm "unchanged"
# (b) [LB] sudo ./lb-shims.sh arm slow-reload 120 ; [DEV] scheduler → rr ; when txn.json says "replaced":
#     sync; sudo reboot -f          # no clean shutdown; fault flags vanish with /run
#     after boot: the agent must find the journal, roll back, and re-apply the pending rr spec.
```

PASS (a): keepalived starts from the persisted config before/without the agent, VIPs back on `ens33`, IPVS table complete, the
agent finds identical state (`unchanged`), no extra restart afterwards. PASS (b): after boot keepalived runs from whichever file was
on disk, the agent recovers per `txn.json` (rolls back to LKG), the table matches LKG, then the pending spec applies and verifies;
no manual step. FAIL: keepalived down after boot, the agent applying a half-written file, stale journal re-applied, VIP missing, a
file that is neither the old nor the new text. Restore: scheduler to `wlc`; `lb-shims.sh disarm all` (already gone after reboot).

### T16 — Encrypted-service activation is still refused

```bash
# [OPS] with the dev client cert (helper `aa` from 3.5)
aa /v1/info | jq '.capabilities'                                 # "ipvs.dot-probe.v1" must be absent
sudo cat /var/lib/adguard-admin-agent/desired/keepalived.json > /tmp/spec.json   # [LB], then copy to OPS
jq '.requires=["ipvs.services.v1","ipvs.dot-probe.v1"] | .ipvs.services=[{"id":"dot","kind":"dot","proto":"tcp","port":853,"tls_name":"dns-test.fournine.cloud"}]' /tmp/spec.json > /tmp/dot-spec.json
curl -sS -i --cacert ~/aa-mtls/ca.crt --cert ~/aa-mtls/client.crt --key ~/aa-mtls/client.key -X PUT --data @/tmp/dot-spec.json https://10.0.1.170:8443/v1/keepalived | head -12
# [LB] afterwards
/usr/sbin/ipvsadm -Ln | grep -E ':(443|853|8853)\b' || echo "no encrypted service in IPVS"
sha256sum /var/lib/adguard-admin-agent/desired/keepalived.json ; sha256sum /etc/keepalived/keepalived.conf    # unchanged
```

PASS: HTTP `422` with the text `encrypted DNS services (dot, doh, doq) are not available in this agent build`; the desired spec and
`keepalived.conf` are unchanged; no `:853` service; capabilities never include `ipvs.dot-probe.v1`. FAIL: `202`, any change on disk, any
encrypted service in IPVS. Also scan **every** snapshot taken during the session for ports 443/853/8853 (global abort rule).
Restore: none (the PUT is rejected before it is stored). If you get a `202`, run section 8 immediately.

### T17 — Direct DoT probe against the real AdGuard Home backend (system trust store)

Does not create, change or read any IPVS service, does not involve the dev manager, and does not touch keepalived. It dials
the backend by IP and verifies the certificate against `dns-test.fournine.cloud`.

Step 1 — is DoT even on? `[DNS]`
```bash
ss -lntp | grep ':853 '
```
If nothing listens, enable DoT in the TEST-DNS AdGuard Home UI (Settings → Encryption: server name
`dns-test.fournine.cloud`, port 853, certificate chain and key). That is a TEST-DNS AdGuard setting; if the dev manager syncs
AdGuard settings to this server, check afterwards that it did not revert it (record).

Step 2 — raw TLS check, system trust store `[LB]`
```bash
echo | openssl s_client -connect 10.0.1.175:853 -servername dns-test.fournine.cloud -verify_hostname dns-test.fournine.cloud -verify_return_error 2>&1 | grep -E 'Verification|Verify return code|subject=|issuer=|ALPN|Protocol  :'
echo | openssl s_client -connect '[2a02:a469:614a:1001::175]:853' -servername dns-test.fournine.cloud -verify_hostname dns-test.fournine.cloud -verify_return_error 2>&1 | grep -E 'Verification|Verify return code|ALPN'
# informational: does AdGuard want ALPN?
echo | openssl s_client -connect 10.0.1.175:853 -servername dns-test.fournine.cloud -alpn dot 2>&1 | grep -E 'ALPN|Verify return code'
```

Step 3 — the agent's own probe (the code the future health check will run), from the **dev agent binary extracted in A1**, copied to
`/opt/aa-test/adguard-admin-agent-new` on TEST-LB (no install, no service change):
```bash
# [LB]
sudo install -d /opt/aa-test && sudo install -m 0755 ./adguard-admin-agent-linux-amd64 /opt/aa-test/adguard-admin-agent-new
P=/opt/aa-test/adguard-admin-agent-new; $P version      # expect 7e9f6b53…
$P probe-dns --proto dot --tls-name dns-test.fournine.cloud --timeout 5s 10.0.1.175:853;                    echo "v4 dot exit=$?"
$P probe-dns --proto dot --tls-name dns-test.fournine.cloud --timeout 5s '[2a02:a469:614a:1001::175]:853'; echo "v6 dot exit=$?"
$P probe-dns --proto dot --tls-name dns-test.fournine.cloud --avoid 10.0.1.165,2a02:a469:614a:1001::165 --timeout 5s 10.0.1.175:853; echo "avoid exit=$?"
# negative controls, all must FAIL (exit 1) and print a probe-failed line:
$P probe-dns --proto dot --tls-name wrong.example.org --timeout 5s 10.0.1.175:853;  echo "wrong-name exit=$?"
$P probe-dns --proto dot --tls-name dns-test.fournine.cloud --timeout 5s 10.0.1.175:53; echo "not-tls exit=$?"
$P probe-dns --proto tcp --timeout 5s 10.0.1.175:53;  echo "tcp53 exit=$?"          # control that should PASS
```

PASS: step 2 `Verify return code: 0 (ok)` on both families; step 3 first three exit 0, the three controls behave as noted (wrong name → verification
failure; port 53 as TLS → handshake failure; plain TCP/53 passes). FAIL conditions and how to read them:
- certificate verification fails: the CA is not in TEST-LB's system store, the chain sent by AdGuard is incomplete, or the name is wrong.
  Fix the certificate/trust on the TEST hosts; do not change the probe.
- handshake fails with an ALPN-related alert only for the agent's probe (the probe offers **no** ALPN and accepts none or `dot`) while
  `openssl -alpn dot` succeeds: that is the **DoT ALPN compatibility finding** from Phase 3B. Record the exact error and openssl output;
  **do not change the agent** — it is the input to a later decision.
- timeouts: port 853 filtered between the hosts.
Restore: `sudo rm -rf /opt/aa-test/adguard-admin-agent-new` (nothing else changed). The probe never uses the VIP as a source when `--avoid` is set.

---

## 6. Evidence to collect (one folder per run)

For every test: the `dnsload report` lines for its phase; the before/after `lb-snap` directories; `journalctl -u adguard-admin-agent` and
`-u keepalived` for the window; the `config_transaction` JSON; `sha256sum` of `keepalived.conf` and `lkg.conf`; `vipmon.log`; pass/fail against the
criteria above with the observed values. Add once: `keepalived --version`, `dpkg -l keepalived ipvsadm`, kernel, the manifest from A2.1,
the sha256 of the installed agent binary on TEST-LB (`sha256sum /usr/local/bin/adguard-admin-agent` must equal the manifest's `linux/amd64`).
Redact `auth_pass`, tokens and the contents of `/etc/adguard-admin-agent/agent.key` before sharing (`lb-snap.sh` copies `keepalived.conf`, which
contains the VRRP password: **remove or mask that line** in anything you send me).

---

## 7. What counts as the Phase 4A pass

All of: T01, T03–T10, T12, T13, T16, T17 pass; T02, T11, T14, T15 behave as described with the recoveries working; no global abort occurred; no
encrypted service ever appeared in IPVS; production was not contacted or changed. A failure of keepalived itself (T04 counters or held connection,
T05 latency) is reported as a finding with the exact evidence; it does not by itself fail the agent logic but may change the design (9.1, 9.2).

---

## 8. Returning TEST-LB and TEST-DNS to their stable agent version

```bash
# [LB]
sudo ./lb-shims.sh disarm all; sudo ./lb-shims.sh remove        # removes drop-ins and /opt/aa-test; restarts the agent only
sudo systemctl stop adguard-admin-agent                          # nothing can update or reconfigure it now
sudo ./host-restore.sh /root/aa-backups/<lb archive> | tail -30  # dry run: shows the manifest and what will be removed
sudo ./host-restore.sh /root/aa-backups/<lb archive> --apply     # restores binary, agent identity (production-CA cert), state, keepalived config
/usr/local/bin/adguard-admin-agent version                       # = the stable version recorded in manifest.txt
sudo keepalived --use-file=/etc/keepalived/keepalived.conf --config-test
# If the running keepalived already matches the restored file do nothing; if only virtual_server blocks differ:
sudo systemctl reload keepalived        # keeps the VIP;   a VRRP difference needs: sudo systemctl restart keepalived   [INTERRUPTS VIP]
sudo systemctl start adguard-admin-agent
sudo systemctl is-active adguard-admin-agent keepalived; ip -br addr show dev ens33
# [DNS]
sudo ./dns-vip-lo.sh unpersist; sudo ./dns-vip-lo.sh down        # Option A: drops the VIPs from lo and restores the sysctls
sudo ./host-restore.sh /root/aa-backups/<dns archive> --apply    # only if the AdGuard config or anything else was changed
# [OPS] if the whole host state is in doubt: revert both VMs to the "pre-phase4b" snapshots instead
```

Verification: the agent's `control_plane_url` is the production manager again; the production manager shows the host online again (it never
knew anything changed except a gap); the agent version is the stable one **unless production's own auto-update then moves it to production's
shipped build, which is the normal behaviour for that fleet and not part of this test**; `/etc/keepalived/keepalived.conf` hash equals the pre-test
hash from `manifest`/archive; `ipvsadm -Ln` as before; `lsmod`/sysctl as before (modules loaded by the test stay loaded until reboot; harmless).

Dev manager teardown, when you are finished: `docker compose -p aa-dev down -v`; delete `~/aa-mtls`, `/opt/aa-dev/.env`, the NPMplus proxy host
(2.3 A), any firewall rule you added, and the archives you no longer need. The dev CA and its client key die with the volume; no production agent
ever trusted them.

---

## 9. Additional review

### 9.1 What the first live runs might change

T04/T05 may show that real keepalived resets counters or drops a held connection on reload, or that `--config-test` rejects what the agent
renders. Any of these would send the classifier back to review before Phase 4C. The agent's reload-class list is conservative on one side
(unknown → restart) and optimistic on the other (reload is assumed counter- and connection-preserving); T04 is the test of that assumption.

### 9.2 Ten-second verification window — keep fixed or make configurable?

Today: `VerifyTimeout` 10 s, polled every 500 ms, constants set in `roles/keepalived.New`, not part of the spec (so changing it never changes a
spec hash). **No change now.** Decide after T05/T10 evidence, using this rule:

- Measure reload→table-match latency (T05: ≥ 10 reloads idle, ≥ 5 under 100 qps/stream). If the maximum is ≤ 2.5 s on the 4-service table
  (4× headroom) **and** a later LAB run on a 10-service table is also within 4× headroom, **keep it fixed** — fewer knobs, nothing to
  mis-set.
- If latency grows with table size or load, make it **agent-local and bounded** (environment or flag on the agent, clamped to roughly 5–60 s,
  default 10 s, logged at start), not a manager spec field. Reasons: it is a property of the host, not of the desired state; a
  spec field would change hashes and need capability negotiation; a mis-set manager value must not be able to disable verification
  (never below the minimum, never zero).
- A longer window costs rollback latency for a bad change; a shorter one risks rolling back a good one on a busy kernel. T10 measures
  the real cost of the current value.

### 9.3 Later LAB acceptance requirements (recorded, not part of this TEST run)

1. **Multi-director failover:** two directors, VIP ownership moving on stop/kill/network loss, existing connections and sync daemon
   behaviour, no duplicate ownership, and Phase 4A transactions applied on each director in turn without both reloading at once.
2. **Incompatible standby prevention:** a standby whose agent or keepalived lacks a required capability (for example an older agent
   without `ipvs.services.v1`, or without the future `ipvs.dot-probe.v1`) must block activation of services that need it; the manager must
   not let one director run encrypted services the other cannot. Capability negotiation is per host today; this checks it per zone.
3. **Multi-backend load distribution:** ≥ 2 backends, weights, scheduler behaviour (`wlc`, `rr`), health-driven weight 0 and recovery,
   distribution measured per family and protocol.
4. **Real membership change** (add/remove a backend) under traffic with ≥ 2 backends, existing connections to the remaining backend kept,
   drains across reload and rollback with more than one backend (T07 can only prove the single-backend case).
5. DoT ALPN compatibility beyond T17's single real AdGuard Home build; ten-service IPVS tables for the window analysis in 9.2.

### 9.4 `TestConvergeInstallsIpvsadmAndModule` — what happened and what I propose

Before Phase 4A that test drove `Converge` with the `execx.Fake` runner (it was never a real-host test; it needed `/run/systemd/system` to run and
skipped otherwise), and asserted `apt-get install -y -q ipvsadm`, `modprobe ip_vs`, `sysctl -w net.ipv4.vs.backup_only=1`, `systemctl enable --now keepalived`
**and** `systemctl restart keepalived`. Phase 4A deliberately changed one of those: a first install is a *start*, not start-then-restart, and
the new transaction verifies the IPVS table, which the old fake (an empty `ipvsadm`) cannot satisfy. I therefore kept the **name and every assertion
except the restart** (now asserted absent), and moved it onto the new mocked service manager (`txnsim_test.go`) so it no longer depends on host
systemd. It is not deleted, and the original text is in git at `d3c09ed`.

I did **not** change it again here: any edit under `agent/` changes the agent version (the version is the last commit touching `agent/`) and
therefore the image you are about to test, invalidating the digest and version recorded in section 0. If you want a second, original-shaped
test kept alongside it, I will add it with the next `agent/` change. T02 above is the live counterpart: real `apt`, real `modprobe`, real
`systemctl`, and it explicitly checks "installed, module loaded, sysctl set, started once, never restarted".

### 9.5 Known risks of this procedure

- The dev manager writes zone settings into TEST-DNS's AdGuard Home (agent-less server). Backed up in 3.2; prune is off.
- T02/T11/T14/T15 interrupt the only director. There is no failover in this TEST; that is intended and recorded as a LAB requirement.
- `lb-shims.sh` replaces keepalived's `ExecReload` through a drop-in; if your distribution's reload is not `kill -HUP $MAINPID`, T08–T12 are not
  equivalent to production. The check in section 4 catches this.
- The fault wrappers can only inject what the agent sees (validator output, reload exit status, `ipvsadm -Ln` text). They do not make real
  keepalived or the kernel misbehave; T04, T05 and T15 are where the real components are tested.
