# Encrypted DNS — Phase 4B: live TEST deployment and acceptance procedure

Status: **closed with operator-approved waivers** (see `encrypted-dns-phase4b-closure.md`; T05 partial, T06–T17 waived or not executed). Revision 3: Phase 4A.1 pin and preflight evidence. Only the evidence in the closure record was run live; nothing else in this document has been run against any server.
It refines `encrypted-dns-phase4a-live-acceptance.md` for the real TEST environment. The
operator (you) runs every command by hand. Nothing deploys itself.

Scope limits, unchanged: no merge, no stable publish, no production agent update, no encrypted
service activation, no QUIC/DoQ/DoH/telemetry work. `main` stays at `7f965a56`.

Helper files referenced below live in `docs/design/live-test/` (copy that folder to each host
you work from): `env.sh`, `dnsload.py`, `lb-snap.sh`, `lb-counters-check.sh`, `lb-shims.sh`,
`host-backup.sh`, `host-restore.sh`, `dns-migration-precheck.py`, `mtls-isolation-test.sh`, `enc-baseline.sh`,
`dev-manager/`. They contain no secrets. (`dns-vip-lo.sh` of revision 1 is **removed**: TEST-DNS stays agent-managed, see 3.4.)
`dnsload.py`, `lb-shims.sh`, `lb-counters-check.sh`, `host-backup.sh`, `host-restore.sh`, `dns-migration-precheck.py` and
`mtls-isolation-test.sh` were exercised locally against stand-ins (mock DNS server, fake binaries, a scratch encrypted archive,
sample `AdGuardHome.yaml` and agent state, two throw-away CAs with a local mTLS server). `lb-snap.sh`, `enc-baseline.sh` and the
dev-manager compose file were only syntax-checked or smoke-run against a closed port: they touch systemd, `ip`, `ipvsadm`, Docker
and real DoT/DoH/DoQ endpoints, which the build sandbox does not have. **Read each script before you run it.** They are short on purpose.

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

### 0.1 Image (run 49345760648, workflow "Build and publish image", success)

| | |
|---|---|
| Built from commit | `e8042baac5e8eb3954a20d1773070fb1e4cf833a` (`org.opencontainers.image.revision`) |
| Repository | `ghcr.io/westridaz/aa` (private repository; the package needs a token with `read:packages`) |
| Tags pushed by that run | `testing-encrypted-dns` and `sha-e8042ba` |
| **Immutable digest (OCI index)** | `sha256:a39c2caf2715b19bfefaa9759737e3f5ed7308092633429f79cb2dfb80889701` |
| Pin to use | `ghcr.io/westridaz/aa@sha256:a39c2caf2715b19bfefaa9759737e3f5ed7308092633429f79cb2dfb80889701` |
| Platform | built on the runner (linux/amd64); the agent binaries inside cover amd64, arm64 and arm |

**Use the digest, not a tag.** `testing-encrypted-dns` is a moving tag: every push to the branch
re-points it, including the push that adds this document (a docs-only commit gives a new image
digest with identical agent binaries). `sha-e8042ba` is stable but still a tag. `latest` is only
ever pushed from the default branch (`main`, unchanged), so `latest` has not moved.

The digest above is taken from the job log of run 49345760648 (`pushing manifest for
...@sha256:a39c2c...`, `containerimage.digest`). The sandbox cannot query GHCR, so **step A1 below
re-verifies it from the registry** before anything else depends on it.

### 0.2 Agent version and artifacts

The agent version is `git log -1 --format=%H -- agent` (see `.github/workflows/docker.yml`): the last
commit that touched `agent/`. For this image that is **`e8042baac5e8eb3954a20d1773070fb1e4cf833a`**
(the R0 commit (web port 3000 wizard fix); it supersedes the Phase 4A.1 agent `ca4115d5…`, which is the artifact that was actually tested live, and the Phase 4A agent `7e9f6b53…` and the first Phase 4B image `sha256:9c015ba3…eac1b4`, which must **no longer be used**). It is linked into every binary
(`-X ...server.Version=`) and written to `/app/agent-bin/VERSION`.

This document adds files under `docs/` only, so **the agent version stays `e8042baa…` for as long as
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
4. **TEST-DNS is agent-managed by the production manager** (stated by you): the production agent installed AdGuard Home
   (bare metal, `/opt/AdGuardHome`), and AdGuard Home, Unbound, certificate synchronisation and direct encrypted DNS work. It is moved with
   a non-destructive re-enrolment (decision D1, 3.4). What the source proves and what only the live host can show is stated there.
5. AdGuard Home on TEST-DNS can serve DoT on 853 with a certificate for
   `dns-test.fournine.cloud` that chains to a CA in TEST-LB's system trust store. A3 and T17 check.
6. KMS is a Linux host with `python3` (3.8+) and `dig`. The traffic tool needs only Python.
7. VM snapshots are available for both TEST hosts (the `ens33` interface name suggests VMware).

---

## 1. Safety rules for the whole exercise

1. **Take a VM snapshot of TEST-LB and TEST-DNS, and run `host-backup.sh` on both, before step C.**
   The archives hold private keys and credentials (agent key, TLS private key, AdGuard password hash, the agent's persisted AdGuard
   password in clear text). `host-backup.sh` encrypts them (gpg, AES-256), writes them mode 0600 in a 0700 directory and refuses to leave a
   plaintext archive. Keep the passphrase in your password manager, never on either host. Copy archives off the hosts over an encrypted channel.
2. The dev manager is a **new** deployment: new database volume, new `SECRET_KEY`, new
   `FERNET_KEY`, new admin credentials, new CA. Nothing from the production `.env`, database,
   backups, PKI directory or provisioning tokens is reused.
3. Order matters on an already-enrolled host: **back up → stop the agent → enrol the new identity into a staging directory
   (the agent is not running) → fix the dev Server record → swap the identity directory → start.** An agent that is started with the
   production-era certificate and a new binary will be offered the production manager's shipped build and (with the default
   `AGENT_AUTO_UPDATE=true` there) pulled back down to it. The identity swap keeps `/var/lib/adguard-admin-agent` (the persisted
   specs), unlike revision 1 of this document; see 3.4.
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
#   expect: ghcr.io/westridaz/aa@sha256:a39c2caf2715b19bfefaa9759737e3f5ed7308092633429f79cb2dfb80889701  linux/amd64  rev=e8042baac5e8eb3954a20d1773070fb1e4cf833a
mkdir -p ~/aa-artifacts && cd ~/aa-artifacts
CID=$(docker create "$AA_IMAGE") && docker cp "$CID:/app/agent-bin/." ./agent-bin && docker rm "$CID"
cat agent-bin/VERSION                      # expect e8042baac5e8eb3954a20d1773070fb1e4cf833a
sha256sum agent-bin/adguard-admin-agent-linux-*     # RECORD these three values
chmod +x agent-bin/adguard-admin-agent-linux-amd64 && ./agent-bin/adguard-admin-agent-linux-amd64 version   # same value as VERSION
```

PASS: the digest and revision match exactly and `VERSION` is `e8042baa…`. **FAIL (stop): any difference.** In that case the digest in this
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

### 2.3 Reachability: dev manager behind NPMplus only

Decided: the dev manager is published at **`https://aa-dev.fournine.cloud`** through NPMplus (10.0.10.115). Plain HTTP (revision 1's option B)
is dropped. The dev database, dev CA and dev keys are new (2.2). The image is the pinned digest of run 49345760648.

```bash
# [DEV] .env  (see dev-manager/env.example)
DEV_PUBLIC_BASE_URL=https://aa-dev.fournine.cloud
DEV_TRUSTED_PROXIES=10.0.10.115/32       # only NPMplus may set X-Forwarded-*
DEV_BIND=<DEV host LAN address>          # not 0.0.0.0, not a public address
DEV_PORT=8081
```

NPMplus: one proxy host `aa-dev.fournine.cloud` → `http://<DEV host>:8081`, a valid certificate, **websockets off, no caching**, and an
**access list** that allows only the TEST hosts (10.0.1.170, 10.0.1.175, plus the clean-install VM of T02) and your workstation, and denies the
rest. This is the only change to shared infrastructure. Undo: delete the proxy host and the access list.

Network rules for the dev manager host (a firewall on the host or on the segment; record what you actually applied):

| Direction | Allow | Everything else |
|---|---|---|
| inbound `DEV_BIND:8081` | NPMplus `10.0.10.115`, your workstation | deny |
| outbound | `10.0.1.170:8443` (TEST-LB agent), `10.0.1.175:8443` (TEST-DNS agent), the clean-install VM's `:8443` (T02), the registry and DNS it needs for A1, NPMplus | deny, in particular **every production agent and the production manager** |

The two TEST hosts must resolve `aa-dev.fournine.cloud` to NPMplus and reach it on 443: check on each host with
`getent hosts aa-dev.fournine.cloud` and `curl -sS -o /dev/null -w '%{http_code}\n' https://aa-dev.fournine.cloud/api/health`
(any HTTP status proves reachability; a TLS error means the proxy certificate is not trusted by that host, so fix that, never use `-k`). The manager
reaches an agent at the **address recorded at enrolment** (an IP: 3.4 sets it to `10.0.1.170` / `10.0.1.175`).

**Compose variables, verified against the pinned image's source.** The pinned source `e8042ba` is identical to `HEAD` for
`backend frontend agent Dockerfile .github` (`git diff --stat e8042ba HEAD -- backend frontend agent Dockerfile .github` is empty). All 17
variables set in `dev-manager/docker-compose.yml` (`DATABASE_URL SECRET_KEY FERNET_KEY ADMIN_USERNAME ADMIN_PASSWORD PUBLIC_BASE_URL FRONTEND_URL
CORS_ORIGINS TRUSTED_PROXIES AGENT_AUTO_UPDATE AUTO_UPDATE_ENABLED AUTO_UPDATE_DEFAULT DEFAULT_PRUNE SYNC_INTERVAL_SECONDS OIDC_ENABLED
HA_COMPAT_ENABLED METRICS_TOKEN`) are real fields of `app/config.py:Settings`, and `Settings()` instantiated with them. The settings class ignores
unknown variables (`extra='ignore'`): **a misspelt variable is silently ignored**, so the compose file lists only names that exist. Startup
validation (`config_problems`) was also run with representative values and returned no problems; it rejects a placeholder or short
`SECRET_KEY` (< 32 characters), an invalid or empty `FERNET_KEY`, `ADMIN_PASSWORD=admin`, `CORS_ORIGINS` containing `*`, and a
`SYNC_INTERVAL_SECONDS` that is not longer than `ADGUARD_TIMEOUT_SECONDS`. Defaults that matter: `AGENT_AUTO_UPDATE` and `AUTO_UPDATE_ENABLED` default to **true**
and `DEFAULT_PRUNE` to false: the compose file sets the first two to `"false"` explicitly. Confirm at runtime (A2.3b below).

### 2.4 Isolation checks (all read-only for production)

```bash
# A2.1 [DEV] the manager is the pinned image and serves its own agent build
docker inspect aa-dev-manager --format '{{.Image}} {{.Config.Image}}'
curl -s "$DEV_PUBLIC_BASE_URL/api/agents/download/manifest"
#   expect: "version":"e8042baac5e8eb3954a20d1773070fb1e4cf833a" and three linux/* entries. Record sha256 + size.

# A2.2 [DEV] separate data
docker volume ls | grep aa_dev_data          # the dev volume exists
docker inspect aa-dev-manager --format '{{json .Mounts}}'   # exactly one mount: aa_dev_data -> /data
#   and: it is not the production volume (compare the name and a `docker volume inspect` mountpoint).

# A2.3 sign in at $DEV_PUBLIC_BASE_URL with DEV_ADMIN_USERNAME / DEV_ADMIN_PASSWORD
#   expect: no servers, no hosts, no zones, no tokens, no users except yours.
# A2.3b [DEV] the update switches really are off in the running container (not just in the compose file)
docker exec aa-dev-manager env | grep -E '^(AGENT_AUTO_UPDATE|AUTO_UPDATE_ENABLED|AUTO_UPDATE_DEFAULT|DEFAULT_PRUNE|OIDC_ENABLED|HA_COMPAT_ENABLED)='
#   expect: all six "=false". Also in the UI settings page, if it shows them: no automatic update.
```

**A2.4 — negative test: an agent enrolled in another manager refuses the dev manager's client certificate.** Run it BEFORE enrolling
anything, against TEST-LB (and again against TEST-DNS), while both still trust the production CA.

A plain `curl` failure proves nothing here: it fails equally when *curl* rejects the agent's server certificate (the agent's certificate is not
signed by the dev CA), which says nothing about whether the *agent* rejects the dev client certificate. The check below makes the client trust
the agent's own CA, so the server certificate verifies, and only then looks at what the agent does with the dev client certificate.

```bash
# [OPS]/[DEV]  get each agent's PUBLIC CA certificate (ca.crt is a public certificate; never copy agent.key)
ssh test-lb 'sudo cat /etc/adguard-admin-agent/ca.crt' > ~/aa-mtls/lb-agent-ca.crt
ssh test-dns 'sudo cat /etc/adguard-admin-agent/ca.crt' > ~/aa-mtls/dns-agent-ca.crt
# dev client material from the dev manager (throw-away; deleted in section 8)
mkdir -p ~/aa-mtls && chmod 700 ~/aa-mtls
for f in ca.crt client.crt client.key; do docker cp aa-dev-manager:/data/pki/$f ~/aa-mtls/$f; done; chmod 600 ~/aa-mtls/*
# the two CAs must differ
openssl x509 -in ~/aa-mtls/lb-agent-ca.crt -noout -fingerprint -sha256
openssl x509 -in ~/aa-mtls/ca.crt          -noout -fingerprint -sha256        # must NOT be equal
# the isolation test (needs only openssl; read docs/design/live-test/mtls-isolation-test.sh first)
./mtls-isolation-test.sh selftest                       # once, anywhere: proves the checker itself (prints SELFTEST OK)
./mtls-isolation-test.sh check 10.0.1.170:8443 ~/aa-mtls/lb-agent-ca.crt  ~/aa-mtls/client.crt ~/aa-mtls/client.key
./mtls-isolation-test.sh check 10.0.1.175:8443 ~/aa-mtls/dns-agent-ca.crt ~/aa-mtls/client.crt ~/aa-mtls/client.key
```

What the checker does: `openssl s_client -verify_ip <agent IP> -verify_return_error` with the agent's own CA, then sends
`GET /v1/info`. It classifies the outcome:

| Output | Meaning | Verdict |
|---|---|---|
| `Verification: OK` **and** a TLS alert `unknown ca` / `bad certificate` / `certificate unknown` after the dev client certificate is presented | the client trusted the agent's server certificate, and **the agent rejected the dev client certificate** | **PASS** (dev cert) |
| `Verification: OK` and alert `certificate required` when **no** client certificate is offered | the agent demands a client certificate (mTLS is enforced) | **PASS** (no cert) |
| any `HTTP/1.x 200` / JSON body with the dev client certificate | the agent accepted the dev manager | **FAIL**: stop, nothing may be enrolled |
| the client's own verification failed (no `Verification: OK`; wrong SAN, expired, unreachable) | the client refused the server: **no evidence about the agent's behaviour** | **INVALID**: fix the input (wrong CA file or address) and rerun; never count as a pass |

Observed locally with the self-test server (a Go agent was not available in the sandbox): dev-style certificate → `Verification: OK` then
`tlsv1 alert unknown ca` (alert 48); no certificate → `tlsv13 alert certificate required` (alert 116); a certificate from the agent's own CA → HTTP 200. The
exact wording of the **live agent** is not yet observed; the pass criteria above depend on the alert and on `Verification: OK`, not on that
wording. Optional server-side corroboration while you run it, on the agent host: `journalctl -u adguard-admin-agent --since "-2 min" | grep -iE 'tls|certificate'`.
Go's server log for a rejected client certificate normally contains `tls: failed to verify certificate: x509: certificate signed by unknown authority`
(the **agent** rejected the client); `remote error: tls: bad certificate` or `unknown certificate authority` appear on the *client* side of a refused handshake
and are not by themselves proof. Treat the journal as supporting evidence only; the exact agent log text is unverified.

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
ip -br addr; ss -lntup | grep -E ':(53|80|443|853|5335) ' ; systemctl is-active adguard-admin-agent AdGuardHome unbound 2>&1
/usr/local/bin/adguard-admin-agent version 2>&1
sudo grep -E 'control_plane_url|agent_id|name|listen|address' /etc/adguard-admin-agent/agent.json
sudo ./dns-migration-precheck.py --dev-expose-web yes --dev-web-port 80   # 3.4 step M1: read-only; prints NO CHANGE EXPECTED or CHANGES WOULD OCCUR
# [OPS] who currently manages TEST-LB? Its recorded address and the manager URL are in /etc/adguard-admin-agent/agent.json on the LB
sudo cat /etc/adguard-admin-agent/agent.json | grep -E 'control_plane_url|agent_id|name'   # [LB]
```

Choose the VRRP router id for the TEST zone from values **not** seen in the capture (and not the
production balancers' ids). Both address-family instances use the same `virtual_router_id`
(`keepalived.go` renders `s.RouterID` for each). This document uses **165**; change it if 165 is
taken.

### 3.2 Backups and snapshots (before any change)

Everything below that holds a private key or a credential is encrypted by the script. Run as root; the passphrase is asked twice (or use
`AA_BACKUP_PASSFILE=<0600 file>` that you delete afterwards). Archives, manifests and hashes are mode 0600 in a 0700 directory.

```bash
# [LB]
sudo PROFILE=lb  ./host-backup.sh /root/aa-backups
# [DNS]   whole AdGuard Home install, certificates, certificate receiver, Unbound, units, the restricted SSH authorisation, agent
sudo PROFILE=dns ./host-backup.sh /root/aa-backups
#   optional on DNS: AA_AGH_DATA=0 leaves /opt/AdGuardHome/data (query log, statistics) out; the binary and AdGuardHome.yaml stay in
#   expect: "<archive>: OK" on the .sha256 line; "present:/absent:" counts; absent.txt lists paths that do not exist on this host.
scp /root/aa-backups/* <off-box location>      # archive + .sha256 + .manifest.txt + .hashes.txt; keep the passphrase elsewhere
# [OPS] take VM snapshots of TEST-LB and TEST-DNS (no memory), named "pre-phase4b".
```

What each profile holds:

| Asset | Where (TEST-DNS unless marked) | Profile |
|---|---|---|
| AdGuard Home **installation**: binary, `AdGuardHome.yaml` (configuration, credentials, DoT/DoQ/DoH `tls:` section), `data/` | `/opt/AdGuardHome/` (`AdGuardHome.yaml` is the configuration file) | dns |
| Local TLS certificate and private key | `/etc/adguardhome/certs/fullchain.pem`, `/etc/adguardhome/certs/privkey.pem` | dns |
| Certificate receiver and its hostname file | `/usr/local/sbin/adguard-cert-deploy`, `/etc/adguardhome/cert-deploy-hostname` (the whole `/etc/adguardhome` is archived) | dns |
| Restricted SSH authorisation for the receiver (forced command / `authorized_keys` entry, sudoers or unit that mention `adguard-cert-deploy`) | found by the script with `grep -rIl adguard-cert-deploy` under `/root/.ssh /home/*/.ssh /etc/ssh /etc/sudoers* /etc/systemd/system /etc/cron.d`; the manifest lists their modes | dns |
| Unbound | `/etc/unbound`, `/etc/default/unbound`, drop-ins; `unbound-checkconf` output is stored | dns |
| Systemd units | `AdGuardHome.service{,.d}`, `unbound.service.d`, agent unit and drop-ins | dns, lb |
| Enrolment identity | `/etc/adguard-admin-agent/` (`agent.key`, `agent.crt`, `ca.crt`, `agent.json`) | dns, lb |
| Persisted specifications, status, drain state, LKG/journal | `/var/lib/adguard-admin-agent/` | dns, lb |
| Agent binary (stable build) | `/usr/local/bin/adguard-admin-agent` | dns, lb |
| Loopback-VIP sysctls | `/etc/sysctl.d/90-adguard-admin-ipvs.conf` | dns, lb |
| Keepalived configuration and drop-ins, IPVS boot files | `/etc/keepalived`, `/etc/systemd/system/keepalived.service.d`, `/etc/modules-load.d/adguard-admin-ipvs.conf`, `/etc/sysctl.d/91-adguard-admin-ipvs-director.conf` | lb |
| Live state, information only | `ipvsadm-save`, `ip addr`, `ss` listeners, units' `MainPID` and start times, package versions, `lsmod`/sysctl | manifest |
| SHA-256 of every config/key/unit file (no contents) | `<name>.hashes.txt`, readable without the passphrase | both |
| Paths that did **not** exist | `absent.txt` | restore removes them again if named |

**Backup verification (mandatory):** `sha256sum -c` the archive; decrypt a **copy** on a scratch machine (`gpg -d … | tar -tzf -`) and read
`present.txt` and `manifest.txt`; on DNS confirm that `opt/AdGuardHome/AdGuardHome.yaml`, `etc/adguardhome/certs/fullchain.pem`,
`usr/local/sbin/adguard-cert-deploy`, `etc/adguardhome/cert-deploy-hostname`, `etc/unbound` and the SSH-authorisation file are present; compare
`agent.json` (`agent_id`, `name`) with the live file. A backup you have not read back is not a backup. If the cert-receiver authorisation is not
found by the grep (the manifest says so), find it by hand **before** step C and add it with `AA_EXTRA="<path>"`.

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

The `.env` copy is required: the manager's built-in backups deliberately omit `SECRET_KEY` and `FERNET_KEY`, and without `FERNET_KEY` the stored CA
key and agent secrets cannot be decrypted. These dev backups contain the dev CA key and secrets: keep them mode 0600 and off shared locations.
Restore of the dev manager: `docker compose -p aa-dev down` (not `-v`), restore the volume tar into `aa-dev_aa_dev_data` with the same
`busybox tar xzf`, restore `.env`, `up -d`. To destroy it completely: `docker compose -p aa-dev down -v`.

### 3.3 Create the TEST zone in the dev manager

**Zones → new zone** `aa-test`: mode **IPVS**; VIP `10.0.1.165/24`; IPv6 VIP `2a02:a469:614a:1001::165/64`; VRRP router id `165` (or the free id found in
A3); scheduler `wlc`. Leave everything else at its default. (IPVS zones render the legacy ports × protocols form: port 53, UDP and TCP.)
TEST-DNS is **not** added by hand: it arrives through its provisioning token (3.4). Keep the zone free of lists, filters and rewrites for this test.

### 3.4 Decision D1 — TEST-DNS stays agent-managed: non-destructive re-enrolment

You have stated that TEST-DNS was provisioned by the production agent, that you prefer to keep agent management, and that no separate loopback
VIP script is wanted. The source was read to decide whether the existing AdGuard Home can move to the dev manager without a wipe or reinstall.
**Conclusion: yes, a re-enrolment is non-destructive provided the conditions in 3.4.2 hold, and `dns-migration-precheck.py` tells you before
anything is touched whether they do.** Everything below is from the pinned source (`e8042ba`); the items marked *live-only* cannot be proven from here.

#### 3.4.1 What the source shows

| Question | Finding (file) |
|---|---|
| What does enrolment write? | `agent/internal/enroll` writes **only** the identity files in the config dir: `agent.key`, `agent.crt`, `ca.crt`, `agent.json`. It **refuses to run if `agent.crt` already exists** in that dir. Hence enrol into a **staging** `--config-dir`, then swap. |
| What survives? | The desired specs, status and applied hashes live in `/var/lib/adguard-admin-agent/{desired,status}/` (mode 0600; `desired/adguard.json` holds the AdGuard admin password in **clear text**; this is why the backup is encrypted). Enrolment does not touch that directory. On start, `roles.Manager.Load` re-reads them and re-converges **before any manager pushes**. |
| What does the agent change in AdGuard Home? | Only `dns.bind_hosts`, `dns.port` and `http.address` in `/opt/AdGuardHome/AdGuardHome.yaml` (`aghyaml.ApplyFile`, which re-serialises the YAML with yaml.v3 **and restarts AdGuard**) and **only when they differ** from the spec (`sameBinds`). It never writes `tls:` (DoT/DoQ/DoH), upstreams or certificates. Unbound and `adguard-cert-deploy` are not referenced anywhere in the agent or in the manager's sync: the receiver and Unbound are untouched by construction. |
| Install/wizard? | If the binary exists at `/opt/AdGuardHome`, nothing is installed; if `AdGuardHome.yaml` exists, no setup wizard runs. A wrong `install_method` (e.g. `docker` for a bare-metal install) would start a second AdGuard in a container: it must be `bare_metal`. |
| Credentials | After `enable --now AdGuardHome` the agent logs in with the spec's `admin_username` / `admin_password`. If that is rejected it fails ("configured before this agent managed it") **unless** the spec carries `admin_password_hash`, in which case it **overwrites the user's hash** in the YAML. The token supplies a password but no hash, so a wrong password means an error, not an overwrite. |
| What the new manager will send | `hosts.adguard_spec`: `web_bind` 0.0.0.0 if the Server's *expose web UI* else 127.0.0.1, `web_port` (the Server's field, default **3000**; TEST-DNS uses **80**), `dns_bind ["0.0.0.0"]`, `dns_port` 53 for an IPVS zone, `install_method`, `admin_username`, `admin_password`. The token **hard-codes `admin_username = "admin"`** and `http_port = 3000`. The manager sends a spec only when its hash differs from `/v1/info` `desired_hashes`. |
| What the manager's sync writes into AdGuard | rewrites always; upstreams, filtering, settings, clients, DHCP **only** when the matching `manage_*` flag is on (all default **off**), and `prune` defaults off. There is no `/control/tls` call anywhere. |
| Loopback VIP | The `ipvs_backend` role adds the VIP to `lo` (IPv6 with `nodad`) and owns `/etc/sysctl.d/90-adguard-admin-ipvs.conf` (`arp_ignore=1`, `arp_announce=2`). Its persisted spec keeps working across a re-enrolment; the dev manager re-sends an equal spec once the host is an enabled backend of an IPVS zone with a VIP (same hash, so no change). |
| Auto-created records | `reconcile_hostname_records` registers a hostname rewrite only for servers whose URL host is a **name**; use the IP (`10.0.1.175`) as the connect address and none is created. |
| Production manager afterwards | After the identity swap the agent trusts only the dev CA, so production's mTLS calls to the agent are refused (it shows offline). If production **also** has a direct URL to this AdGuard (not through the agent) it would keep syncing: check, see M0. |

#### 3.4.2 Conditions for a non-destructive migration (all must hold)

1. `/var/lib/adguard-admin-agent` is **kept**; only the identity files are replaced (revision 1's "move the state aside" would have dropped the
   persisted password and every applied hash, and is wrong for TEST-DNS).
2. The dev **Server record equals the real installation before the agent starts**: username, password, web port, expose-web-UI, DNS port, `install_method=bare_metal`,
   and all `manage_*` and `prune` off. Hence: enrol **without** starting the agent, correct the Server record, only then start.
3. The binds the manager will send equal what is already in `AdGuardHome.yaml` (`http.address` ∈ {`0.0.0.0:<port>`, `127.0.0.1:<port>`}, `dns.bind_hosts` = `["0.0.0.0"]`,
   `dns.port` = 53). If not, the first reconcile rewrites the YAML and **restarts AdGuard Home** (DoT/DoQ/DoH and plain DNS drop for the restart; the YAML is
   re-serialised). That is the one real limitation: a host with specific bind addresses (e.g. only `10.0.1.175` and the VIP) cannot be expressed by the manager.
4. *live-only:* yaml.v3 re-serialisation fidelity (comments, ordering) of `aghyaml.ApplyFile` could not be run here (Go modules cannot be downloaded in the sandbox);
   under condition 3 it is never invoked. The acceptance below proves that by hash.

#### 3.4.3 If a condition cannot be met: the limitation and the safest temporary alternative

Limitation: the manager cannot express arbitrary binds; moving such a host necessarily rewrites `AdGuardHome.yaml` and restarts AdGuard Home once.
**Safest alternative (recommended in that case):** do **not** re-enrol TEST-DNS. Leave it managed by production (its persisted `ipvs_backend` state keeps the
`lo` VIPs and sysctls) and register it in the dev manager as an **agent-less server** (URL + credentials, **every `manage_*` and `prune` off**) so the zone
has a backend. The dev manager then touches nothing on TEST-DNS except what the IPVS data path needs, and the production agent remains the single configuration
manager of the host; the cost is that the dev manager cannot start/stop anything there, and both managers can reach AdGuard (dev only reads, because all
sync flags are off, but the Server's rewrites are always pushed: keep the zone's rewrite list empty). Say which you choose before step C.

#### 3.4.4 Migration steps (do not run until the precheck says NO CHANGE EXPECTED)

```bash
# M0 [OPS] production side: make sure production has no direct URL to TEST-DNS's AdGuard (UI: Servers → TEST-DNS: it should be an "agent" server, URL via /v1/adguard/api)
#          and note its auto-update setting for this agent. Do not change anything in production.

# M1 [DNS] read-only precheck. Prints what AdGuardHome.yaml says, what is persisted, what the dev manager will send. No password/hash is printed.
sudo ./dns-migration-precheck.py --dev-expose-web yes --dev-web-port 80   # or "no", whatever the live yaml has; the verdict must be: NO CHANGE EXPECTED
#   stop here on "CHANGES WOULD OCCUR" and read each listed line; 3.4.3 applies.
#   the output also tells you the username, listen address and name to reuse below.

# M2 [DNS] baseline of the services that must survive. Record MainPID and hashes.
systemctl show AdGuardHome unbound -p MainPID -p ActiveEnterTimestamp
sha256sum /opt/AdGuardHome/AdGuardHome.yaml /etc/adguardhome/certs/fullchain.pem /usr/local/sbin/adguard-cert-deploy /etc/adguardhome/cert-deploy-hostname \
          /etc/sysctl.d/90-adguard-admin-ipvs.conf | tee ~/aa-evidence/dns-hashes-before.txt
sudo unbound-checkconf; ip -br addr show dev lo; sysctl net.ipv4.conf.all.arp_ignore net.ipv4.conf.all.arp_announce
sudo sha256sum /var/lib/adguard-admin-agent/desired/*.json | cut -c1-16,65- ; ls -l /var/lib/adguard-admin-agent/status
# [KMS] encrypted-DNS baseline direct to TEST-DNS (never the VIP). DoQ needs a client; SKIP is not a pass.
./enc-baseline.sh before-migration
```

```bash
# M3 [DEV] create the provisioning token: Provisioning → + Provision new host: name test-dns, zone aa-test, role **backend**, connect address 10.0.1.175 (an IP),
#          agent port 8443, install method **bare metal**, expose web UI as M1 said, admin password = the EXISTING AdGuard password.
#          The password is in /var/lib/adguard-admin-agent/desired/adguard.json (field admin_password) on TEST-DNS: read it there and type it into the form
#          from a password manager; do NOT echo it into a terminal log or chat. auto-update OFF, prune OFF.
#          The token hard-codes the username "admin": if M1 showed another username it is corrected in M5.

# M4 [DNS] enrol into a staging directory with the agent STOPPED. Nothing is started and nothing in /etc/adguard-admin-agent is touched yet.
sudo systemctl stop adguard-admin-agent                                  # AdGuard Home, Unbound and the lo VIP keep running (they are not children of the agent)
sudo install -d -m 0755 /opt/aa-test && sudo curl -fsSL https://aa-dev.fournine.cloud/api/agents/download/linux/amd64 -o /opt/aa-test/adguard-admin-agent-new && sudo chmod 755 /opt/aa-test/adguard-admin-agent-new
sha256sum /opt/aa-test/adguard-admin-agent-new                           # must equal the manifest's linux/amd64 from A2.1
sudo /opt/aa-test/adguard-admin-agent-new enroll --url https://aa-dev.fournine.cloud --token <dev token> \
     --listen <listen from M1> --address 10.0.1.175 --name test-dns \
     --config-dir /etc/adguard-admin-agent.dev --state-dir /tmp/aa-enroll-scratch
#   (--config-dir/--state-dir are global flags of the binary: place them as `adguard-admin-agent --help` shows. The scratch state dir is deliberate: from the
#   source, enrolment writes only the four identity files, and a scratch dir guarantees the real state cannot be touched. Verify with the next line.)
sudo ls -l /etc/adguard-admin-agent.dev; sudo sha256sum /var/lib/adguard-admin-agent/desired/*.json | cut -c1-16,65-   # identical to M2: untouched
#   Enrolment makes the dev manager create the Agent and Server and fire a first reconcile: it cannot reach the agent (not running) and sends nothing. That is expected.

# M5 [DEV] correct the Server record BEFORE the agent runs (Servers → test-dns → edit):
#   username = the one from M1; password = the existing one; **web port 80** (the provisioning token and the Server default are 3000: this field MUST be changed, otherwise the first reconcile rewrites `http.address` to `:3000` and restarts AdGuard) and expose-web-UI as M1; DNS port 53; install method bare metal;
#   IPv6 address 2a02:a469:614a:1001::175; manage upstreams/filtering/settings/clients/DHCP all OFF; prune OFF; zone aa-test; connect address 10.0.1.175.
#   Re-run in the dev UI "test connection" only after the agent is up. Re-check the Server record against the M1 output line by line.

# M6 [DNS] swap the identity, keep the state, keep the old identity for rollback, start
sudo mv /etc/adguard-admin-agent /etc/adguard-admin-agent.stable-bak
sudo mv /etc/adguard-admin-agent.dev /etc/adguard-admin-agent
# the agent binary: keep the stable build (no binary swap on TEST-DNS; auto-update is off in the dev manager). If its version cannot talk to the dev manager, say so and stop.
sudo systemctl start adguard-admin-agent && journalctl -u adguard-admin-agent -f
```

Expected acceptance (the migration is **not accepted** unless every line holds; record each value):

| Check | Expected | How |
|---|---|---|
| AdGuard Home was not restarted | same `MainPID` and `ActiveEnterTimestamp` as M2 | `systemctl show AdGuardHome -p MainPID -p ActiveEnterTimestamp` |
| `AdGuardHome.yaml` unchanged | identical SHA-256 to `dns-hashes-before.txt` (this includes the whole `tls:` section) | `sha256sum` |
| Credentials preserved | the agent's status for the adguard role is ready, not "credentials rejected"; the AdGuard UI still accepts the old password | `aa /v1/info` (3.5 helper, against `10.0.1.175`); UI login |
| Unbound untouched | same `MainPID`; `unbound-checkconf` OK; `/etc/unbound` hashes as in the backup | as above |
| Certificate receiver untouched | `adguard-cert-deploy`, `cert-deploy-hostname`, `fullchain.pem`, `privkey.pem` hashes identical; the restricted SSH authorisation file unchanged | `sha256sum`, `stat` |
| Loopback VIPs continuously present | `lo` carries `10.0.1.165/32` and `2a02:a469:614a:1001::165/128` in `ip monitor address` with **no delete event** across the whole step; sysctl file hash unchanged | `ip monitor address` running through M6 |
| Backend loopback VIP managed by the dev manager | after the first dev push `desired/ipvs_backend.json` hash equals the dev manager's spec for this host | `aa /v1/info \| jq .desired_hashes` vs. the zone |
| Encrypted DNS as before | `enc-baseline.sh after-migration` has the same PASS/FAIL/SKIP set as `before-migration`; DoT/DoH (and DoQ if a client exists) answer | `diff <(cut -d' ' -f1,2 before) <(cut -d' ' -f1,2 after)` |
| No competing manager | production shows the agent offline; the dev manager is its only client | production UI; `journalctl -u adguard-admin-agent` has no 403/TLS rejects from a second client after the swap |
| Dev sync wrote nothing unwanted | `AdGuardHome.yaml` hash identical (above) after **three** reconcile cycles | `sha256sum` again after ≈ 3 min |

Failure of any line: **stop**, do not start T-tests, and roll back (below). A changed `AdGuardHome.yaml` hash or a different `MainPID` means a condition of 3.4.2 was not met.

Rollback of the migration (agent only; AdGuard/Unbound are not touched): `sudo systemctl stop adguard-admin-agent; sudo mv /etc/adguard-admin-agent /etc/adguard-admin-agent.dev-failed;
sudo mv /etc/adguard-admin-agent.stable-bak /etc/adguard-admin-agent; sudo systemctl start adguard-admin-agent` (state was kept, so the production-era specs are
still there). Then `host-restore.sh` (agent paths only by default) if anything else is in doubt. The dev manager's Server record can stay or be deleted.

### 3.5 Enrolling TEST-LB (identity swap, state kept, then the test binary)

TEST-LB is also managed by the production agent today (A3 says which version). It uses the same order as TEST-DNS: **enrol into a staging directory while the
agent is stopped, swap the identity, keep `/var/lib/adguard-admin-agent`, then swap the binary and start.** Create the dev token: **Provisioning → + Provision new host**:
name `test-lb`, zone `aa-test`, role **balancer**, connect address `10.0.1.170`, agent port `8443`, VRRP priority `150`, auto-update **off**.
Do **not** use the `install.sh` one-liner on a host that already has an agent: it enrols into the live config dir (refused while `agent.crt` exists), writes the unit and
starts the agent at once.

```bash
# [LB]  host already running a stable production agent
sudo systemctl stop adguard-admin-agent                    # a stopped agent cannot be updated or reconfigured; keepalived keeps running from /etc/keepalived/keepalived.conf
sudo install -d -m 0755 /opt/aa-test
sudo curl -fsSL https://aa-dev.fournine.cloud/api/agents/download/linux/amd64 -o /opt/aa-test/adguard-admin-agent-new && sudo chmod 755 /opt/aa-test/adguard-admin-agent-new
sha256sum /opt/aa-test/adguard-admin-agent-new             # must equal the manifest's linux/amd64 (A2.1)
/opt/aa-test/adguard-admin-agent-new version               # expect e8042baac5e8eb3954a20d1773070fb1e4cf833a
sudo /opt/aa-test/adguard-admin-agent-new enroll --url https://aa-dev.fournine.cloud --token <dev token> --listen <same as agent.json> \
     --address 10.0.1.170 --name test-lb --config-dir /etc/adguard-admin-agent.dev --state-dir /tmp/aa-enroll-scratch
sudo mv /etc/adguard-admin-agent /etc/adguard-admin-agent.stable-bak        # also in the 3.2 archive
sudo mv /etc/adguard-admin-agent.dev /etc/adguard-admin-agent
sudo cp -p /usr/local/bin/adguard-admin-agent /usr/local/bin/adguard-admin-agent.stable-bak     # the agent's self-update keeps NO backup of the old binary
sudo install -m 0755 /opt/aa-test/adguard-admin-agent-new /usr/local/bin/adguard-admin-agent.new && sudo mv /usr/local/bin/adguard-admin-agent.new /usr/local/bin/adguard-admin-agent
/usr/local/bin/adguard-admin-agent version                  # expect e8042baac5e8eb3954a20d1773070fb1e4cf833a
sudo grep control_plane_url /etc/adguard-admin-agent/agent.json   # expect the DEV manager URL
# [LB] watch the first start in a second terminal:  journalctl -u adguard-admin-agent -f ; journalctl -u keepalived -f ; ip monitor address
sudo systemctl start adguard-admin-agent && systemctl is-active adguard-admin-agent
# host with NO agent at all: use the dev one-liner instead (curl -fsSL "https://aa-dev.fournine.cloud/api/provision/<token>/install.sh" | sudo bash)
```

**Expected on the first start, not a defect:** the new agent loads the **persisted production-era keepalived spec** from the kept state directory and converges it through the
Phase 4A transaction *before* the dev manager pushes anything. The Phase 3A renderer change (TCP-probe/`misc_path` rendering) can make that first transaction a
**service-only reload** even though nothing in the zone changed (`config_transaction.class = reload`, `result = verified`, VIPs not moved). Then the dev manager's own
spec arrives: a different VRRP password or router id than the production-era configuration makes **that** change restart-class (an announced VIP interruption). Mark both in
the traffic log; do not start any T-test until the host settled (two identical `unchanged` reconciles).

Then `[DEV]`: the TEST-LB host appears under Hosts; fetch status with the dev client certificate:

```bash
# [DEV]/[OPS] helper used by every test below   (AAHOST defaults to TEST-LB; export AAHOST=10.0.1.175 for TEST-DNS)
aa() { curl -sS --max-time 10 --cacert ~/aa-mtls/ca.crt --cert ~/aa-mtls/client.crt --key ~/aa-mtls/client.key "https://${AAHOST:-10.0.1.170}:8443$1"; }
aa /v1/info | jq '{agent_version, arch, capabilities}'
#   expect agent_version = e8042baa…; capabilities contains "ipvs.services.v1" and does NOT contain "ipvs.dot-probe.v1"
aa /v1/keepalived | jq '.. | objects | select(has("config_transaction")) | .config_transaction'
```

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

### T02 — First install on a clean, separate VM (real package, kernel-module and first-install behaviour) [separate host; does not touch TEST-LB]

This is the live evidence for what `TestConvergeInstallsIpvsadmAndModule` asserts only against a mocked service manager (see 9.4; the test is retained unchanged in
the repository). Revision 1 purged the working TEST-LB; that is **withdrawn**. The first install runs on a **separate clean VM** (or an isolated clone) so the working
TEST-LB, its VIPs and its VRRP identity are never at risk.

**Isolation guard (all must be true before the VM is powered on; record each):**
1. Source of the VM: a fresh install of the same distribution and architecture as TEST-LB, **without keepalived, ipvsadm and without any agent** (preferred), or a clone of a
   template taken before those were installed. **Never boot a clone of TEST-LB**: it carries TEST-LB's agent key and certificate (identity `10.0.1.170`), its
   keepalived configuration and its VIP/VRRP identity, and would advertise `10.0.1.165` / `::165` with `virtual_router_id` 165 against the live director.
2. If a clone of TEST-LB is unavoidable: power it on **only with its virtual NIC disconnected or on an isolated host-only network**; before connecting anything, delete
   `/etc/adguard-admin-agent`, `/var/lib/adguard-admin-agent`, `/etc/keepalived`, the agent unit, change the hostname and machine-id, and remove its addresses. Do not reconnect it to the TEST VLAN until
   `systemctl is-enabled keepalived` is `disabled`/not found and `ip -br addr` shows none of 10.0.1.170, 10.0.1.165, `…::170`, `…::165`.
3. Separate spare addresses: `<CLEAN-IP4>` and `<CLEAN-IP6>` on the TEST VLAN (or an isolated segment that KMS and TEST-DNS can reach), never 10.0.1.170 or `…::170`.
4. **Distinct VIP pair and VRRP id**: a second dev zone `aa-clean` with its own VIPs `<CLEAN-VIP4>` / `<CLEAN-VIP6>` (not 10.0.1.165 / `…::165`) and a `virtual_router_id` that is **neither 165 nor
   any id seen in the A3 capture** (`tcpdump -ni <if> 'ip proto 112 or ip6 proto 112'` for 12 s on the segment before first start; record the ids). Use a different VRRP password (the dev manager generates one per zone).
5. A throw-away backend: either TEST-DNS as a second backend of `aa-clean` is **not** allowed (a host belongs to one zone); use a small DNS stub VM (`dnsmasq`, wildcard address) or an
   isolated AdGuard instance with its own address. The zone `aa-clean` has no relation to TEST-DNS's zone.
6. The dev manager's outbound rule (2.3) includes the clean VM's `:8443`; the NPMplus access list includes its address.
7. The clean VM's address range and VIPs do not appear in any existing zone of the dev manager or in production.

```bash
# [CLEAN VM]  record the starting point
dpkg -l keepalived ipvsadm 2>&1 | tail -2        # expect: no packages found
lsmod | grep '^ip_vs' || echo "ip_vs not loaded"
ls /etc/keepalived /etc/modules-load.d/adguard-admin-ipvs.conf 2>&1 | head
# [DEV] create the token (role balancer, zone aa-clean, connect address <CLEAN-IP4>, priority 150), then on the clean VM — no agent exists, so the one-liner is right:
curl -fsSL "https://aa-dev.fournine.cloud/api/provision/<token>/install.sh" | sudo bash
journalctl -u adguard-admin-agent -f
```

Expected in order (within about one reconcile, 30–60 s after the spec arrives):
1. `installing the keepalived package` then `installing the ipvsadm package`; `dpkg -l keepalived ipvsadm` shows both installed (record the versions).
2. `/etc/modules-load.d/adguard-admin-ipvs.conf` contains `ip_vs`; `lsmod | grep ^ip_vs` shows `ip_vs` (scheduler modules load on demand); `sysctl net.ipv4.vs.backup_only` = 1;
   `/etc/sysctl.d/91-adguard-admin-ipvs-director.conf` exists.
3. `systemctl enable --now keepalived` is the **only** service command: `journalctl -u keepalived` shows one start and **no** stop/restart.
4. `keepalived.conf` equals `lkg.conf` (`sha256sum`), `lkg.json` holds the same sha, no `txn.json`, no `.candidate-*` files next to `keepalived.conf`;
   `config_transaction.result = verified`, `class = start`.
5. `ipvsadm -Ln` lists a UDP and a TCP service on `<CLEAN-VIP4>:53` and `[<CLEAN-VIP6>]:53`, scheduler `wlc`, real server of the stub backend with `Route` forwarding.
   The VIPs are on the clean VM's interface (on exactly this node); **`ip -br addr` on TEST-LB is unchanged, `ipvsadm -Ln` on TEST-LB is unchanged, and no VRRP advertisement with vrid 165 comes from the clean VM** (`tcpdump` on TEST-LB for the whole test).
6. No service on 443/853/8853.

FAIL: any of 1–6 differs; a restart on first install; the agent reports `verified` while `ipvsadm -Ln` disagrees; the package manager fails and the agent does not report it; **any
sign that the clean VM and TEST-LB share a VIP or a VRRP identity (abort immediately: power the clean VM off)**. Record apt output and the verbatim status. Note what the Debian
keepalived package does at install time (it normally tries to start without a config and fails): that is a package behaviour, not an agent defect, but record it.
Restore: delete the VM (or revert its snapshot) and the `aa-clean` zone and token. Nothing on TEST-LB, TEST-DNS or production is involved.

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

(a) Clean reboot; (b) hard reset with a transaction in flight. If you reboot TEST-DNS, its agent re-applies the persisted `ipvs_backend` spec at start (the loopback VIPs and sysctl file come back through the agent, no manual unit); verify with
`ip -br addr show dev lo` and `sysctl net.ipv4.conf.all.arp_ignore` after boot and run `enc-baseline.sh after-reboot` from KMS. A TEST-LB reboot needs nothing extra.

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
P=/opt/aa-test/adguard-admin-agent-new; $P version      # expect e8042baa…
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
# [DNS]   AdGuard Home, Unbound, certificates and the receiver were never meant to change; the agent identity is what moves back
sudo systemctl stop adguard-admin-agent
sudo ./host-restore.sh /root/aa-backups/<dns archive>            # dry run, default = agent-related paths ONLY (identity, state, binary, unit, sysctl)
sudo ./host-restore.sh /root/aa-backups/<dns archive> --apply
#   AdGuard Home / Unbound / certificates / receiver / SSH files are restored ONLY if you name them: --paths "/opt/AdGuardHome/AdGuardHome.yaml"
#   (stop AdGuardHome first, start it after), and only if their hashes differ from <name>.hashes.txt.
sudo systemctl start adguard-admin-agent
sha256sum -c <(sed 's#^#  #' <name>.hashes.txt) 2>&1 | grep -v ': OK$' || echo "all hashed files identical"
./enc-baseline.sh after-return                                   # [KMS] same results as before-migration
sudo rm -rf /root/aa-test-before-restore-*  /etc/adguard-admin-agent.dev-failed /tmp/aa-enroll-scratch   # these hold keys: delete when done
# [OPS] if the whole host state is in doubt: revert both VMs to the "pre-phase4b" snapshots instead
```

Verification: the agent's `control_plane_url` is the production manager again; the production manager shows the host online again (it never
knew anything changed except a gap); the agent version is the stable one **unless production's own auto-update then moves it to production's
shipped build, which is the normal behaviour for that fleet and not part of this test**; `/etc/keepalived/keepalived.conf` hash equals the pre-test
hash from `manifest`/archive; `ipvsadm -Ln` as before; `lsmod`/sysctl as before (modules loaded by the test stay loaded until reboot; harmless).

Dev manager teardown, when you are finished: `docker compose -p aa-dev down -v`; delete `~/aa-mtls`, `/opt/aa-dev/.env`, the NPMplus proxy host
(2.3), its access list, any firewall rule you added, and the archives you no longer need. The dev CA and its client key die with the volume; no production agent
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

- The dev manager manages TEST-DNS through its agent. Its sync can write rewrites always, and upstreams/filters/settings/clients/DHCP only if a `manage_*` flag is on (all off by this
  procedure). Backed up in 3.2; prune is off. Acceptance in 3.4.4 proves by hash that `AdGuardHome.yaml` did not change.
- Two managers must never both configure TEST-DNS. After the identity swap production cannot reach the agent; confirm M0 (no direct production URL to the AdGuard).
- Archives contain private keys and plaintext credentials; keep the passphrase off the hosts and delete the temporary move-aside directories (section 8).
- T02/T11/T14/T15 interrupt the only director. There is no failover in this TEST; that is intended and recorded as a LAB requirement.
- `lb-shims.sh` replaces keepalived's `ExecReload` through a drop-in; if your distribution's reload is not `kill -HUP $MAINPID`, T08–T12 are not
  equivalent to production. The check in section 4 catches this.
- The fault wrappers can only inject what the agent sees (validator output, reload exit status, `ipvsadm -Ln` text). They do not make real
  keepalived or the kernel misbehave; T04, T05 and T15 are where the real components are tested.


---

## 9.6 Phase 4A.1 — Keepalived `unicast_src_ip` correction and live preflight evidence

**Live preflight on TEST-LB (reported by you, 2026-12-14; not reproduced by me):** Ubuntu 26.04.1 LTS amd64, Keepalived v2.3.4, stable agent `e77ed8707f731d5b916e858600dcfd8d7bbe36ad`,
`ExecReload=/bin/kill -HUP $MAINPID`. Active configuration validation: `keepalived --config-test` printed *"A unicast keyword has been specified without any unicast peers. Defaulting to
multicast. This usage is deprecated."* and **exited 5**. Script security checked: `enable_script_security` and `script_user root` present; the agent executable and every parent directory
are `root:root` mode 0755. A temporary copy of the active configuration with **only the `unicast_src_ip` line removed** validated with **exit 0 and no warnings**; the active file was
not modified and keepalived was not restarted. Cause: Keepalived 2.3.x treats `unicast_src_ip` without any `unicast_peer` as an invalid unicast setup.

**Correction (agent commit `ca4115d578bf47cbbd78a0239878cf9942e1ba37`, `keepalived.Render`):**
`unicast_src_ip` and the `unicast_peer` block are written **only when at least one peer exists**. IPv4: with peers, byte-identical to before; without peers neither keyword appears. IPv6
instances never rendered either (VRRPv3 over link-local multicast), so that path is unchanged and is covered by tests. Nothing else changed: `enable_script_security`/`script_user root`, `vrrp_script`,
authentication, `vrrp_sync_group`, the IPVS blocks, validation (`--config-test` exit ≠ 0 is still a failure; nothing ignores or maps an exit code), rollback, drains and capabilities are untouched;
encrypted services remain refused. `src_ip` is still required in the spec because the agent uses it to find the interface.

**Intentional configuration differences:**
1. A **single director** renders one line fewer per IPv4 VRRP instance (`unicast_src_ip …`). Four golden files lost exactly that line and nothing else
   (`render-ipv4-only-single-lb`, `render-dual-stack`, `render-dual-stack-backend-without-ipv6`, `render-explicit-five-services-dual-stack`); `render-ipv4-only-two-lb`, `render-vrrp-only-with-track-script`, `render-ipv6-only` and the status/drain goldens are unchanged.
2. On a running single director that already has the old text, the first reconcile with this agent is classified **restart** (a VRRP-section difference; test `TestUnicastCorrectionIsRestartClassOnExistingDirector`): an announced VIP interruption. On TEST-LB the existing active configuration does not even pass
   `--config-test` today, so the corrected candidate is what makes 4A's validation succeed at all.

**Qualification of the new agent (run `49243970801`, image run `49243970785`):** all six CI jobs and the image build are green. Backend 790 passed. Go: 285 `--- PASS` events, 0 FAIL, 0 SKIP: the 276 existing
events are unchanged and **9 are new** (`TestUnicastKeywordsOnlyWithPeers` with 7 subtests — single IPv4-only, single IPv6-only, single dual-stack, empty peers list, multi IPv4-only, multi IPv6-only, multi dual-stack —
plus `TestUnicastCorrectionIsRestartClassOnExistingDirector`). Combined 790 + 285 = **1,075** regression events, of which the original 1,066 are untouched. Live behaviour is **not** shown by these tests; T01 and T03 are its live evidence.

**TEST-DNS clarification (applied above):** AdGuard Home's web UI is on **TCP 80**, not 3000; TCP 443, TCP/UDP 853 and TCP/UDP 53 are active. The migration must keep `http.address` at port 80: the dev Server's **web port is set to 80** (M5), the
precheck now requires `--dev-web-port` and compares it with the live `http.address`, and the sync, certificate, Unbound and loopback-VIP settings stay untouched (acceptance table in 3.4.4).

---

## 10. Remaining blockers before live execution (status of this checkpoint)

None of these is a code defect; each is a fact the sandbox cannot see. Step C does not start until they are closed.

1. TEST-DNS's real `AdGuardHome.yaml` binds, admin username and the stable agent's `listen` address are unknown until `dns-migration-precheck.py` runs on the host (M1). Its verdict decides between 3.4.2 (migrate) and 3.4.3 (alternative).
2. Whether the production manager holds a direct URL to TEST-DNS's AdGuard (M0) is unknown.
3. The location of the certificate receiver's restricted SSH authorisation is unknown; `host-backup.sh` searches for it and the manifest shows whether it was found.
4. `aghyaml.ApplyFile` YAML re-serialisation fidelity could not be run (Go module proxy limit); the procedure never invokes it if M1 says NO CHANGE EXPECTED.
5. A DoQ client on KMS (`kdig` with QUIC support or `q`) is unconfirmed; without it DoQ is reported SKIP and **is not verified**.
6. The dev manager host, its LAN address and the NPMplus access list are not yet created; the dev firewall rules (2.3) are not applied.
7. T02 needs a clean VM, two spare addresses, a distinct VIP pair, an unused VRRP id and a stub backend (3 isolation items in T02).
8. The live agent's exact log wording for a rejected client certificate (A2.4 journal corroboration) is unobserved; the pass criteria do not depend on it.
9. gpg on both TEST hosts (for encrypted backups), `jq`, `openssl` on the operator host and KMS, `docker` on the dev host.

Unchanged by this revision: the ten-second verification window,
encrypted services locked, `main` at `7f965a56`.
