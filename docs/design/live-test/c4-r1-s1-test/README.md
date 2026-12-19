# C4-R1-S1 isolated TEST manager: deployment plan rev 3 (isolated gateway mode; no host firewall changes)

> **Operator bundle note.** The successful KMS Part A acceptance used the ChatGPT-corrected Part A operator bundle, not the original operator scripts in this folder. See `encrypted-dns-r63-c4.md` section 17.6.

> **Status after execution (see docs/design/encrypted-dns-r63-c4.md section 17.6 to 17.8):** Part A was run on KMS in `docker-compose.none.yml` mode using the ChatGPT-corrected Part A operator bundle (not the scripts committed in this folder, which are the originally proposed versions); the isolated-gateway file `docker-compose.yml` and `runner.sh` were **never run**. B1 was run on disposable machines. B2 is deferred. The text below is the plan as reviewed; where it differs from the section 17 record, section 17 wins.

**PLAN ONLY. Nothing has been deployed or run.** Checked: `bash -n` on the scripts, `node --check` on `shots.mjs`, `docker compose config -q` on both Compose files. The probes, the isolated network and the runner have **not** been exercised on any Docker host.
Unchanged: candidate commit `9d7be7e8f612a51c57684079abf8b3c4f95f7a2c` (these files are new and uncommitted; no diff to `backend/`, `agent/`, `frontend/`), the 2,524 regression events (2,505 baseline + 19 S1 tests; last measured CI `50493475428`: backend 1,410 passed, 8/8 jobs), image `ghcr.io/westridaz/aa@sha256:beee9a1bce9eca56765fb4523c9f9a6fb61fee0894cf5c844ac4a6a2682eb24f`, and the production gate (release-security fails on unreviewed CVE-2026-154739 / CVE-2026-154740; ten blockers open). No register edit, acceptance, deployment, merge, activation or C5. No application development and no full CI rerun are part of this revision.

## 1. What changed from rev 2, and why

| Review point | Change |
|---|---|
| A plain Docker `internal` network keeps a gateway address on the host, so the container can still reach host services | Phase 1 now uses `internal: true` **plus** `com.docker.network.bridge.gateway_mode_ipv4=isolated`. Docker's documentation says no address is assigned to the bridge in isolated mode (it contrasts this with a normal internal network, whose bridge address gives containers access to host services) and that the mode needs an internal network. I could **not** confirm from the documentation which Docker Engine version first supports it, so the plan tests support on KMS and has a fallback (`docker-compose.none.yml`: no network device at all) |
| Acceptance without host reachability | Nothing is published and the host has no address on the bridge. Acceptance is by `docker exec` and an isolated browser runner container attached to the same network (`runner.sh`). The SSH tunnel is gone |
| Do not use production or DEV services as denied probe targets | `verify.sh` probes only: a throwaway listener the script starts itself on a random high port of KMS (empty directory, killed on exit), the bridge-gateway address, three RFC 5737 documentation addresses (no real service), and a DNS name. No NPMplus, aa-dev, production or TEST host is contacted. A **positive control** (a short-lived container on Docker's default bridge) must reach the throwaway listener first; if it cannot, the result is INCONCLUSIVE, not PASS |
| Part B on a LAN-exposed manager | Removed. No LAN exposure at any phase; Part B moves to disposable VMs with no production connectivity (section 5) |
| Full code of `restore_from` and `_same_key_check` | `restore-code-9d7be7e8.md`: verbatim, with original line numbers, every function whole, from commit 9d7be7e8 |

## 2. Isolation without a host firewall (what is claimed, and how it is measured)

- No iptables, nftables, UniFi or existing Docker rule is edited by any file here. Docker adds and removes its **own** per-network rules when it creates or removes a network; that is automatic, and `down` removes them. If you count that as a firewall change, do not proceed.
- Claims, each measured by `./verify.sh isolated` (and not assumed): internal network; gateway mode `isolated`; the host side of `br-c4r1s1` has no IPv4 address; the container has no default route; no published port and nothing on KMS listening on 8083; one mount (its own volume); not privileged; the manager cannot reach the throwaway host listener on the KMS LAN address or on the bridge-gateway address, the documentation addresses, or resolve an outside name; the control can reach the listener.
- Not claimed: protection against someone with Docker access on KMS (they can `docker exec`, read the volume and `.env`); behaviour after a Docker or host restart (re-run verify); anything about the runner image (it is chosen and pinned by you).
- **Fallback:** if `docker compose up` fails because the Engine rejects the `gateway_mode_ipv4` option, use `docker-compose.none.yml` and `./verify.sh none`. The container then has only loopback, so acceptance is `docker exec` only and there is no browser runner (the UI checks then wait for Part B).

## 3. Operator commands (exact; all as the normal deploying user, no sudo)

```bash
# --- A. prepare (starts nothing) ---
cd <checkout>/docs/design/live-test/c4-r1-s1-test && ./setup.sh        # ~/docker/aa/c4-r1-s1-test (700) with a fresh .env (600)
cd ~/docker/aa/c4-r1-s1-test
docker version --format '{{.Server.Version}}'                         # note it for the review; the isolated mode needs an Engine that supports it
docker network inspect $(docker network ls -q) -f '{{.Name}} {{range .IPAM.Config}}{{.Subnet}} {{end}}' | grep -F 172.30.83. || echo "172.30.83.0/24 is free"
docker pull "$(sed -n 's/^AA_IMAGE=//p' .env)"
docker image inspect "$(sed -n 's/^AA_IMAGE=//p' .env)" -f '{{index .RepoDigests 0}}'   # must end ...@sha256:beee9a1bce9eca56765fb4523c9f9a6fb61fee0894cf5c844ac4a6a2682eb24f
docker compose --env-file .env config -q && echo "compose ok"

# --- B. start and verify (isolated mode) ---
docker compose --env-file .env up -d
./verify.sh isolated                                                   # must end: RESULT: PASS (isolated)
#   if `up` was refused over gateway_mode:  docker compose -f docker-compose.none.yml --env-file .env up -d ; ./verify.sh none

# --- C. API checks with no browser ---
docker exec aa-c4r1s1-test-manager python -I -c "import urllib.request;print(urllib.request.urlopen('http://127.0.0.1:8000/api/health',timeout=4).read())"

# --- D. browser runner (image you pulled and pinned by digest; provides node, Chrome, playwright-core) ---
RUNNER_IMAGE=<name@sha256:...> SHOT_PATHS="/" ./runner.sh shots        # screenshots in ./shots at 1280 and 360 px

# --- E. stop / teardown ---
docker compose --env-file .env stop            # keep the database
docker compose --env-file .env down            # remove container and network, keep the volume
docker compose --env-file .env down -v         # also delete aa_c4r1s1_test_data
grep '^T_ADMIN_' .env                          # the generated admin name and password (read only on KMS)
```

## 4. Remaining security limitations

1. Docker's automatic per-network rules (above). Nothing else touches the host firewall.
2. Whoever can use the Docker socket on KMS can read the volume and `.env`; the manager holds its own CA key and Fernet key.
3. Plain HTTP inside the isolated network only; no TLS is needed because nothing else is on it but the runner.
4. The isolated-gateway behaviour on KMS's Engine is a documented property, not something I have seen run; `verify.sh` tests it and a FAIL or INCONCLUSIVE means stop.
5. The runner image is third-party code with the admin password in its environment. Use a throwaway image you trust; it has no way out of the network.
6. No fixed SQLite package exists; S1 is our code, not a library fix.
7. The restore-path rationale (corrected, unchanged): an uploaded backup has no stored checksum, so `verify()` returns `None` and is skipped (only a mismatch refuses); `_same_key_check` runs after the SQLite validation, so `FERNET_KEY` is not a gate in front of the SQLite parser. Reviewer notes on the code are in section 7.

**Is the TEST-only CVE acceptance still justified?** Not accepted or registered here; this is a recommendation. With no LAN exposure, no egress and no host-service reachability, and with an app that uses no FTS5 and refuses virtual tables before `integrity_check`, a time-limited TEST-only acceptance for the KMS manager is better supported than in rev 2: isolated TEST only, never DEV or production, expiry no later than 2027-01-02, review when Debian publishes a fix, contingent on `verify.sh` PASS being recorded. It would stay unjustified if verify returns FAIL or INCONCLUSIVE, if the Engine cannot give isolated mode or the `none` fallback, or if real data were loaded. Production stays blocked either way.

## 5. Part B: disposable environment instead of LAN exposure

Part B needs a real agent with Unbound. It is **not** run on KMS and not on any existing agent. Two parts, both on disposable machines with no production connectivity (the existing harnesses already state "nothing touches a TEST or production host and nothing is published"):

- **B1 (reuse as is):** `workflow_dispatch` of `c3-unbound-adopt-live.yml` and `c2-unbound-live.yml` with `jobs=reconcile` on the candidate branch (real manager code, real agent binary, real Unbound, on GitHub runner VMs and QEMU guests with a real reboot). They are live qualification runs, not the regular CI, so they need your approval; I have not started them. Coverage is limited and I checked it only by searching `recon_live.py`: it has phases `cfg-adopted` and `cfg-managed` (configuration lifecycle, previews, rollback), but it contains **no** match for "cancel", "audit", or an "ownership-only" label, nor for the verification-time labels. So findings 2, 6 (the cancel part), 7, 8 and 9 in the table below are **not** shown on a real agent by B1.
- **B2 (only if you want those items live; not written):** one disposable QEMU guest (existing `c3/qemu-vm.sh`, which uses user-mode networking) holding manager, agent and Unbound together, booted a second time with QEMU's `restrict=on` so the guest has no route to the LAN or internet, the UI reached through an SSH forward to the guest bound to `127.0.0.1`. That needs a small harness change, which is why I only propose it; approve it as a separate task or accept the gap.

| C4-R1 finding | Evidence available without further work | Gap |
|---|---|---|
| 1 drift blocks apply and rollback | backend tests; browser e2e (synthetic); B1 drift phases (not verified in detail) | not shown by a human on a real agent |
| 2 ownership-only failure labelled | backend and e2e | no live harness assertion |
| 3, 4 narrow layout, footer | browser e2e; Part A runner screenshots at 360 px | none for layout |
| 5 binary units | e2e; B1 (cache options) | none material |
| 6 previews, rollback preview, durable cancel | e2e; B1 previews | cancel not in the live harness |
| 7 verification time labels | e2e | no live harness assertion |
| 8 rollback vs apply in audit | backend tests | no live harness assertion |
| 9 raw classification vs ownership | e2e | no live harness assertion |

## 6. Checklist

**Part A (KMS, isolated manager, no agent)**
1. `./verify.sh isolated` PASS recorded (or INCONCLUSIVE/FAIL reported as is).
2. Health through `docker exec`; the audit log shows only the runner's session; the Servers list is empty (the manager knows no agent).
3. Compare this manager's public CA fingerprint (wherever it is exposed; I have not confirmed where) with the DEV manager's public CA fingerprint: they must differ.
4. S1 restore checks, through the API from the runner or `docker exec`: (a) manual backup, change a setting, **upload** the backup (no sidecar): restores, `pre-restore` copy exists; (b) saved backup with its `.sha256` file altered by one byte: refused, database unchanged; (c) the four benign FTS5 spellings (double space, tab, newline, `/**/`): each refused "declares a virtual table", database hash unchanged, no `pre-restore` copy (generate them offline with `docker run --rm --network none -v "$PWD/s1probe":/out --entrypoint python <image> -c "..."`, same construction as the CI evidence step); (d) a backup from another `FERNET_KEY` (throwaway instance) gives the key message, and the same file also carrying a tab-spelled virtual table gives the virtual-table refusal first.
5. Layout screenshots at 1280 and 360 px (`runner.sh`).

**Part B** as section 5 (B1 on approval; B2 only if separately approved). Record the output of every command and screenshot name; a step not run is "not run".

## 7. For the reviewer

Code is in `restore-code-9d7be7e8.md`. Points I would look at first (my reading, not tested beyond the unit tests already run):
1. Order in `restore_from`: `verify()` (skipped when no sidecar) -> `_unpack` (4 GiB cap) -> `_check_sqlite` (preflight, then `integrity_check`) -> `_same_key_check` -> `create_backup("pre-restore")` -> `conn.backup(dest)`. The copy is made from the very connection that was validated.
2. `_same_key_check` returns without error if its `SELECT ... FROM server` raises `sqlite3.DatabaseError` (for example an older backup without `password_enc`). It is a courtesy check, not a gate, and runs after the SQLite validation; but note it is fail-open.
3. `create_backup("pre-restore")` runs against the live database after validation; if it raises, nothing has been replaced.
4. `create_backup` also applies `_check_sqlite` to its own snapshot, so a database the preflight would refuse cannot be backed up either.
5. Does `internal: true` + `gateway_mode_ipv4=isolated` behave as documented on KMS's Engine, and does the throwaway-listener probe with positive control prove it? What would you add (IPv6 link-local, ARP, Docker's embedded DNS)?

## 8. Operator inputs still needed

Approval of the isolated-gateway design (or the `none` fallback); a pinned runner image (or skip the runner); approval of B1; decision on B2; confirmation that `172.30.83.0/24` is free.
