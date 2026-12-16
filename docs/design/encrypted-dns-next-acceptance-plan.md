# Next acceptance plan: R6.2.6 management-transport gaps and B2 rollback/reboot recovery

**Status: PLAN ONLY. Written, not executed, nothing implemented.** Every expected result below is what the existing design documents
(`encrypted-dns-r626.md`, `encrypted-dns-r1.md`) say should happen; none has been observed. A different result is a **finding**, recorded as
it is, never adjusted to match. Operator-run on the isolated TEST environment only; never on DEV, production, NPMplus or the KMS firewall.
Candidate: the R6.2.7 artifacts pinned in `docs/design/live-test/env.sh` (no new implementation or image is required for this plan).
All ten formal production blockers stay open; closing B2 needs both live tests below to PASS.

Topology (from `encrypted-dns-r626.md` section 11): TEST-LB 10.0.1.170 / 2a02:a469:614a:1001::170; TEST-DNS 10.0.1.175 /
2a02:a469:614a:1001::175; VIP 10.0.1.165 / 2a02:a469:614a:1001::165; name `dns-test.fournine.cloud`; management HTTPS TCP 9080, authenticated hop 9081,
HTTP redirect 9082; trusted management networks 10.0.100.0/24, 2a02:a469:614a:100::/64, 10.0.102.0/24, 2a02:a469:614a:102::/64.
Evidence classes as before: Live-measured (captured output), Operator-reported, Automated, Pending. Capture command output for every step this time.

## 0. Common preparation (once, before any stage)

```sh
. ./env.sh                                   # candidate pins; ./r6-acceptance.sh bind must print "bound"
# On each TEST host as root; the archive is gpg-encrypted, passphrase in a password manager, never on a TEST host:
PROFILE=lb  ./host-backup.sh /root/aa-backup    # TEST-LB
PROFILE=dns ./host-backup.sh /root/aa-backup    # TEST-DNS
# Evidence baselines (read-only):
./lb-snap.sh ~/aa-evidence before-<stage>       # on TEST-LB
./enc-baseline.sh before-<stage>                # DoT/DoH/DoQ on TEST-DNS, IPv4 and IPv6
for h in $VIP4 $DNS4; do dig +time=3 +tries=2 @$h example.com A +short; done
# The manager: Settings > Backups > Back up now; copy the file off the host. Record the manager and agent versions.
```

**Abort and recover** (applies to every stage): stop at the first unexpected result; do not retry blindly. Order of recovery, least invasive first:
(1) the stage's own recovery below; (2) manager rollback to the recorded image digest (`encrypted-dns-r627.md` section 13, step 7);
(3) `./host-restore.sh <archive> --paths "<paths>" --apply` (dry run first, without `--apply`; it restores agent-related paths only by default and never
restarts services); (4) restart the named service yourself and re-run `lb-snap.sh`/`lb-counters-check.sh` against the `before-` snapshot.
DNS service must remain answering throughout: keep a second terminal running `dig +time=2 +tries=1 @$VIP4 example.com A` once a second and log failures.

## Stage 1: established-connection revocation (R6.2.6 gap)

Question: when a network is removed from the trusted management networks, is an already-open HTTPS connection from it refused on its next request?
Design expectation: trusted-network enforcement is per request (R6.2.4/R6.2.6), so the next request on the established connection is refused or the connection closed.

1. From a trusted-network client holding the management CA file `mgmt-ca.pem` (no `-k`, never disable verification), keep one TLS connection open across the change:
   ```sh
   ( printf 'GET / HTTP/1.1\r\nHost: 10.0.1.165\r\n\r\n'; sleep 90; printf 'GET / HTTP/1.1\r\nHost: 10.0.1.165\r\nConnection: close\r\n\r\n' ) \
     | openssl s_client -connect 10.0.1.165:9080 -CAfile mgmt-ca.pem -verify_return_error -quiet | tee /root/aa-evidence/revoke-v4.txt
   ```
   Repeat for IPv6 (`-connect [2a02:a469:614a:1001::165]:9080`) and for the direct backend (`10.0.1.175:9080`).
2. Within the 90 s, in the manager remove the client's network from the trusted networks and apply. Record the time.
3. **Expected:** first response present (HTTP status line); no valid second response (connection closed or refused). New connections from the same source: TLS handshake failure/EOF.
   **If a second response arrives, that is a security finding** (enforcement only at accept time): record it, restore the network, stop.
4. **Recovery:** re-add the network in the manager, apply, confirm `curl --cacert mgmt-ca.pem -sI https://10.0.1.165:9080/` works from the trusted client.
   If the manager UI itself became unreachable from your only trusted network, use a second trusted network or the manager host console; do not start this stage without one.

## Stage 2: restart persistence (R6.2.6 gap)

| Step | Command | Expected |
|---|---|---|
| 2a agent restart on TEST-DNS | `systemctl restart adguard-admin-agent`; then `ss -lntp \| grep -E ':(9080\|9081\|9082)\b'` after 15 s | listeners present again with the same ports; `curl --cacert mgmt-ca.pem -sI https://10.0.1.175:9080/` answers; redirect `curl -sI http://10.0.1.175:9082/` is 308; the hop refuses plaintext (`curl -s http://10.0.1.175:9081/` returns 400/refusal); manager shows the host online, zone not falsely in-sync before re-verification |
| 2b agent restart on TEST-LB | same on 10.0.1.170 | same; VIP management (9080/9081/9082 on the VIP) answers from the owning director; DNS unaffected |
| 2c AdGuard Home restart | `systemctl restart AdGuardHome` | DNS 53/DoT/DoH/DoQ answer; management unaffected |
| 2d manager restart | `docker compose restart` on the manager | health 200; hosts online; no agent re-enrolment; no listener replaced (`ss` listener PIDs on hosts unchanged) |
| 2e DNS continuity | `./enc-baseline.sh after-2` and compare `diff <(cut -d' ' -f1,2 before-2.txt) <(cut -d' ' -f1,2 after-2.txt)` | no difference |

**Recovery:** if a listener does not return, `journalctl -u adguard-admin-agent -n 100 --no-pager` (capture), then re-apply from the manager; if it still fails, restore the agent paths with `host-restore.sh` (dry run first).

## Stage 3: withdrawal and rollback of secure management (R6.2.6 gap)

Design: HTTPS cannot be set back to HTTP while VIP management is enabled (API 422); the supported way back is explicit **withdrawal**, which stops the listeners; re-enabling re-issues as needed.

1. Record `ss -lntp | grep -E ':(9080|9081|9082)\b'` on the director and backend, and the management CA fingerprint.
2. Attempt the downgrade through the API/UI (HTTPS to HTTP with the exposure on). **Expected:** refused with 422; nothing changes.
3. Withdraw the VIP management exposure in the manager. **Expected:** after apply, the `ss` command prints nothing for those ports on both hosts; DNS (`dig`, DoT, DoH, DoQ) unchanged; the manager reports withdrawn, not error.
4. Re-enable. **Expected:** Ready only after certificates and a handshake are reported; the same CA, fresh or reused identities as designed; the three redirect/HTTPS checks of `encrypted-dns-r626.md` section 10 pass.
5. Failed-apply rollback of a management change: use the existing fault shim on TEST-LB only (`./lb-shims.sh install`, then `./lb-shims.sh arm fail-reload-all`), change a management setting, and record that the manager reports the failure, the previous listener keeps serving, and the last known good is restored. Then `./lb-shims.sh disarm all` and `./lb-shims.sh remove`.
   (If the management-listener apply is not covered by the shim's reload faults, record that as unverified instead of improvising another fault.)
6. **Recovery:** if a listener is gone and the manager cannot re-create it, restore agent paths from the section 0 archive (`host-restore.sh`), restart the agent, re-apply from the manager.

## Stage 4: additional unauthorized-identity cases (R6.2.6 gap, optional within this session)

From a host with openssl and a certificate not issued by the hop CA (generate a throwaway self-signed one on the test client; never reuse production material):
`openssl s_client -connect 10.0.1.175:9081 -cert other.pem -key other.key -CAfile mgmt-ca.pem` **Expected:** handshake refused (no valid client identity). Repeat with an
identity issued for another zone if one exists. Record only the cases actually run; the rest stay unverified.

## Stage 5 (B2): live rollback test

Scripted: `docs/design/live-test/r1-acceptance.sh rollback 10.0.1.170`. It records the active keepalived configuration hash, asks you to drain one backend, to change a service-level setting, and to
`systemctl mask --runtime keepalived` on TEST-LB so the reload fails.

* **Expected (PASS lines):** active configuration restored byte for byte; no half-applied transaction (`txn.json` empty); drain preserved; keepalived active.
  **Manual, capture it:** while the failure stood, the manager zone status shows an error and **not** in-sync (API JSON or screenshot).
* **Before:** section 0 backup and `lb-snap.sh before-b2-rollback`. **After:** `lb-snap.sh after-b2-rollback` and `./lb-counters-check.sh <before> <after>` (no service deleted/re-created).
* **Recovery:** `systemctl unmask --runtime keepalived` (the script does it; do it by hand if it aborted), `systemctl is-active keepalived`, `/usr/local/bin/adguard-admin-agent verify-services`;
  confirm the VIP owner with `ip -br addr show dev ens33`; restore the drain state in the manager; if the active file differs from last known good: `cmp /etc/keepalived/keepalived.conf /var/lib/adguard-admin-agent/keepalived/lkg.conf` and restore with `host-restore.sh`.

## Stage 6 (B2): live reboot test

Scripted: `docs/design/live-test/r1-acceptance.sh reboot 10.0.1.170`. Do it in a window where a brief director outage is acceptable; with a single director the VIP is unavailable until it returns,
so state this in the window announcement. (With a second director, failover is a separate, still-open HA item.)

* **Expected:** host returns; keepalived active; active configuration equals last known good; `verify-services` passes (every configured virtual service in the kernel table); drain preserved;
  VIP answers DNS; the manager returns to in-sync only **after** the agent re-verified (capture it); the instance leaves FAULT only after the check passed (`init_fail`, journal lines).
* **Also reboot TEST-DNS** (separate run): AdGuard Home, Unbound and the agent come back; `ss -lntup | grep -E ':(53|853|443|5335)\b'`; `systemctl is-active adguard-admin-agent AdGuardHome unbound`;
  `unbound-checkconf`; `./enc-baseline.sh after-reboot` equals the baseline.
* **Recovery:** if the host does not return within the script's wait (about 5 minutes), use the hypervisor console; do not power-cycle repeatedly; if keepalived is FAULT, run
  `/usr/local/bin/adguard-admin-agent verify-services` and `journalctl -u keepalived -n 100`; restore with `host-restore.sh` only after capturing the failing state.

## Deferred (need a second director or a time window; stay open)

Multi-director and multi-backend management failover (also the HA multi-director automatic-upgrade requirement, `encrypted-dns-r627.md` section 11); management certificate renewal,
expiry and recovery lifecycle; the production security assessment; B5 fresh port-3000 provisioning and B8 DEV isolation (their own scripted checks in `r1-acceptance.sh`, not part of this plan).

## Recording

After the session: one section per stage in a new acceptance record, each line PASS/FAIL/not run with the captured output attached by the operator; update the roadmap only with what was observed.
No blocker closes on this plan alone.
