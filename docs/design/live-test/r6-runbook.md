# R6.1 operator runbook: TEST qualification of the release candidate

**Status: written, not executed.** Every check below is UNVERIFIED until you run it. Nothing here
activates anything by itself: encrypted protocols stay off until an administrator authorizes each
one in the manager, and nothing touches production, NPMplus or the KMS firewall.

The procedure is `docs/design/live-test/r6-acceptance.sh`, in four resumable groups. Results are
stored per check with the **candidate** and **topology** fingerprints they were produced under, so
a PASS for another image, binary, commit, address or host is shown as *stale* and counts as
UNVERIFIED. Re-running `run group <n>` repeats only what is not PASS for the current binding.

## 0. Before you start

1. Copy `env.sh` and fill the placeholders (`AGENT_HOSTS`, `MANAGER_URL`, `ZONE_ID`,
   `QUERYLOG_HOST`, `EXTERNAL_CLIENT`, `FRESH_HOST`, `DEV_CONTAINER`, `AGENT_IPS`, `LB_HOST`,
   `LB_HOST2`, `BACKEND_HOST`, `MANAGER_TOKEN` as a short-lived token, never committed). The
   candidate lines (`AA_IMAGE` digest, `AA_AGENT_VERSION`, `AA_COMMIT`, `AA_AGENT_SHA256_*`) are
   pinned in `env.sh` to the release candidate; do not edit them.
2. `./r6-acceptance.sh bind` must print `bound`. A moving tag (`:latest`, `:testing-...`) cannot be bound.
3. Authorize the protocols you will test in the manager (scope **test**, shortest sensible expiry)
   and mark the **test zone** as `environment: test`. A TEST authorization cannot activate a zone
   that is not marked test. Do not do this on a production zone.

## 1. Four groups

| Group | Checks | What you do |
|---|---|---|
| **1** identity and baseline | `candidate-identity`, `b8`, `b5` | Deploy the pinned image; run. `b5` needs one new host; `b8` needs the reviewed isolation ruleset applied. |
| **2** directors | `b2-rollback`, `b2-reboot`, `vrrp-gate`, `failover`, `multi-backend` | The scripts tell you when to act (drain, mask keepalived, reboot). For `failover`, capture the two evidence files (below). |
| **3** encrypted DNS | `dns-e2e`, `doh-exposure`, `client-identity`, `h2-ipvs`, `gateway-systemd`, `npm-delivery`, `cert-invalid`, `cert-race`, `doq-interop` | Enable DoT, DoH, DoQ for the test zone and wait for `verified`. `npm-delivery` needs two captures around an NPMplus renewal. |
| **4** upgrade and unqualified | `upgrade-canary`, `doq-behaviour`, `quic-limits` | `upgrade-canary` needs six captures (below). The other two are **unqualified**: observation only, best result ATTESTED. |

```
./r6-acceptance.sh run group 1     # then 2, 3, 4; stop and resume at any point
./r6-acceptance.sh report          # TEST qualification verdict
./r6-acceptance.sh report release  # release verdict
```

## 2. Evidence you capture (always with the script, never by hand)

`capture <check> <name> -- <command>` runs the command now and stores its output with the
candidate/topology fingerprint, the time and a hash. A file edited afterwards fails its hash; a
file captured for another candidate or topology fails validation; a missing file leaves the check
UNVERIFIED (not FAIL) with the exact capture command to run.

* `npm-delivery`: `npm-before`, trigger a renewal in NPMplus, wait for the agent interval, `npm-after`
  (same command: the SHA-256 fingerprint of the agent's live certificate). Must differ, captured in that order.
* `failover`: with an incompatible standby (an agent without the encrypted capability) in the zone,
  `standby-manager` (the manager's zone status; must say the standby does not offer the capability) and
  `standby-addresses` (`ip -o addr show` on the standby; must not show the VIP).
* `upgrade-canary`: `canary-installed`, `peer-old`, `canary-confirmed`, `rollback-refused`,
  `rollback-done`, `services-after`; each command and expected content is in the script header of the check.

## 3. What counts

* **TEST qualification** needs every kind **T** check PASS for this candidate and topology.
* **Release** needs every check PASS. Kind **U** checks (`doq-behaviour`, `quic-limits`) have no
  measurement procedure yet, so they cannot PASS: their release blockers stay open. Do not
  convert an observation into a PASS; define a measurement and add it as a T or R check.
* ATTESTED, SKIPPED and UNVERIFIED never count as PASS. A skip needs a reason and is reported.

## 4. If a check fails

Stop that group, keep the evidence directory (`~/.aa-r6/evidence/<check>/`), and report the
failure as it is. Do not edit evidence, do not reset a FAIL to retry silently (`reset` removes the
result but the evidence and the report of the failed attempt stay in your notes), and do not work
around the gate. A director that fails the VRRP eligibility gate drops its VIPs by design.

Rollback of the candidate: the manager's upgrade rollback (`POST /v1/self-update/rollback` on the
agent) restores the preserved previous binary; disable the encrypted protocols in the manager
first so the directors stop serving before the backends are touched.
