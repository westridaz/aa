# R6.2.7 — Internal health-check identity and upgrade reconciliation

Status: TEST qualification only. No deployment, no merge, no production change. All ten formal production release blockers stay
open (see `encrypted-dns-release-roadmap.md`). Nothing here is live evidence until the operator has run the acceptance checklist in §9.

## 1. What was investigated, and what AdGuard Home really does

The DoH gateway's readiness probe sends a root-zone NS query (`.` type NS) to its own AdGuard Home every five seconds, over loopback
(about 17,280 queries per backend per day). AdGuard Admin's "Hide internal health checks" filter only hides them in this application;
the native AdGuard Home query log and statistics still filled with them.

Before any design was fixed, the mechanisms were exercised against the two real releases the project pins: v1.0.2 (schema 35) and
v0.107.73 (schema 33). They behaved the same.

| Question | v1.0.2 | v0.107.73 |
|---|---|---|
| `POST /dns-query/<ClientID>` on the web port is accepted and recorded with that `client_id` | yes | yes |
| A ClientID needs a persistent client to be identified | no | no |
| A persistent client with `ignore_querylog` leaves those queries out of the native query log | yes | yes |
| `ignore_statistics` leaves them out of the native statistics (checked as an exact count delta) | yes | yes |
| Ordinary queries (plain `/dns-query`, other ClientIDs) stay logged and counted | yes | yes |
| The client and its flags survive an AdGuard Home restart | yes | yes |
| Updating both flags to false restores logging and counting | yes | yes |
| An invalid ClientID (for example `Bad_ID!`) is answered with an error-class DNS message, HTTP 200 | yes | yes |
| A non-empty allowed-clients list that does not admit the ID refuses the identified probe | yes | yes |
| An ID in the disallowed-clients list is refused while plain queries still work | yes | yes |

Consequences for the design:

* The identity is the ClientID path `/dns-query/aa-health-probe`. Exclusion needs the persistent client; identification does not.
* An operator access list can refuse the identity. That must be detected and reported, never silently altered.
* Statistics exclusion works on both releases, so no limitation had to be documented. Nothing is estimated or subtracted anywhere:
  if AdGuard Home does not exclude, the count stays what AdGuard Home says.

## 2. Design

### 2.1 Agent (`agent/internal/dohgw`, `roles/dohgateway`)

* New optional field `probe_client_id` (a lower-case DNS label, validated; anything else is refused at decode). Empty keeps the
  probe exactly as before, including the configuration bytes, so an unset field changes nothing on a running host.
* The probe interval stays five seconds. With an ID the probe goes to `/dns-query/<id>`; **client queries never carry it** and the
  client-facing path rules are unchanged.
* The identity never decides readiness and never makes it stricter or looser than before. A REFUSED answer to the identified probe,
  or a failure on the identified path alone, falls back to the plain probe in the same cycle; that is the pre-R6.2.7 check. An
  unreachable or HTTP-failing AdGuard Home is still not ready.
* The gateway reports `probe`: `client_id`, `interval_seconds` and `identity` (`unconfigured`, `identified` or `refused`). The role
  status carries it to the manager.
* New capability `doh-probe-identity.v1`. The manager sends the field only to an agent that lists it; an older agent would refuse a
  spec with an unknown field (strict decoding), so none of it is sent.

Pre-existing behaviour that was deliberately **not** changed: the probe does not judge the response code, so a valid DNS answer such
as SERVFAIL or REFUSED counts as "forwarding works". An earlier draft of this checkpoint required NOERROR. That was withdrawn: the
real-AdGuard test instances answer SERVFAIL for a root NS query (their upstream is a dead port), and an operator access list that
refuses loopback would have taken a gateway that serves clients out of service. This limitation is listed in §10.

### 2.2 Manager (`backend/app/health_identity.py`, `sync.py`, `hosts.py`, `routers/health_identity.py`)

* One managed AdGuard Home persistent client: name `AdGuard Admin health check`, id `aa-health-probe`, global settings and filtering
  on, `ignore_querylog` and `ignore_statistics` from the operator's settings.
* It is created, updated and removed by the normal reconcile pass for agent-managed backends of a zone with DoH enabled. It does not
  depend on the "manage clients" switch, which belongs to the settings profile.
* Only the exact client (name **and** id) is ever touched. Operator-made clients are never changed. An operator client that already
  uses the id, or a client with the managed name but other ids, is a **conflict**: reported, not touched, and the probe stays
  unidentified.
* Access lists are read, never written. A deny-list entry for the id, or an allow-list that lists neither the id nor the loopback
  address, is reported as `blocked_by_denylist` / `blocked_by_allowlist`.
* After every change the client is read back; what is shown is what AdGuard Home holds, not what was asked for.
* The agent is told to use the id only when the client is verified (`provisioned`) and the feature is on. Until then the spec is
  byte-identical to before.
* Query-log exclusion is verified from the server's own log: with the agent reporting `identified` and the client excluding, probe
  entries newer than the moment the exclusion was verified (plus a 60 s grace) mark it `leaking`; none marks it `excluded`; without
  agent evidence it stays `unknown`. A disabled AdGuard Home query log is reported as such.
* Statistics exclusion is verified by reading the client configuration back (`configured`); AdGuard Home exposes no per-client
  statistics to check against, and the exact-delta behaviour is proven by the real-binary tests (§8), not by the running manager.
* Settings (`enabled`, `exclude_querylog`, `exclude_statistics`, all default on) live in `AppSetting`, are audited, and applying
  them triggers a reconcile of the agent-managed servers. `GET/PUT /api/health-identity`.
* Turning the feature off, or a backend that no longer serves DoH, removes only the managed client.

### 2.3 AdGuard Admin's own query-log filter

`is_internal_health_check` keeps its original signature (loopback client, root name, NS) for probes that are not migrated, and now
also matches the exact ClientID together with the root name and type NS. A root NS query from another client, or under another id,
is not matched; the id alone is not enough.

## 3. Frontend

The Encrypted DNS page, DNS backends tab, shows a compact "Health-check identity" section for zones with DoH enabled: the three
switches (identify the probe, keep it out of the native query log, keep it out of the native statistics) and, per backend, the probe
identity as the agent reports it, the AdGuard Home client state, and the query-log and statistics exclusion, with the reason when a
backend cannot use it (conflict, access list, not verified). Light and dark themes, English and Dutch, a stacked layout on phones.
Monitoring is never switched off by these controls.

## 4. Upgrade reconciliation (§3 of the request)

The R6.2.6 live finding: after a manager-only update the TEST-DNS operation kept reading "the agent runs X, the upgrade record
targets X, this manager ships Y" for ever.

* An upgrade record that is `installed` (never confirmed) or `rolled_back`, whose target is **not** the release this manager ships,
  is now **superseded**: history, not an operation in flight. It is not active, so it no longer occupies the Overview "Active
  operations" card, and it is listed separately (`superseded` in the operations response) with the exact reason and both versions.
* It is not success and not failure of the current artifact. Nothing confirms anything: `_confirm_upgrade_if_verified` is unchanged
  (exact version, build commit, health and every role must pass), and a test proves an older or mismatching artifact is never
  confirmed.
* The shipped artifact itself is never reclassified: an upgrade to it is verified as before, a rolled-back shipped artifact is still
  shown as failed, and `prepared` (in flight) is untouched.
* With no shipped release (manager without a manifest) nothing is reclassified.
* A newer upgrade record replaces the superseded one and is active again; `confirmed` removes it. The update decision
  (`update_due`) never looked at the record, so a newer artifact remains available.
* Unchanged on purpose: a peer director whose upgrade record is unconfirmed still blocks an automatic upgrade of the other director,
  including when that record is superseded. Two directors both in that state need the manual (forced) update.

## 5. Query Log layout (added to this checkpoint)

Cause: the table width was the *sum of saved pixel widths*, and the row-clipping CSS hid the rest, so a wide card stayed half empty
while cells truncated. Not cosmetic: the sizing model was wrong.

* Default widths are weights that fit the card exactly (between each column's minimum and preferred width); below the sum of the
  minimums the table scrolls inside its card, never the page.
* Widths set by a drag are kept as set (grown proportionally only when the card is wider). Reset restores the fitted defaults and
  clears both storage keys. The old pixel key is still read, and its proportions are kept.
* Time and Server no longer truncate at the tested desktop width; client, domain, answer and upstream carry full-value tooltips.
* Live moved next to Refresh; "Hide internal health checks" joined the other filters; vertical spacing reduced.
* Filters, widths and scroll position survive live refresh.

## 6. Disclosure: historical tests modified

* `backend/tests/test_r625_upgrade.py`: six operations-API tests used an upgrade record whose target (`b`, `y`, `z`) is not the
  shipped version (`0.6.0`, patched by that file's autouse fixture). With the new classification such a record is superseded, so
  their records now target `0.6.0`; the assertions are unchanged. The earlier-upgrade check test keeps a different `to` in
  `upgrade_check`.
* `agent/internal/server/server_test.go` `TestMTLSPolicy`: the exact capability list gained `doh-probe-identity.v1` (4 entries instead of 3; the
  file already carried the R6.2.4 and R6.2.6 notes for the same assertion).
* `frontend/e2e/scale.e2e.mjs`: nothing existing changed; tests were added.
* No other Go test, golden or fixture was modified; new helper `startGatewayWith` in `dohgw/helpers_test.go` is additive.

## 7. Files

Agent: `dohgw/{config,dnsmsg,forward,server}.go`, `roles/dohgateway/dohgateway.go`, `capabilities/capabilities.go`.
Manager: `health_identity.py`, `routers/health_identity.py`, `sync.py`, `hosts.py`, `operations.py`, `upgrade_check.py`,
`routers/querylog.py`, `main.py`. Frontend: `components/HealthIdentity.vue`, `EncZone.vue`, `views/QueryLog.vue`, `locales/nl.js`.
CI: `.github/workflows/ci.yml` (manager health-identity against the real releases), `.github/scripts/agent_decode_check.sh`
(manager-built gateway specs through the real decoder).

## 8. Tests added

* Go unit (`dohgw/probe_identity_test.go`, `roles/dohgateway`): identified path and client paths, REFUSED fallback, unreachable backend
  still not ready, unconfigured keeps the legacy path, strict ID validation, configuration byte-identical when unset, fingerprint
  change.
* Go real AdGuard Home, both releases (`dohgw/real_probe_identity_test.go`): identified probe with no client (logged), managed client
  excludes probes from the native log and statistics with an exact count, ordinary traffic stays visible, persistence across an
  AdGuard Home restart, an unreachable backend is detected, allow/deny-list interaction, exclusion off restores logging and counting,
  operator client unchanged.
* Python (`test_r627_health_identity.py`, `test_r627_upgrade.py`): reconcile (idempotent, drift, conflict, access lists, leak
  detection, dry run, errors), settings and API, sync plan and persistence, capability gating, the filter, the real host plan through
  the real agent decoder, superseded classification and non-confirmation.
* Python against real binaries (`boundary_real_adguard.py`, not collected; run by the real-AdGuard CI job): the manager's code through the
  real `AdGuardClient`.
* Browser: Query Log (7 tests: light/dark, desktop/mobile, resize, reset, saved widths, live refresh) and the health-check section
  (4 tests: light/dark × desktop/mobile).
