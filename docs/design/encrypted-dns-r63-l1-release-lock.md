# L1: the minimum encrypted-DNS release lock (R6.3)

Status: implemented on `testing/c8` (manager only), 2026-12-21. Not deployed, not merged. Operator approval of D1 to D5 of 2026-12-21 recorded in `encrypted-dns-r63-release-readiness.md`.

## 1. What it does

1. **Issuance is refused.** `encrypted.authorize()` is the only function that creates an `EncryptedActivation`. With the lock on (the default) it raises `Locked` for every protocol and scope, and the API answers `403` and writes an `encrypted.authorize_refused` audit entry. Revocation is untouched.
2. **Existing, restored, persisted or unconfirmed state makes the release ineligible, and nothing is revoked.** `GET /api/encrypted-dns/release-eligibility` (and `release_lock` in the overview) reports `eligible` and a list of blockers, computed on demand from the current database and the last state each host reported. It writes nothing and contacts no host.
3. **The lock is a deployment setting** (`ENCRYPTED_DNS_RELEASE_LOCK`, default true). No API changes it. A deployment that turned it off is itself a blocker (`lock_off`).
4. **The page** shows a locked notice and disables Authorize (English and Dutch). Existing authorizations stay visible and revocable.

## 2. Why existing grants are not cleared (change from the earlier plan)

The earlier plan said `active_grants()` would return nothing. That would have been wrong: the manager pushes `activation_spec()` to every agent each reconcile (`hosts.py`), so an empty spec would revoke grants on existing hosts silently. L1 leaves `active_grants()`, `agent_grants()` and `activation_spec()` exactly as they were (a test asserts it). A grant that exists keeps working until an administrator revokes it explicitly, and until then it blocks release eligibility.

## 3. Every path checked

| Path | What happens with L1 |
|---|---|
| `POST /api/encrypted-dns/authorization/{protocol}` (admin) | refused, 403, audited (tested for dot/doh/doq x test/release) |
| `encrypted.authorize()` called from code | raises `Locked`, no row written (tested) |
| A row written straight into the database | not preventable by the manager; reported as `grant_live` / `grant_unconfirmed` (unreadable expiry, unknown protocol) on the next check |
| A restored backup (`backup.restore_from`) brings rows back | the check is computed from the live database, so the restored grant and configuration are reported (tested with a real backup and restore) |
| A grant persisted on a host (`/v1/info` `activation`) | `agent_grant_held`; kept until revoked, not pushed away |
| A host that is offline, never reported, or does not report its grants | `agent_unconfirmed` (blocks) |
| Encrypted zone configuration enabled | `config_enabled` |
| Local DoT wish or a DoT upstream of AdGuard Home | `dot_wish_enabled`, `dot_upstream`; the plain loopback upstream (C5) is not a blocker (tested) |
| Effective role state: certificate held, DoH gateway ready, encrypted listeners on a backend, encrypted service applied on a director | `agent_certificate`, `agent_doh_gateway`, `backend_listeners`, `director_serving` (tested) |
| Expired or revoked grant rows | informational (`inert`), not blockers |

## 4. What is unaffected

Management TLS, the agent plan for plain hosts (a test compares it locked and unlocked), ordinary DNS management, the plain loopback upstream, and the agent (no agent change, so no new agent stamp is needed for L1). The back-end suite now defaults to lock ON; only the modules that exercise the deferred feature itself (they authorize DoT/DoH/DoQ to test it) opt out, through one list in `tests/conftest.py`, with no assertion changed. Everything else therefore ran locked.

## 5. A pre-existing behaviour to know about (not changed)

`hosts._agent_plan` sends `{"grants": []}` to an agent that still holds a grant when the manager's database has none ("kept on a host that still holds one so that revoking really revokes"). So a manager restored from a backup that predates a grant, or a fresh manager pointed at existing agents, would withdraw the host's grant at the next reconcile. That is by design and outside L1; it is mentioned because you asked that existing hosts are not silently revoked. If that matters for the release procedure, the eligibility check should be read before any restore-driven reconcile; changing the behaviour would be a separate decision.

## 5a. Correction before the next CI (2026-12-21): unconfirmed means blocked

The eligibility check now treats a missing, erroneous or stale observation as a blocker, not as "nothing found":
- `agent_stale`: a host marked online whose `last_seen` is missing, unreadable, in the future or older than 10 minutes (`OBSERVATION_STALE_SECONDS`).
- `agent_role_error`, `agent_role_unreadable`, `agent_role_stale`: any encrypted-role status that says `error`, is not a mapping, or carries a `checked_at` older than 10 minutes.
- `agent_role_unobserved`: the host holds a spec for the certificate or DoH-gateway role but no status of it has been observed.
- The **actual local DoT listener state** as the host last reported it (`unbound_dot.push_agent` stores it): clear only when the answer is recent, `state` is `off`, and nothing is listening, enabled, authorized or live. `dot_listening` (any other state, or a contradiction such as `off` with a listener), `dot_error`, and `dot_unconfirmed` (asked but never answered, the last push failed, the answer is stale or has no time). A host that holds a DoT role spec which the manager has no configuration for (restored backup, new manager) is `dot_unconfirmed`.

Still read-only: nothing is revoked or changed, `active_grants`, `agent_grants` and `activation_spec` are untouched (a test compares them before and after). The response now carries `restore_behaviour`, which states the existing behaviour of section 5 in plain words. Limit: a host's role statuses carry no time of their own except what the agent puts in `checked_at`, so their freshness follows the host's `last_seen`.

## 6. Not done

No deployment, no merge, no change to any host or grant, no agent change. OR-1 and B8 are proposals only (`encrypted-dns-r63-or1-proposal.md`, `encrypted-dns-r63-b8-assessment.md`).

## 7. Result of the one normal CI run

CI run `50792089776` on `5c88451` (8 of 8 jobs success): backend **1,635 passed** (the 1,609 earlier backend events plus 26 new L1 tests; every earlier test passed unchanged, with the lock on except in the 12 modules that exercise the deferred feature); browser E2E **146 of 146** (the throwaway backend runs with the lock off, as the deferred-feature workflow it tests requires); frontend build and unit tests green; agent build and agent tests green with **no agent file changed**. On that basis the qualified inventory is the earlier 2,933 plus the 26 new backend events; I did not recount the Go and acceptance self-test events separately.

The push also started two path-triggered workflows. `Build and publish image` succeeded (it publishes the branch image, which is not a deployment). `Release security assessment` failed with the **same shape as before**: `FIXABLE 0`, `UNREVIEWED 2` (CVE-2026-154739 and CVE-2026-154740), `RELEASE BLOCKERS 0`, `ACCEPTED FOR TEST ONLY 49`, 51 HIGH (Trivy's database was newer: 211 findings against 202, all of the difference below HIGH). Nothing was accepted or changed in the register.
