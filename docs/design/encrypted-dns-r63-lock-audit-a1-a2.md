# R6.3 lock audit A1 and A2 (static source inspection and existing evidence)

Dated 2026-12-22, on the frozen candidate `b611445` (agent commit `b8923581`). Method: reading the source of the manager, the agent and the frontend, and the existing test and live evidence. **Nothing was run, no test, no CI, no host contact, no product change.** Line numbers refer to the tree at `b611445` (the files named are unchanged since).

## A1. Every path that can reach DoT, DoH, DoQ or the certificate role

### A1.1 Manager API (admin or capability protected)
| Route | What it can do | With the lock (R6.3) | Evidence |
|---|---|---|---|
| `POST /api/encrypted-dns/authorization/{protocol}` | create a grant | **Refused**: `encrypted.authorize()` raises `Locked` first (the only function that creates an `EncryptedActivation`; no other `EncryptedActivation(` constructor exists in `backend/app`), HTTP 403, audit `encrypted.authorize_refused` | `test_l1_release_lock.py` (dot/doh/doq x test/release); live phase `release-lock` 16/16 in runs 51143261417, 51146720205, 51149870630 |
| `DELETE /api/encrypted-dns/authorization/{protocol}` | revoke a grant | allowed on purpose (revocation is never blocked) | L1 test `revoking_explicitly_is_still_possible` |
| `PUT /api/encrypted-dns/zones/{zone}/{protocol}` | store an encrypted zone configuration (`enabled` may be true) | **Not refused**: the row is stored. It is **inert**: `director_services()`, `backend_roles()` and `directors_may_serve()` need a covering live grant (`grant_refusal`), and none can exist. A stored enabled configuration is the release blocker `config_enabled`, so the release is **ineligible** while it exists | L1 tests `restored_encrypted_configuration_is_seen`, `effective_encrypted_state_blocks_even_without_a_grant`; live: `enabled_configs: 0` |
| `POST /api/encrypted-dns/zones/{zone}/{protocol}/retry` | ask a backend that holds a failure to try once | acts only on a backend that already holds a failure of that protocol; "Nothing is being held ... nothing to retry" (409) otherwise; changes no desired state | `routers/encrypted_dns.py` (docstring and 409 path) |
| `GET /api/encrypted-dns`, `/release-eligibility`, `/operations`, `/zones/{zone}` | read | read-only; `release-eligibility` writes nothing and contacts no host | L1 doc section 1 |
| `PUT /api/servers/{id}/unbound/dot` (and `GET`) | set the local Unbound DoT wish | enabling is **refused** (HTTP 409) unless a live `dot` grant exists (`unbound_dot.set_desired`: `"dot" not in encrypted.active_grants`); disabling is allowed | `unbound_dot.py` lines 125-140; `test_the_dot_wish_and_a_dot_upstream_block...` |
| `PUT/PATCH /api/load-balancers...` | director configuration | the explicit service list (the only way an encrypted kind reaches a director) comes only from `encrypted.director_services()`, which returns `None` unless a configured protocol's gate passes; with no grant, the director gets the legacy plain spec | `hosts.py` 1190-1195; `encrypted.py` 769-800; L1 test `the_plan_for_a_plain_host_is_the_same_locked_and_unlocked` |
| Backup restore (`routers/backups.py`) | bring back old rows | can bring a grant or configuration back; **detected, not prevented**: reported as `grant_live` / `config_enabled` and blocks eligibility; not cleared | L1 tests `a_restored_backup_brings_the_grant_back_and_it_is_seen` |
| Direct database write | anything | not preventable by the manager; reported on the next check | L1 doc section 3 |
| Management/admin-access routes (`/api/management/...`) | HTTPS management certificates for hosts (a separate management CA) | not an encrypted-DNS protocol and not the public-DNS certificate role; unaffected by the lock | `encrypted-dns-r626.md` |

### A1.2 Agent routes (mutual TLS from the manager only; `agent/internal/server/server.go` lines 77-142)
| Route(s) | Gate in the agent | Evidence |
|---|---|---|
| `PUT/GET /v1/activation` | carries the grants the manager holds; with none issuable the list is `[]`; reported as a list only when the store is confirmed | live `release-lock` ("every agent reports that it holds no grant"); agent tests `TestInfoStaysAnEmptyList...` |
| `PUT/GET /v1/certificates`, `POST /v1/cert/renew`, `PUT /v1/cert` | role `certificates`: `Available = false` and `!activation.Any()` refuses an enabled spec (`certificates.go` 48-49, 111). (`/v1/cert*` is the agent's own management-certificate path, not the public DNS certificate.) | source; compile-time flag |
| `PUT/GET /v1/doh-gateway`, `POST /v1/doh-gateway/retry` | `Available = false` and `activation.Authorized("doh")` required (`dohgateway.go` 61-63, 131) | source |
| `PUT/GET /v1/unbound-dot`, `/retry`, `/resolution`, `/check` | `unbounddot.go` 234 and 382: not applied without `activation.Authorized("dot")` | source; live: no listener on 853/784/443/8853 |
| `PUT /v1/adguard` (TLS listeners, DoH backend) | `adguard.go` 246 and 259: DoH backend and encrypted listeners refused unless the flags or the matching grants hold; flags are false | source |
| `PUT/GET /v1/keepalived` (director services) | `services.go`: `kindAvailable()` is true for `dot`/`doh`/`doq` only if a compile flag (all false) or `activation.Authorized(kind)`; otherwise the spec is refused | `services.go` 72-100 |
| `PUT/GET /v1/ipvs-backend`, `/v1/dnsdist` | plain DNS roles. `dnsdist` renders only `setLocal`/`addLocal` (plain listeners), no TLS, DoH or DoQ listener (`dnsdist.go` 291-300) | source |

Residual trust point (stated, not a defect found): the agent trusts the manager's mutual-TLS identity. A compromised or malicious manager could push a grant to an agent (`PUT /v1/activation`). The lock is a manager-side lock by design (L1 doc section 4: no agent change); the release check reads what each agent reports.

### A1.3 User interface
`frontend/src/views/EncryptedDns.vue`: shows the locked notice and disables Authorize when `release_lock.locked` (English and Dutch); existing grants stay visible and revocable. The DoT switch for managed Unbound (`frontend/src/utils/useUnboundDot.js`) calls `PUT /api/servers/{id}/unbound/dot`, refused without a grant as above. No other UI action reaches an encrypted protocol or the certificate role.

### A1.4 Result
No path was found that creates a grant, enables an encrypted listener or applies an encrypted service in a locked deployment. Two paths **store state** without effect (zone configuration; a restored backup) and are caught by the eligibility check, which is why the release procedure requires `eligible: true`. The audit is static; the live evidence covers a fresh single guest only.

## A2. Does the plain-DNS service list expose DNS ports only?

**Explicit service model (used only when an encrypted protocol passes its gate, i.e. not in a locked deployment).** Kind `dns` is fixed to port 53 (UDP and TCP): `services.go` line 60 `fixedPort: 53`, and lines 184-186 refuse any other port ("plain DNS stays on port 53"). Kind `doq` is fixed to UDP 853. `doh` and `dot` take a port but are refused by `kindAvailable` without a grant.

**Legacy model (what every locked deployment uses).** `IPVSSpec.services()` (services.go 267-275) builds one kind-`dns` service for every pair in `v.Ports` x `v.Protocols`. The **agent** validates a legacy port only as 1 to 65535 and the protocol as udp or tcp (`keepalived.go` 368-382), so the agent itself would accept another port if a caller sent one; **the manager does not**: `keepalived_spec()` hard-codes `"ports": [53]` and `"protocols": ["udp","tcp"]` (`hosts.py` 420-423), there is no manager field, API route or UI control that changes them, and the only caller that replaces them is the `services` list, which is the gated encrypted path above. The legacy list therefore carries **port 53 over UDP and TCP and nothing else** as delivered by the product. Only a caller holding the manager's mutual-TLS identity could send the agent a different legacy port (same trust point as A1.2).

**dnsdist directors.** Listen addresses come from `LoadBalancer.listen_addresses` (default `0.0.0.0:53`, plus `[::]:53` for an IPv6 VIP; `hosts.py` 330-342). That field is operator-editable and the agent accepts any `ip:port`, so an operator could configure a plain-DNS listener on a non-53 port. The role renders plain `addLocal` listeners only, so no admin interface is exposed by it; the AdGuard administration port is not a dnsdist or IPVS service.

**Result:** the plain-DNS service list as the product builds it exposes DNS port 53 only. Not verified by a run: this is source inspection. Operator-chosen dnsdist listen addresses and a hand-crafted agent call are the two ways to differ; both need administrator rights.

## Closing statement
A1 and A2 are documented as far as static inspection and existing evidence allow. They do not replace a live negative test of the lock on a production-like deployment, and the lock is conditional on the release procedure reading `release-eligibility`.
