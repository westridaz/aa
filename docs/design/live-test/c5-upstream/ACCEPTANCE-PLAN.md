# C5 live acceptance plan: one focused run on a disposable host

Status: updated for C5-R2 (candidate commit and stamped agent named in the run record). **Whether and how far it was run is recorded in the run record, never here.** It is to be executed after the C5-R1 corrections pass CI and the operator approves it. It does not repeat any C4 testing and touches no existing environment.

## Where it runs

One disposable machine, created for this run and deleted after it: a QEMU guest or the disposable VM of the existing live harness (Ubuntu 24.04 or Debian 13, both qualified for the managed installation), with:

- a **real AdGuard Home** (the version the fleet uses), listening on its DNS port on the guest's own address, with a throwaway admin password;
- the **real agent** built from the stamped implementation commit `170cc688aec2200f494bb1888de9f80bf985300f` (its tree must equal the tree named by `release/AGENT_COMMIT`); `GET /v1/info` must list `resolver.unbound.upstream_proof.v1`;
- a **managed Unbound** installed through the C2 flow on that guest (default port 5335);
- a **disposable manager** (the image from the C5-R1 CI run, fresh database, throwaway credentials), enrolled with this guest only.

Not used: TEST-DNS, TEST-LB, TEST-UNBOUND, CLEAN-DNS, CLEAN-LB, NPMplus, DEV, production data or credentials, and no firewall, nftables, UniFi or Docker-firewall change anywhere. Never disable TLS verification.

## Evidence rules

Every value below is copied from the output that produced it. A retry is reported as a retry. If a check fails, the run stops and the failure is recorded as found; nothing is "fixed" in the middle of the run.

## Steps

| # | Do | Expect (pass) | Record |
|---|---|---|---|
| 0 | `GET /v1/info` on the agent; `GET /v1/unbound/upstream-proof` directly with the manager's client certificate | capability listed; `verification.ready` true, `dns_checked` true, the nine required checks `passed`, listeners show tcp and udp on 127.0.0.1:5335, `zones.complete` true, `zones.zones` empty | the JSON, with its `checked_at` |
| 1 | In the manager open Resolver, Management. Read the card | mode Off; AdGuard Home's real list shown; no write has happened (the AdGuard Home query log and config file are unchanged) | screenshot, list |
| 2 | Preview an **add** of port 5335 | proof shown; before/after exact; `proofs` asked once; AdGuard Home config file byte-identical to step 1 | preview hash |
| 3 | Approve | AdGuard Home's config now lists the entry once at the end, nothing else changed (`diff` of the file before and after); the card says "Applied and read back"; an A query through AdGuard Home for a name only Unbound can answer shows Unbound answered it (Unbound `unbound-control` is off: use the AdGuard Home query log upstream column) | file diff, query log line |
| 4 | Stop Unbound (`systemctl stop unbound`) | the card reports "not verified ready" within the background interval; **AdGuard Home's list is unchanged**; a **restore preview** is still offered and does not ask the host | list, screenshot |
| 5 | Restore (Unbound still stopped) | AdGuard Home's list is the original, byte for byte; mode Off | file diff against step 1 |
| 6 | Start Unbound. Add `forward-zone: name: "." forward-addr: <the guest's own address>@53` in a new file under `/etc/unbound/unbound.conf.d/` and reload nothing; preview an add | refused: forward target is this server's DNS listener, "That is a loop". Remove the file | the refusal text |
| 7 | Put a file with a `forward-zone` that targets `9.9.9.9@853#dns.quad9.net` (TLS) and preview | allowed; the preview lists the zone and the target; do **not** apply | preview |
| 8 | Remove that file. Edit AdGuard Home's config so `upstream_dns_file` is set (to a file with one upstream); preview an add | refused: takes its upstreams from a file; restore afterwards the same | the refusal text |
| 9 | Preview an add and, **before approving**, add a new upstream to the list in AdGuard Home's own UI. Approve | Stale: "changed after the preview"; nothing written; the operator's new upstream is untouched | list |
| 10 | Preview an add; approve; then, while it is applied, add an upstream in AdGuard Home's UI; preview and approve a **replace** (confirm); then restore | the replacement previews with the added upstream in the removed list; after restore the original list **and** the added upstream are present | lists at each step |
| 11 | Preview an add and stop AdGuard Home's HTTP service just before approving (`systemctl stop AdGuardHome`) | refused: AdGuard Home could not be read; no operation left open; start it again | text, history |
| 12 | Lost answer: put a one-line TCP proxy in front of AdGuard Home's HTTP port **inside the guest** that forwards the request and drops the response of `POST /control/dns_config`; point the manager's server URL at it; preview and approve an add | the operation ends `applied` (the request reached AdGuard Home; settled by reading) or, if it did not, **stays `ambiguous`** (a lost write may still arrive) and is only recorded as `failed` with `late_write_possible` after at least 300 s and two reads 60 s apart; never repeated: count the `POST /control/dns_config` requests in the proxy log, which must be exactly 1 | proxy log, operation record |
| 13 | Restart the manager container while an operation is `writing` (pause AdGuard Home's HTTP service during the write, restart the manager, resume AdGuard Home) | after the restart the operation is settled by a read within one reconcile interval and nothing is sent again | operation record |
| 14 | Withdraw and confirm the guest's list is the original | byte-identical to step 1 | file diff |

Steps 12 and 13 are the two that the automated tests can only simulate; if the proxy cannot be set up in the guest, they are reported as not run, not as passed.

## What a pass does and does not show

A pass shows that the manager's judgement and failure handling work against a real AdGuard Home, a real agent, a real `unbound-checkconf` and `ss`, and a real Unbound. It does not close any production blocker, change the finding register, accept or waive CVE-2026-154739 or CVE-2026-154740, or qualify TEST-DNS (adoption stays Off there; this release refuses a non-managed Unbound). It also does not test DoT or certificates (C6) or updates (C7).

## Cleanup

Delete the guest and the manager's volume. Record the digest of the image and the agent commit used.
