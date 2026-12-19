# B1 actual results and remaining real-agent evidence gaps (candidate 9d7be7e8)

Both existing live workflows were dispatched by hand (`workflow_dispatch`, `jobs=reconcile`) on ref `testing/c4-r1-s1`. The checkout in every job fetched exactly `9d7be7e8f612a51c57684079abf8b3c4f95f7a2c` (14 of 14 job logs show that SHA; each run's `head_sha` is the same). Nothing was retried or re-run; no test was edited.

| Workflow | Run | Conclusion | Jobs (reconcile) |
|---|---|---|---|
| R6.3 C3 live adoption of an existing Unbound | `50501954238` | success | 7 of 7 green: ubuntu 22.04 and 24.04 runner VMs; QEMU guests ubuntu 22.04, 24.04, 26.04, debian 12, debian 13 (real reboot). `build` job also green |
| R6.3 C2 live Unbound installation | `50501955961` | success | 7 of 7 green, same seven hosts. `build` job also green |

Phases that reported `PASSED (0 failures)` in the logs: C3 `setup`, `adopt-fixture`, `adopt`, `cfg-adopted` on all 7 jobs, `adopt-after-reboot` on the 5 QEMU guests; C2 `setup`, `install`, `negative`, `reconcile`, `agent-restart`, `recover`, `cfg-managed` on all 7, `after-reboot` on the 5 QEMU guests (the two runner VMs do not reboot). Counted from the downloaded logs: 1,405 `PASS:` lines in C3 and 1,423 in C2, 0 `FAIL` lines in either. Those are live-harness assertions and are **separate from and not added to** the 2,524 regression events. Skipped by design (not selected by `jobs=reconcile`): the native, container, first-run and QEMU install jobs.

Examples of what the logs show on real hosts: drift reported (`state: drifted`) and not repaired by the manager; explicit rollback accepted by the real agent through the real manager, with the host back to exactly the operator's state; a stopped Unbound never reads as Ready; the manager returns to Ready after the reboot.

What B1 does **not** tell you: the agent version string was not printed in these logs, so I did not confirm the agent build from them (the image's shipped agent tree and `release/AGENT_COMMIT` are unchanged since the C4-R1 qualification). Runner VMs and QEMU guests are disposable and had no connection to KMS, TEST or production.

## Remaining real-agent evidence gaps (B2 deferred)

I searched `docs/design/live-test/reconcile/recon_live.py` (text search only, not a line-by-line audit of its assertions): it has no mention of "cancel", "audit" or "ownership-only", and none of the verification-time labels. So these C4-R1 findings have **no live-on-a-real-agent evidence**, only the backend and browser regression evidence that already exists (backend 1,410 passed and browser e2e 113 on CI `50493475428`, fixtures synthetic):

| Finding | Live B1 | Evidence that exists |
|---|---|---|
| 1 drift blocks change and rollback, checksum evidence | drift detection and explicit rollback shown on real hosts; the UI evidence/guidance text is not | backend tests, e2e |
| 2 ownership-only verification failure labelled | none | backend, e2e |
| 3, 4 narrow layout, footer | none (and no browser runner on KMS by decision) | e2e only; never looked at on a real screen in this stage |
| 5 binary units for cache columns | configuration changes on real Unbound are exercised; unit display is not | e2e |
| 6 previews, rollback preview, durable cancel | previews and explicit rollback exercised; cancel not | e2e, backend |
| 7 verification-time labels | none | e2e |
| 8 rollback vs apply in audit | none | backend |
| 9 raw classification vs ownership | none | e2e |

The Part A commands on KMS cover the S1 restore behaviour only; they do not touch any of the above.
