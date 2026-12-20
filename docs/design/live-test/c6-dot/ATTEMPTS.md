# C6 combined live acceptance: attempts and what each one showed

All attempts ran on disposable GitHub-hosted ubuntu-24.04 runner VMs, from the approved candidate `60fb6cb173e1807df32aef104596d94b75d6c0b5` (agent tree
`fdd5e236…`, identical in every attempt; product code, agent and regression tests never changed). Only the live harness (`c6_live.py`) and the one-time
workflow changed between attempts.

| # | Run | Pinned source | Result | Cause |
|---|-----|---------------|--------|-------|
| 0 | (dispatch) | `000ba5a` | not started | `workflow_dispatch` is only possible for a workflow on the default branch; nothing ran, no grant |
| 0b | 50551023960 | `000ba5a` | rejected by GitHub, no job | my workflow file had two `name:` keys; nothing ran, no grant |
| 1 | 50551120392 | `000ba5a` | **unsuccessful harness attempt**, not a product failure | step 0 treated the expected absence of the DoT file as a fatal command failure (`ls` on a missing file). The setup and install phases passed; no grant was issued |
| 2 | 50552426223 | `28109d0` | **unsuccessful harness attempt**, not a product failure | steps 0-2 passed (grant issued in the run's throwaway database, `dot` only). Step 3 looked for the refusal reason in a status body that does not carry it (four FAILs, while the agent journal showed `name_mismatch`, `untrusted_chain`, `key_mismatch` refused; no `expiring_too_soon` refusal appears in the retrieved journal tail; the harness replaced that candidate about 25 s after installing it, so the agent may not have evaluated it, which is unproven either way). Step 4 read the agent status before the attempt had finished (a stale `error` from step 3 looked like the answer) and then aborted on `systemctl is-active unbound`, which exits non-zero for the `deactivating` state. Steps 5-15 did not run |

| 3 | 50555111744 | `7c4f016` | **completed: 79 PASS, 2 FAIL**; accepted for development qualification only | two harness assertions were wrong (step 4 parent directory; step 5 expected IPv4 only while the drop-in names IPv4 and IPv6 loopback); step 14 reported its window as a latency. See `docs/design/encrypted-dns-r63-c6.md` section 11 |

Neither of the first two attempts demonstrates a product defect and neither demonstrates product acceptance. Steps 4 (rollback proof) onward had not been exercised on a real
host before attempt 3.

## What was corrected for attempt 3 (harness only)
* every expected-absence check is an explicit existence probe (`exists`) that raises on an unexpected failure (attempt 1);
* certificate refusals are judged by fresh, candidate-specific journal lines written after that candidate was installed, while its files are still in
  place, with bounded polling (attempt 2, step 3);
* an attempt's outcome is the agent's own journal line written after the trigger, and only then is the status read; a stale status is never an answer
  (attempt 2, step 4); `systemctl is-active` states other than `active` are answers, and Unbound's return to `active` is waited for with a bound;
* after the rollback the harness checks Unbound active, plain DNS resolving, the DoT drop-in and copy gone, and the effective configuration free of the
  failed DoT settings;
* an EVIDENCE line that asserts something is printed only when its check passed (`NOT DEMONSTRATED` otherwise);
* no fixed sleeps stand in for state transitions (the only long waits are for the wall clock: the grant's and the leaf's own expiry);
* the autonomous withdrawal after grant expiry (step 13) and after certificate expiry (step 14) are observed with no push, no retry and no activation
  sent by the harness, counted;
* a step that stops on an unexpected error is a FAIL and the run goes on to the next step; no criterion was relaxed;
* local self-tests: `test_c6_helpers.py` (35 tests, stdlib) and `test_c6_steps_sim.py` (6 tests; the real step functions against a scripted host with a
  fake clock). `c6-native.sh` runs the first before anything touches the VM.

## After attempt 3 (corrections made without any further live run)
Step 4 now measures the drop-in, the new generation copy and the parent directory's entries independently of the agent's read-back; step 5 requires exactly the IPv4 and IPv6 loopback listeners; step 14 no longer conditions on `authorized` and reports the agent's latency from its own journal. 42 helper tests and 11 scripted-host simulations cover them, including the real `ss` listing and the real journal lines of run 3. No workflow was run for these corrections.
