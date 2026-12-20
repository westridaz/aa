"""C8-R2 analytic worst-case timing budget of Apply, from the constants and loop conditions in agent/internal/unboundadopt/{adopt.go,env.go}.
Not a measurement: D (one discovery) and P (plan/stage) are unknown and shown symbolically. All other terms are code constants.
The caps `time.Since(start) < 30s/90s` are checked at the START of an iteration, so an iteration that starts just inside the cap finishes after it."""
EACH_PROBE, EACH_REPROBE, MISS_CUTOFF = 5, 10, 3            # probesWithin / reprobe timeouts; consecutive misses before the rest is skipped
POLL, WINDOW = 2, 12                                          # env.go defaults
PAUSE = 2 * POLL                                              # e.sleep(2 * e.poll()) between reprobe rounds


def probes_all_miss():            # probes(): stops asking after 3 consecutive misses
    return MISS_CUTOFF * EACH_PROBE


def reprobe_round():
    return PAUSE + MISS_CUTOFF * EACH_REPROBE


def patient_probes():             # capture(): initial probes, then up to 2 rounds while time.Since(start) < 30s
    t, spent, rounds = probes_all_miss(), 0, 0
    while rounds < 2 and spent < 30:
        spent += reprobe_round(); rounds += 1
    return t + spent, rounds


def verify(onlyNoAnswer=True):    # window polls, discover, probes, retry rounds (up to 6) while time.Since(start) < 90s
    polls = WINDOW // POLL
    t = polls * POLL                                          # sleeps; each poll also runs one `systemctl show` (not timed here)
    t += probes_all_miss()
    spent, rounds = 0, 0
    while rounds < 6 and onlyNoAnswer and spent < 90:
        spent += reprobe_round(); rounds += 1
    return t + spent, rounds


a, ra = patient_probes()
v, rv = verify()
print(f"capture (patientProbes), every probe missing: {a} s in {ra} reprobe round(s) + D + service")
print(f"verification after the reload, probes missing: {v} s ({rv} retry rounds) + D (+ {WINDOW} s of that is the poll window)")
print(f"rollback verification (restoreFragment -> verify): {v} s + D")
print(f"worst case, verification fails on 'no answer' and the rollback verifies: {a} + {v} + {v} = {a+v+v} s + P + 3D + reload/checkconf runs")
print("manager APPLY_TIMEOUT (httpx read timeout, no bytes for this long): 300 s; OUTCOME_WAIT 300 s afterwards, polled every 5 s")
print(f"=> the agent needs more than 300 s whenever verification fails by missing answers: {a+v+v} s of probe waiting alone, before P and 3D")
print("observed (run 50691442463): approval 22:58:25, reload 23:00:13 (+108 s: plan + capture before the reload), fragment removed 23:03:34 (+309 s), manager gave up reading at +300 s")
