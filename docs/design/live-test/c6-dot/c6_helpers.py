"""Pure helpers of the C6 live harness. No manager import, no host access of their own: everything that touches the host or the clock is passed in, so
test_c6_helpers.py can drive every asynchronous transition with a fake clock and scripted host before the harness is allowed near a runner VM.

Rules these helpers enforce (they exist because two live attempts failed on exactly these mistakes):
  * the absence of a file is asked with an explicit existence probe, never inferred from a command that may have failed for another reason;
  * a state read right after a trigger is NEVER taken as the result of that trigger: the result is the agent's own journal line written AFTER the trigger,
    and only then is the status read;
  * waiting is bounded polling with a deadline, never a fixed sleep that the answer may miss;
  * an EVIDENCE line that makes a claim is printed only when the check behind it passed.
"""
from __future__ import annotations

import json
import re
import time
from typing import Any, Callable


class Clock:
    """Real time. The tests substitute a fake with the same two methods."""

    def now(self) -> float:
        return time.time()

    def sleep(self, s: float) -> None:
        time.sleep(s)


# ---------------------------------------------------------------------------------------------------------------- bounded polling
def poll(fn: Callable[[], Any], timeout: float, every: float = 2.0, clock: Clock | None = None, log: Callable[[str], None] | None = None):
    """Call fn until it returns something truthy or the deadline passes. An exception is a not-yet (the agent may be restarting), noted and retried.
    Returns the truthy value, or None at the deadline. fn is always called at least once, and the deadline is never exceeded by more than one call."""
    c = clock or Clock()
    end = c.now() + timeout
    while True:
        try:
            v = fn()
            if v:
                return v
        except Exception as exc:  # noqa: BLE001
            if log:
                log(f"   (waiting: {str(exc)[:120]})")
        if c.now() >= end:
            return None
        c.sleep(min(every, max(0.0, end - c.now())))


# ---------------------------------------------------------------------------------------------------------------- the agent's journal
_JLINE = re.compile(r"^(\d+(?:\.\d+)?)\s+\S+\s+(.*)$")


def parse_journal(text: str) -> list[tuple[float, str]]:
    """`journalctl -o short-unix` lines -> (epoch, message). Lines that do not parse (journal banners) are ignored."""
    out = []
    for line in (text or "").splitlines():
        m = _JLINE.match(line.strip())
        if m:
            out.append((float(m.group(1)), m.group(2)))
    return out


def lines_after(entries: list[tuple[float, str]], t0: float, needle: str) -> list[str]:
    """Messages written at or after t0 that contain needle. Entries from before the trigger can never match."""
    return [m for t, m in entries if t >= t0 and needle in m]


def refusal_reasons(entries: list[tuple[float, str]], t0: float) -> list[str]:
    """The reason code of every certificate refusal the agent logged at or after t0, in order."""
    out = []
    for t, m in entries:
        if t >= t0:
            r = re.search(r"a certificate candidate was refused \(([a-z_]+)\)", m)
            if r:
                out.append(r.group(1))
    return out


def wait_for_log(read_journal: Callable[[], str], t0: float, needle: str, timeout: float, clock: Clock | None = None, every: float = 2.0):
    """The messages containing needle that the agent wrote after t0, or None at the deadline."""
    return poll(lambda: lines_after(parse_journal(read_journal()), t0, needle) or None, timeout, every, clock)


def candidate_refused(read_journal: Callable[[], str], t_installed: float, reason: str, still_the_candidate: Callable[[], bool], timeout: float,
                      clock: Clock | None = None) -> dict:
    """Fresh, candidate-specific evidence that the agent refused THIS candidate for THIS reason.
    t_installed is when the candidate's files were put in place; only journal lines written after that count. The refusal counts only if the files are still
    the candidate's when it is seen (so a line cannot belong to a later candidate). Returns {ok, reasons_seen, line}. The reasons seen before the expected one
    are returned too (a half-written pair can be refused first as key_mismatch; that is shown, not hidden)."""
    seen: list[str] = []

    def look():
        entries = parse_journal(read_journal())
        seen[:] = refusal_reasons(entries, t_installed)
        if reason in seen:
            hit = [m for t, m in entries if t >= t_installed and f"({reason})" in m]
            return hit[-1] if hit else None
        return None

    line = poll(look, timeout, 2.0, clock)
    return {"ok": bool(line) and still_the_candidate(), "reasons_seen": list(seen), "line": line}


# ---------------------------------------------------------------------------------------------------------------- an attempt and its outcome
def attempt_result(trigger: Callable[[], None], read_journal: Callable[[], str], read_status: Callable[[], dict], needle: str, timeout: float,
                   accept: Callable[[dict], bool], clock: Clock | None = None) -> dict:
    """Trigger ONE attempt, wait for the agent to log its outcome (needle) after the trigger, THEN read the status and judge it with accept.
    A status that already looked like the answer before the trigger is therefore never mistaken for it.
    Returns {logged, line, status, accepted}."""
    c = clock or Clock()
    t0 = c.now()
    trigger()
    lines = wait_for_log(read_journal, t0, needle, timeout, c)
    if not lines:
        return {"logged": False, "line": None, "status": None, "accepted": False}
    st = read_status()
    return {"logged": True, "line": lines[-1], "status": st, "accepted": bool(accept(st))}


def drive(until: Callable[[dict], bool], read_status: Callable[[], dict], trigger: Callable[[], None], timeout: float, retrigger_every: float = 60.0,
          clock: Clock | None = None, every: float = 3.0, log: Callable[[str], None] | None = None):
    """Trigger, then poll the status until `until` holds. The trigger is repeated only every retrigger_every seconds (not on every poll), so a failing
    change is not retried a dozen times. Returns the status that satisfied `until`, or None at the deadline."""
    c = clock or Clock()
    end = c.now() + timeout
    next_trigger = 0.0
    while True:
        if c.now() >= next_trigger:
            try:
                trigger()
            except Exception as exc:  # noqa: BLE001
                if log:
                    log(f"   (trigger: {str(exc)[:120]})")
            next_trigger = c.now() + retrigger_every
        try:
            st = read_status()
            if st and until(st):
                return st
        except Exception as exc:  # noqa: BLE001
            if log:
                log(f"   (waiting: {str(exc)[:120]})")
        if c.now() >= end:
            return None
        c.sleep(min(every, max(0.0, end - c.now())))


def autonomous_withdrawal(read_status: Callable[[], dict], is_withdrawn: Callable[[], bool], manager_sent: Callable[[], int], expires_at: float,
                          timeout_after_expiry: float, clock: Clock | None = None) -> dict:
    """Prove that the AGENT withdrew by itself: nothing is triggered and the manager sends nothing (manager_sent() is a counter that must not move) from the
    moment the grant or certificate could expire until the agent's own periodic pass has withdrawn DoT. is_withdrawn() is the caller's complete judgement of
    'withdrawn' (for a grant expiry that includes authorized == false; for a certificate expiry it does not, because the grant is still valid).
    Returns {withdrawn, quiet, seconds_after_expiry, status}; seconds_after_expiry is the time of the observation, NOT the agent's latency (use
    log_latency for that)."""
    c = clock or Clock()
    sent0 = manager_sent()
    end = max(c.now(), expires_at) + timeout_after_expiry
    st = None
    while True:
        try:
            if c.now() >= expires_at and is_withdrawn():
                st = read_status()
                break
        except Exception:  # noqa: BLE001
            pass
        if c.now() >= end:
            break
        c.sleep(min(2.0, max(0.0, end - c.now())))
    return {"withdrawn": st is not None, "quiet": manager_sent() == sent0, "seconds_after_expiry": round(c.now() - expires_at, 1), "status": st}


def log_latency(read_journal: Callable[[], str], after: float, needle: str, reference: float | None = None):
    """The agent's own timestamp of the first journal line containing needle written at or after `after` (an expiry instant), and how long after it that
    was: (seconds, line) or None. `after` is where the search starts (it may lie a few seconds before the instant, for clock skew); `reference` is the instant
    itself (default: after). This is the agent's latency, measured by the agent's own clock, not the harness's observation time."""
    ref = after if reference is None else reference
    for t, m in parse_journal(read_journal()):
        if t >= after and needle in m:
            return round(t - ref, 1), m
    return None


# ---------------------------------------------------------------------------------------------------------------- host probes
def unit_state(run: Callable[[str], tuple[int, str]], unit: str) -> str:
    """The state `systemctl is-active` prints (active, inactive, failed, activating, deactivating, ...). It exits non-zero for every state but active, so the
    exit code is NOT an error here; only an empty answer is (the probe itself did not work)."""
    rc, out = run(f"systemctl is-active {unit}")
    s = (out or "").strip().splitlines()[-1].strip() if (out or "").strip() else ""
    if not s:
        raise RuntimeError(f"systemctl is-active {unit} printed nothing (rc {rc})")
    return s


def wait_active(run: Callable[[str], tuple[int, str]], unit: str, timeout: float, clock: Clock | None = None):
    """Bounded wait for a unit to be active. Returns the last state seen ('active' on success)."""
    last = {"s": None}

    def look():
        last["s"] = unit_state(run, unit)
        return last["s"] == "active"

    poll(look, timeout, 2.0, clock)
    return last["s"]


def parse_ss_sockets(text: str) -> set[str]:
    """Local addresses of the sockets `ss -H -tan` lists (column 4), for example '127.0.0.1:41522'."""
    out = set()
    for line in (text or "").splitlines():
        cols = line.split()
        if len(cols) >= 5:
            out.add(cols[3])
    return out


def new_connection_seen(before: set[str], after_text: str) -> bool:
    """True if, after a query, there is a connection to the DoT port that was not there before (established or still in TIME-WAIT), or one is established now."""
    now = parse_ss_sockets(after_text)
    established = any(line.split()[0].upper().startswith("ESTAB") for line in (after_text or "").splitlines() if line.split())
    return bool(now - before) or established


def forwarded_via(rows: list[dict], name: str, entry: str) -> dict:
    """From AdGuard Home's own query log rows: did it forward THIS uncached name to THIS upstream? Returns {found, upstream, reason}."""
    for r in rows or []:
        q = (r.get("question") or {}).get("name", "").lower().rstrip(".")
        if q == name.lower().rstrip("."):
            return {"found": True, "upstream": r.get("upstream"), "reason": r.get("reason"), "ok": r.get("upstream") == entry}
    return {"found": False, "upstream": None, "reason": None, "ok": False}


# ---------------------------------------------------------------------------------------------------------------- evidence that must be true
class Report:
    """PASS/FAIL accounting plus EVIDENCE lines that are printed only when what they claim was demonstrated."""

    def __init__(self, out: Callable[[str], None] = None) -> None:
        self.out = out or (lambda s: print(s, flush=True))
        self.passes = 0
        self.failures: list[str] = []

    def ok(self, cond: Any, msg: str) -> bool:
        self.out(("PASS: " if cond else "FAIL: ") + msg)
        if cond:
            self.passes += 1
        else:
            self.failures.append(msg)
        return bool(cond)

    def evidence(self, label: str, value: Any) -> None:
        """A verbatim measurement (no claim in it): always printed."""
        self.out("EVIDENCE " + label + ": " + json.dumps(value, default=str, sort_keys=True))

    def claim(self, passed: bool, label: str, statement: str) -> None:
        """A sentence that asserts something. Printed as EVIDENCE only when the check behind it passed; otherwise it is printed as NOT DEMONSTRATED."""
        if passed:
            self.out("EVIDENCE " + label + ": " + json.dumps(statement))
        else:
            self.out("NOT DEMONSTRATED " + label + ": the check behind this statement did not pass, so it is not asserted")


def exists_probe(run_argv: Callable[[list[str]], tuple[int, str, str]], path: str) -> bool:
    """Explicit existence probe. True or False ONLY when the shell reported exactly 'present' or 'absent'; anything else (sudo or shell failure, odd output)
    raises, so an unexpected command failure can never be mistaken for the expected absence of a file."""
    rc, out, err = run_argv(["bash", "-c", 'if [ -e "$1" ]; then echo present; else echo absent; fi', "_", path])
    out = (out or "").strip()
    if rc != 0 or out not in ("present", "absent"):
        raise RuntimeError(f"existence probe of {path} failed unexpectedly: rc={rc} stdout={out!r} stderr={err!r}")
    return out == "present"


def parse_listeners(ss_text: str) -> set[str]:
    """The local addresses of the listening sockets in `ss -H -lntp` output (column 4): '127.0.0.1:8535', '[::1]:8535', '0.0.0.0:8535', '*:8535'."""
    out = set()
    for line in (ss_text or "").splitlines():
        cols = line.split()
        if len(cols) >= 4 and cols[0].upper().startswith("LISTEN"):
            out.add(cols[3])
    return out


def loopback_listeners_only(addrs: set[str], port: int) -> bool:
    """True only if the port is listened on exactly the IPv4 and the IPv6 loopback address and on nothing else (the C6 drop-in names both)."""
    return addrs == {f"127.0.0.1:{port}", f"[::1]:{port}"}


def dir_entries(run: Callable[[str], tuple[int, str]], path: str):
    """None if the directory does not exist, else the sorted names in it. The probe prints 'absent' or 'present' first, so the exit status of ls is not
    mistaken for absence."""
    rc, out = run(f'if [ -d "{path}" ]; then echo present; ls -A "{path}"; else echo absent; fi')
    lines = [x for x in (out or "").splitlines() if x.strip()]
    if not lines or lines[0] not in ("present", "absent"):
        raise RuntimeError(f"directory probe of {path} failed unexpectedly: rc={rc} out={out!r}")
    return None if lines[0] == "absent" else sorted(lines[1:])
