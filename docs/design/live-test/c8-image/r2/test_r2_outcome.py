"""C8-R2 reproduction (manager side, NOT part of the regression inventory; run from backend/ with the command in README.md).

The agent writes a terminal record for every apply, including `rolled_back` (verification failed, the host is as before) and `drifted` (the
rollback itself failed). When the manager's request is lost, apply() asks the agent for the outcome but accepts only observed_only and
adopted_fragment, so a rolled_back or drifted outcome that matches the approved preview is thrown away and reported as "could not be
confirmed" (run 50691442463). These tests state the DESIRED behaviour: the actual terminal outcome of THIS approval is recovered and recorded,
and nothing is ever claimed as adopted unless the agent says so."""
from __future__ import annotations

import pytest

from tests.test_c3_unbound_adopt import Wire, cfg_of, discovered, host, preview, url, wire  # noqa: F401  (fixtures)
from app import unbound_adopt


def _apply_lost_then(client, admin_headers, host, state):
    discovered(client, admin_headers, host)
    pv = preview(client, admin_headers, host).json()["preview"]["response"]
    Wire.apply_timeout = True            # the apply POST is lost (ReadTimeout) ...
    Wire.silent_state = state            # ... and the agent's status then reports this terminal state for the same preview hash
    return client.post(url(host, "/apply"), json={"preview_hash": pv["preview_hash"]}, headers=admin_headers)


def test_control_adopted_fragment_is_recovered(client, admin_headers, host, session):
    r = _apply_lost_then(client, admin_headers, host, "adopted_fragment")
    assert r.status_code == 200 and cfg_of(session).state == "adopted_fragment"


@pytest.mark.parametrize("terminal", ["rolled_back", "drifted"])
def test_a_rolled_back_or_drifted_outcome_of_this_approval_is_recovered_not_reported_unknown_DEFECT(client, admin_headers, host, session, terminal):
    r = _apply_lost_then(client, admin_headers, host, terminal)
    history = cfg_of(session).adoption["history"][-1]
    assert history["result"] != "unknown", f"the agent said {terminal!r} for this approval, the manager recorded 'unknown' ({r.status_code} {r.text[:120]})"
    assert cfg_of(session).state != "adopted_fragment"          # and it is never claimed as adopted


def test_an_unrelated_terminal_record_is_never_taken_for_this_approval(client, admin_headers, host, session):
    discovered(client, admin_headers, host)
    pv = preview(client, admin_headers, host).json()["preview"]["response"]
    Wire.apply_timeout = True
    Wire.silent_state = "rolled_back"
    orig = Wire.route

    def other_hash(req):
        resp = orig(req)
        if req.method == "GET" and req.url.path == "/v1/unbound/adopt":
            import json
            d = json.loads(resp.content); d["record"]["preview_hash"] = "f" * 64
            import httpx
            return httpx.Response(200, json=d)
        return resp
    Wire.route = staticmethod(other_hash)
    try:
        r = client.post(url(host, "/apply"), json={"preview_hash": pv["preview_hash"]}, headers=admin_headers)
    finally:
        Wire.route = staticmethod(orig)
    assert r.status_code == 409 and cfg_of(session).adoption["history"][-1]["result"] == "unknown"
