"""R6.2.6 boundary (NOT collected by the default pytest run: the name does not start with test_).

.github/scripts/agent_decode_check.sh runs the real agent's Go status tests with AGENT_STATUS_EXPORT set, then runs this file
explicitly. The JSON the CURRENT agent code writes is judged by the real manager code.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

from app import upgrade_check

EXPORT = Path(os.environ["AGENT_STATUS_EXPORT"])


def exported(name):
    return json.loads((EXPORT / f"{name}.json").read_text())


def test_the_current_agent_reports_an_activated_production_role_as_ready():
    st = exported("certificates-authorized")
    assert st["available"] is False and st["authorized"] is True and st["ready"] is True
    assert upgrade_check.role_ready("certificates", st) == (True, None)


def test_the_current_agent_reports_a_locked_role_as_not_ready():
    st = exported("certificates-locked")
    assert upgrade_check.role_ready("certificates", st)[0] is False


def test_the_current_agent_reports_an_expired_certificate_as_not_ready():
    st = exported("certificates-expired")
    assert st["ready"] is False and upgrade_check.role_ready("certificates", st)[0] is False
