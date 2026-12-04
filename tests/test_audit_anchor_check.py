"""The lab's protected-checkpoint check, run against a locally written log."""

from __future__ import annotations

from pathlib import Path

import pytest

from mcp_svid_auth.audit import AuditLog
from scripts.audit_anchor_check import protected_checkpoint_outcomes


def _lines(tmp_path: Path, count: int) -> list[str]:
    path = tmp_path / "service.jsonl"
    log = AuditLog(path=path)
    for i in range(count):
        log.write(spiffe_id=None, tool=None, decision="allow", reason=f"event {i}")
    log.close()
    return path.read_text(encoding="utf-8").splitlines()


def test_every_attack_is_refused_and_the_genuine_log_is_accepted(tmp_path: Path) -> None:
    outcomes = protected_checkpoint_outcomes(_lines(tmp_path, 8))
    assert outcomes == dict.fromkeys(outcomes, True)
    assert {
        "tail deletion",
        "rollback to an older genuine checkpoint",
        "replaced chain with a forged checkpoint",
        "stale checkpoint passes without the anchor",
    } <= set(outcomes)


def test_a_log_too_short_to_roll_back_is_an_error(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="too few"):
        protected_checkpoint_outcomes(_lines(tmp_path, 2))
