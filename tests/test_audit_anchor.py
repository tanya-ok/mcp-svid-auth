"""Anchor: a separately stored signed checkpoint that only moves forward."""

from __future__ import annotations

import json
from datetime import datetime, timedelta
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from mcp_svid_auth import audit
from mcp_svid_auth.audit import AuditLog, Checkpoint, record_hash


def _write(log: AuditLog, n: int) -> None:
    for i in range(n):
        log.write(spiffe_id=None, tool=None, decision="allow", reason=f"event {i}")


def _keys(directory: Path, name: str = "cp") -> tuple[Path, Path]:
    key = Ed25519PrivateKey.generate()
    private, public = directory / f"{name}.key", directory / f"{name}.pub"
    private.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    private.chmod(0o600)
    public.write_bytes(
        key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )
    return private, public


def _run(*argv: str | Path) -> int:
    with pytest.raises(SystemExit) as exit_info:
        audit.main([str(a) for a in argv])
    return int(exit_info.value.code or 0)


class Setup:
    """A log with two signed checkpoints: three records (sequence 1), five (sequence 2)."""

    def __init__(self, tmp_path: Path) -> None:
        self.log = tmp_path / "a.jsonl"
        self.cp1 = tmp_path / "cp1.json"
        self.cp2 = tmp_path / "cp2.json"
        self.anchor = tmp_path / "anchor" / "anchor.json"
        self.anchor.parent.mkdir()
        self.private, self.public = _keys(tmp_path)
        writer = AuditLog(path=self.log)
        _write(writer, 3)
        assert _run(self.log, "--write-checkpoint", self.cp1, "--signing-key", self.private) == 0
        self.three = self.log.read_text(encoding="utf-8").splitlines()
        _write(writer, 2)
        writer.close()
        args = ("--write-checkpoint", self.cp2, "--signing-key", self.private)
        assert _run(self.log, *args, "--previous-checkpoint", self.cp1) == 0
        self.five = self.log.read_text(encoding="utf-8").splitlines()

    def verify(self, *extra: str | Path) -> int:
        return _run(self.log, "--checkpoint-public-key", self.public, *extra)

    def anchored(self, checkpoint: Path) -> Setup:
        self.anchor.write_text(checkpoint.read_text(encoding="utf-8"), encoding="utf-8")
        return self


def test_log_that_grew_after_the_anchor_verifies_without_a_new_checkpoint(tmp_path: Path) -> None:
    s = Setup(tmp_path).anchored(Path(tmp_path / "cp1.json"))
    assert s.verify("--anchor", s.anchor) == 0


def test_rollback_to_an_older_genuine_checkpoint_is_refused_without_any_flag(
    tmp_path: Path,
) -> None:
    s = Setup(tmp_path).anchored(Path(tmp_path / "cp2.json"))
    s.log.write_text("\n".join(s.three) + "\n", encoding="utf-8")
    presented = ("--checkpoint", s.cp1)
    assert s.verify(*presented) == 0
    assert s.verify(*presented, "--anchor", s.anchor) == 1
    assert s.verify("--anchor", s.anchor) == 1


def test_log_rebuilt_with_valid_links_but_other_history_is_refused(tmp_path: Path) -> None:
    s = Setup(tmp_path).anchored(Path(tmp_path / "cp1.json"))
    records = [json.loads(line) for line in s.five]
    records[1]["reason"] = "rewritten"
    for i in range(2, len(records)):
        records[i]["parent_record_id"] = records[i - 1]["record_id"]
        records[i]["prev_hash"] = record_hash(records[i - 1])
    rebuilt = [json.dumps(r, separators=(",", ":"), ensure_ascii=False) for r in records]
    s.log.write_text("\n".join(rebuilt) + "\n", encoding="utf-8")
    assert audit.verify_lines(rebuilt)[1] == []
    assert _run(s.log) == 0
    assert s.verify("--anchor", s.anchor) == 1


def test_a_second_checkpoint_at_the_anchored_sequence_is_a_conflict(tmp_path: Path) -> None:
    s = Setup(tmp_path).anchored(Path(tmp_path / "cp2.json"))
    first = Checkpoint.from_json(s.cp1.read_text(encoding="utf-8"))
    original = Checkpoint.from_json(s.cp2.read_text(encoding="utf-8"))
    later = datetime.fromisoformat(original.created_at or "") + timedelta(seconds=5)
    again = audit.create_checkpoint(s.five).sign(
        audit.load_signing_key(s.private), previous=first, now=later
    )
    other = tmp_path / "again.json"
    other.write_text(again.to_json(), encoding="utf-8")
    assert again.sequence == original.sequence and again.digest() != original.digest()
    assert s.verify("--checkpoint", other) == 0
    assert s.verify("--checkpoint", other, "--anchor", s.anchor) == 1


def test_anchor_must_be_signed_by_the_trusted_key(tmp_path: Path) -> None:
    s = Setup(tmp_path)
    _, other_public = _keys(tmp_path, "other")
    s.anchored(Path(tmp_path / "cp1.json"))
    assert _run(s.log, "--checkpoint-public-key", other_public, "--anchor", s.anchor) == 1
    unsigned = Checkpoint(3, "x", "0" * 64)
    s.anchor.write_text(unsigned.to_json(), encoding="utf-8")
    assert s.verify("--anchor", s.anchor) == 1


def test_a_missing_anchor_is_an_error_not_a_pass(tmp_path: Path) -> None:
    s = Setup(tmp_path)
    assert s.verify("--anchor", s.anchor) == 1


def test_update_anchor_creates_then_advances_and_never_goes_back(tmp_path: Path) -> None:
    s = Setup(tmp_path)
    s.log.write_text("\n".join(s.three) + "\n", encoding="utf-8")
    update = ("--anchor", s.anchor, "--update-anchor")
    assert s.verify("--checkpoint", s.cp1, *update) == 0
    assert Checkpoint.from_json(s.anchor.read_text(encoding="utf-8")).sequence == 1
    s.log.write_text("\n".join(s.five) + "\n", encoding="utf-8")
    assert s.verify("--checkpoint", s.cp2, *update) == 0
    assert Checkpoint.from_json(s.anchor.read_text(encoding="utf-8")).sequence == 2
    s.log.write_text("\n".join(s.three) + "\n", encoding="utf-8")
    assert s.verify("--checkpoint", s.cp1, *update) == 1
    assert Checkpoint.from_json(s.anchor.read_text(encoding="utf-8")).sequence == 2
    assert [p.name for p in s.anchor.parent.iterdir()] == ["anchor.json"]


def test_failed_verification_leaves_the_anchor_unchanged(tmp_path: Path) -> None:
    s = Setup(tmp_path).anchored(Path(tmp_path / "cp1.json"))
    before = s.anchor.read_text(encoding="utf-8")
    s.log.write_text("\n".join(s.five[:-1]) + "\n", encoding="utf-8")
    assert s.verify("--checkpoint", s.cp2, "--anchor", s.anchor, "--update-anchor") == 1
    assert s.anchor.read_text(encoding="utf-8") == before


def test_anchor_options_are_validated(tmp_path: Path) -> None:
    s = Setup(tmp_path)
    assert _run(s.log, "--anchor", s.anchor) == 2
    assert s.verify("--update-anchor") == 2
    assert s.verify("--anchor", s.anchor, "--continues-from", s.cp1) == 2
