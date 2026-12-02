"""Exercise separately protected audit checkpoints against a captured log.

The signing key and the anchor live in a private host directory. The attacker modelled here can
rewrite the log and any checkpoint stored beside it, but not that directory. Every check runs
the shipped `mcp-svid-audit-verify` entry point, not library calls.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from mcp_svid_auth.audit import Checkpoint, create_checkpoint, record_hash

MIN_RECORDS = 3


def _verify(*argv: str | Path) -> int:
    result = subprocess.run(  # noqa: S603 - fixed module, explicit arguments, no shell
        [sys.executable, "-m", "mcp_svid_auth.audit", *map(str, argv)],
        capture_output=True,
        check=False,
        timeout=60,
    )
    return result.returncode


def _pem_public(key: Ed25519PrivateKey) -> bytes:
    return key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def rebuild_with_edit(lines: list[str]) -> list[str]:
    """A chain with valid links but a rewritten middle record, as a log-only attacker can build."""
    records = [json.loads(line) for line in lines]
    middle = len(records) // 2
    records[middle]["reason"] = "rewritten"
    for i in range(middle + 1, len(records)):
        records[i]["parent_record_id"] = records[i - 1]["record_id"]
        records[i]["prev_hash"] = record_hash(records[i - 1])
    return [json.dumps(r, separators=(",", ":"), ensure_ascii=False) for r in records]


def protected_checkpoint_outcomes(lines: list[str]) -> dict[str, bool]:
    """Named checks, each True when the verifier behaved as required."""
    if len(lines) < MIN_RECORDS:
        raise ValueError("too few audit records to exercise checkpoints")
    with tempfile.TemporaryDirectory(prefix="audit-anchor-") as directory:
        protected = Path(directory, "protected")
        exposed = Path(directory, "exposed")
        protected.mkdir(mode=0o700)
        exposed.mkdir()
        key, forger = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
        public = protected / "checkpoint.pub"
        public.write_bytes(_pem_public(key))
        anchor = protected / "anchor.json"
        older = create_checkpoint(lines[: len(lines) // 2]).sign(key)
        newest = create_checkpoint(lines).sign(key, previous=older)
        log = exposed / "log.jsonl"
        stored = exposed / "checkpoint.json"

        def check(log_lines: list[str], checkpoint: Checkpoint | None, *extra: str | Path) -> int:
            log.write_text("\n".join(log_lines) + "\n", encoding="utf-8")
            options: list[str | Path] = ["--checkpoint-public-key", public, "--anchor", anchor]
            if checkpoint is not None:
                stored.write_text(checkpoint.to_json(), encoding="utf-8")
                options += ["--checkpoint", stored]
            return _verify(log, *options, *extra)

        forged = create_checkpoint(rebuild_with_edit(lines)).sign(forger, previous=None)
        outcomes = {
            "anchor creation": check(lines, newest, "--update-anchor") == 0
            and Checkpoint.from_json(anchor.read_text(encoding="utf-8")).sequence == 2,
            "genuine log": check(lines, newest) == 0,
            "tail deletion": check(lines[:-1], newest) == 1,
            "rollback to an older genuine checkpoint": check(lines[: len(lines) // 2], older) == 1,
            "rollback detected from the log alone": check(lines[: len(lines) // 2], None) == 1,
            "replaced chain with a forged checkpoint": check(rebuild_with_edit(lines), forged) == 1,
            "replaced chain with a valid-looking one": check(rebuild_with_edit(lines), None) == 1,
        }
        # The same rollback is accepted when no anchor is consulted: this is the gap it closes.
        log.write_text("\n".join(lines[: len(lines) // 2]) + "\n", encoding="utf-8")
        stored.write_text(older.to_json(), encoding="utf-8")
        outcomes["stale checkpoint passes without the anchor"] = (
            _verify(log, "--checkpoint", stored, "--checkpoint-public-key", public) == 0
        )
        return outcomes
