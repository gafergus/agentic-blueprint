"""Immutable SHA-256 Hash-Chained Audit Ledger & PII Leak Scanner.

Records every prompt template version, rendered input (`shown`), raw model output (`raw`),
tool call trace, policy rules fired, and final decision into an append-only JSONL + SQLite
audit trail so any stored decision can be cryptographically verified and replayed byte-for-byte.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
import sqlite3
from pathlib import Path
from typing import Any


# Patterns that must NEVER appear unredacted in logs or prompts
_PII_PATTERNS = [
    re.compile(r"\b\d{2}-\d{7}\b"),          # US EIN / Tax ID
    re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),    # SSN
    re.compile(r"\bACCT-\d{8,12}\b"),        # Raw bank account token
    re.compile(r"\bIBAN-[A-Z0-9]{12,24}\b"), # Raw IBAN
]


def scan_for_pii(payload: Any) -> list[str]:
    """Return list of matched unredacted PII/secret strings (empty list == clean)."""
    text = json.dumps(payload, sort_keys=True) if not isinstance(payload, str) else payload
    hits: list[str] = []
    for pat in _PII_PATTERNS:
        hits.extend(pat.findall(text))
    return hits


class AuditLedger:
    """Append-only hash-chained ledger backed by JSONL and SQLite."""

    def __init__(
        self,
        jsonl_path: str | Path = "runs/audit_trail.jsonl",
        sqlite_path: str | Path = "runs/audit_trail.sqlite",
    ) -> None:
        self.jsonl_path = Path(jsonl_path)
        self.sqlite_path = Path(sqlite_path)
        self.jsonl_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _init_db(self) -> None:
        with sqlite3.connect(self.sqlite_path) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_events (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL,
                    timestamp_utc TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL,
                    payload_json TEXT NOT NULL
                )
                """
            )

    def _last_hash(self) -> str:
        if not self.jsonl_path.exists():
            return "GENESIS"
        lines = [ln for ln in self.jsonl_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        if not lines:
            return "GENESIS"
        return str(json.loads(lines[-1])["entry_hash"])

    def append(self, event_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        prev_hash = self._last_hash()
        ts = dt.datetime.now(dt.timezone.utc).isoformat()
        body = {
            "event_id": event_id,
            "timestamp_utc": ts,
            "prev_hash": prev_hash,
            "payload": payload,
        }
        canonical = json.dumps(body, sort_keys=True, separators=(",", ":"))
        entry_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        record = dict(body, entry_hash=entry_hash)

        with self.jsonl_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record, sort_keys=True) + "\n")

        with sqlite3.connect(self.sqlite_path) as conn:
            conn.execute(
                "INSERT INTO audit_events (event_id, timestamp_utc, prev_hash, entry_hash, payload_json) VALUES (?, ?, ?, ?, ?)",
                (event_id, ts, prev_hash, entry_hash, json.dumps(payload, sort_keys=True)),
            )
        return record

    def get_trace(self, event_id: str) -> dict[str, Any] | None:
        with sqlite3.connect(self.sqlite_path) as conn:
            row = conn.execute(
                "SELECT event_id, timestamp_utc, prev_hash, entry_hash, payload_json "
                "FROM audit_events WHERE event_id = ? ORDER BY seq DESC LIMIT 1",
                (event_id,),
            ).fetchone()
        if not row:
            return None
        return {
            "event_id": row[0],
            "timestamp_utc": row[1],
            "prev_hash": row[2],
            "entry_hash": row[3],
            "payload": json.loads(row[4]),
        }

    def verify_chain(self) -> dict[str, Any]:
        """Cryptographically verify every link in the JSONL hash chain."""
        if not self.jsonl_path.exists():
            return {"valid": True, "entries": 0, "broken_at": None}

        lines = [ln for ln in self.jsonl_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        expected_prev = "GENESIS"
        pii_leaks = 0
        for idx, line in enumerate(lines):
            rec = json.loads(line)
            if rec.get("prev_hash") != expected_prev:
                return {"valid": False, "entries": len(lines), "broken_at": idx, "reason": "prev_hash_mismatch"}
            body = {
                "event_id": rec["event_id"],
                "timestamp_utc": rec["timestamp_utc"],
                "prev_hash": rec["prev_hash"],
                "payload": rec["payload"],
            }
            canonical = json.dumps(body, sort_keys=True, separators=(",", ":"))
            recomputed = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
            if recomputed != rec.get("entry_hash"):
                return {"valid": False, "entries": len(lines), "broken_at": idx, "reason": "entry_hash_tampered"}
            if scan_for_pii(rec["payload"]):
                pii_leaks += 1
            expected_prev = recomputed

        return {"valid": True, "entries": len(lines), "broken_at": None, "pii_leak_entries": pii_leaks}
