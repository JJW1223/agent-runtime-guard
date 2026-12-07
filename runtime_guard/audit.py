"""Append-only, hash-chained audit receipts."""

from __future__ import annotations

import hashlib
import json
import threading
from pathlib import Path
from typing import Any


GENESIS_HASH = "0" * 64


def canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


class AuditStore:
    def __init__(self, path: Path):
        self.path = path
        self._lock = threading.Lock()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.touch(exist_ok=True)

    def _read_unlocked(self) -> list[dict]:
        records: list[dict] = []
        for line in self.path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            try:
                value = json.loads(line)
            except json.JSONDecodeError:
                records.append({"invalid": True, "raw": line[:120]})
                continue
            records.append(value)
        return records

    def append(self, receipt: dict) -> dict:
        with self._lock:
            records = self._read_unlocked()
            previous_hash = records[-1].get("entry_hash", GENESIS_HASH) if records else GENESIS_HASH
            body = {"previous_hash": previous_hash, "receipt": receipt}
            entry_hash = hashlib.sha256(canonical_json(body).encode("utf-8")).hexdigest()
            record = {**body, "entry_hash": entry_hash}
            with self.path.open("a", encoding="utf-8") as handle:
                handle.write(canonical_json(record) + "\n")
            return record

    def recent(self, limit: int = 20) -> list[dict]:
        with self._lock:
            return self._read_unlocked()[-limit:][::-1]

    def verify(self) -> dict:
        with self._lock:
            records = self._read_unlocked()
        previous_hash = GENESIS_HASH
        for index, record in enumerate(records):
            if record.get("invalid"):
                return {"valid": False, "entries": len(records), "failed_at": index}
            expected_body = {"previous_hash": previous_hash, "receipt": record.get("receipt")}
            expected_hash = hashlib.sha256(canonical_json(expected_body).encode("utf-8")).hexdigest()
            if record.get("previous_hash") != previous_hash or record.get("entry_hash") != expected_hash:
                return {"valid": False, "entries": len(records), "failed_at": index}
            previous_hash = expected_hash
        return {"valid": True, "entries": len(records), "head": previous_hash}

