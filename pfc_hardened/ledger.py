"""Append-only, hash-chained receipt ledger (P1.4).

Receipts are appended as one JSON object per line. Each receipt carries
``prev_receipt_hash`` linking it to the previous line. Because ``receipt_hash``
covers the whole receipt, editing any single past receipt changes its hash and
breaks the linkage for every later receipt - verification of all of them fails.

This is intentionally a plain file: the tamper-evidence comes from the hash
chain, not from file permissions.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .canon import GENESIS_HASH


class ChainedLedger:
    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def read_all(self) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        out: list[dict[str, Any]] = []
        with self.path.open("r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    out.append(json.loads(line))
        return out

    def head_hash(self) -> str:
        records = self.read_all()
        if not records:
            return GENESIS_HASH
        return records[-1]["receipt_hash"]

    def append(self, receipt: dict[str, Any]) -> None:
        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(receipt, ensure_ascii=False) + "\n")
