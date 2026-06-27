"""Runtime paths for the hardened demo. All outputs are gitignored."""
from __future__ import annotations

from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[1]
RUNTIME_DIR = ROOT_DIR / ".pfc_hardened"
LEDGER_DIR = RUNTIME_DIR / "ledger"
BUNDLE_DIR = RUNTIME_DIR / "bundles"

# Default freshness window an enforcement point would apply to a *live*
# decision. Archived evidence bundles are inherently older than this, so the
# bundle verifier only enforces freshness when explicitly asked.
DEFAULT_FRESHNESS_SECONDS = 300


def default_ledger_path() -> Path:
    LEDGER_DIR.mkdir(parents=True, exist_ok=True)
    return LEDGER_DIR / "receipts.jsonl"
