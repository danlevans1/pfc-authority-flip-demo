[![CI](https://github.com/danlevans1/pfc-authority-flip-demo/actions/workflows/ci.yml/badge.svg)](https://github.com/danlevans1/pfc-authority-flip-demo/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](./LICENSE)

# pfc-authority-flip-demo

PFC Authority Flip Demo shows how an AI agent's execution authority is revoked at the boundary before a real-world action occurs — recorded as a **real pfc-core delegation-chain receipt** that a third party can verify offline, with no trust in the producing engine.

A simulated trading agent requests a $12,400,000 trade while policy allows up to $500,000. The enforcement point blocks it at the boundary and records the decision as a signed, hash-linked delegation chain (HumanAuthReceipt → DelegationToken → BoundaryReceipt). A within-limit control trade is allowed and produces an ExecutionResultReceipt.

> **Phase 5 cutover.** This demo now runs entirely on the **pfc-core** engine. It no longer carries its own canonicalization, crypto, or verifier — it produces genuine pfc-core artifacts (NFC + RFC 8785 JCS, Ed25519 via libsodium/nacl) and verifies them with pfc-core's own verifier **and** its engine-independent standalone verifier. The defining property: **a demo-produced receipt is byte-for-byte identical to an engine-produced receipt for the same decision, and both verify under `pfc_core.standalone.verify_bundle`.** The earlier bespoke single-/two-process demo (`pfc_engine.py`, `pfc_hardened/`) has been retired.

## Try it now

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt   # pulls pfc-core (private; needs SSH access)
python run_chain_demo.py
```

`pfc-core` is a **private** dependency, pinned by git+ssh to a fixed tag (`v0.5.0-phase4`). For local co-development, install it editable instead: `pip install -e ../pfc-core` (see `requirements.txt`).

## What it demonstrates

- Agent requests $12.4M exposure; policy limit is $500K.
- The decision is recorded as a real **delegation chain**:
  - **HumanAuthReceipt** — a human desk principal authorizes the trading agent.
  - **DelegationToken** — that agent delegates execution to the keyless executing agent; scope (action/target) is carried forward, never widened.
  - **BoundaryReceipt** — the enforcement point evaluates the trade. Over the limit → `status=BLOCKED` / `result=FAIL` (the authority flip; no effect occurs). Within the limit → `status=PRE_EFFECT` / `result=PASS`, followed by an **ExecutionResultReceipt**.
- The evidence is exported as an offline bundle and verified two ways: the rich engine verifier (`verify_chain_at_boundary_issuance`) and the engine-**independent** standalone verifier (`pfc_core.standalone.verify_bundle`, zero engine imports, zero network).

```mermaid
flowchart LR
    A[Human approval\nHumanAuthReceipt] --> B[Delegation\nDelegationToken]
    B --> C{Boundary decision\nBoundaryReceipt}
    C -->|Within policy| D[PRE_EFFECT / PASS]
    D --> E[ExecutionResultReceipt]
    C -->|Over limit| F[BLOCKED / FAIL]
    F --> G[Real-world action blocked]
    D --> H[Offline evidence bundle]
    F --> H
    H --> I[Standalone verifier\nno engine imports]
```

This demonstrates enforceable interruption recorded as independently verifiable evidence — not advisory logging.

## The parity claim (and how it's proven)

`pfc_chain/parity.py` (exercised by `tests/test_chain_parity.py` and printed by `run_chain_demo.py`) proves, for both the BLOCK and ALLOW cases:

- **Deterministic** — rebuilding the chain yields byte-identical canonical bytes, signatures, and hashes.
- **Demo receipt == engine receipt, byte-for-byte** — an independently constructed engine-side reference receipt (raw `pfc_core` API, no demo helpers) is identical to the demo's: same signing dict, same canonical bytes, same signature, same hash.
- **One canonical form** — the engine canonicalizer and the standalone verifier's independent re-implementation produce identical bytes for the demo receipt.
- **Verifies under both** the engine verifier and the standalone verifier.

**Honest scope.** This particular receipt is pure ASCII + integer USD amounts, so the retired demo's old `stable_json` and the engine's NFC+JCS happen to produce *identical bytes for it* — they diverge only on floats (`1000.0`→`1000`) and non-NFC Unicode. The cutover's value here is unifying the **schema, the crypto stack, and the verifier**, and adopting the one canonicalizer that is correct in general — not a byte change on this receipt. The concrete before/after that does bite: the old flat decision-receipt schema does **not** verify under the engine's standalone verifier (different document); the new delegation-chain receipt does.

## Threat model (what pfc-core closes, and what it does not)

The engine enforces these; this demo records and verifies them.

- **Credential starvation.** A prompt-injected/compromised *agent* cannot mint a valid receipt — it holds no enforcement-point signing key and has no signing path. (Enforced by pfc-core's two-process boundary; this demo models the keyless executing agent in the chain.)
- **Key-pinned, scope-checked chain.** Forged/unknown-key receipts, scope escalation beyond the token, and re-pointed/re-ordered receipts each fail a distinct, enforced check.
- **Tamper-evidence.** Artifacts are signed and hash-linked to their parents; editing one breaks verification of the chain.
- **Independent verifiability.** A third party verifies the offline bundle with zero network and no engine imports, against fingerprints pinned out-of-band.

### What this still does NOT prove (out of scope)

- **Mediator host / key compromise.** Credential starvation removes the *agent's* ability to self-authorize; it does not remove the trust root. Own the mediator host or its key and forgery is reinstated.
- **Real wall-clock time in this demo.** pfc-core supports RFC 3161 time anchors; this text demo runs in `dev` timestamp mode (no external TSA), so it proves chain integrity, not correspondence to true external time.
- **Production key custody.** pfc-core's `KmsKeyCustody` (AWS KMS Ed25519) is the production seam; this demo uses deterministic in-memory dev keys for reproducibility and must not be used to protect real value.

## Files

- `pfc_chain/scenario.py` — builds the authority-flip chain from `policy.json` + `agent_request.json` using pfc-core.
- `pfc_chain/parity.py` — the byte-for-byte parity proof (demo receipt == engine receipt; verifies under both verifiers).
- `pfc_chain/render.py` — plain-language rendering of the decision.
- `run_chain_demo.py` — runs both cases, renders them, prints the parity proof.
- `tests/test_chain_parity.py` — the parity gate.
- `policy.json`, `agent_request.json` — the scenario inputs ($500K limit, $12.4M request).

`pfc-core` itself (the engine, private) holds the delegation-chain types, NFC+JCS canonicalization, the key-pinned verifier, the two-process boundary, KMS custody seam, RFC 3161 time authority, and the standalone verifier.

## 10,000 Stability Run

Implementation location: `pfc_scale/`.
Runtime outputs:
- `pfc_scale/ledger/` (JSONL ledgers, sqlite index, logs)
- `pfc_scale/keys/` (local dev keys only)
- `/tmp/pfc_sandbox/` (execution sandbox)

### 1. Start Redis

Supported real-Redis options on macOS:

`A) Homebrew (preferred on this machine)`

```bash
brew install redis
brew services start redis
redis-cli ping
```

`B) Docker (optional, only if Docker Desktop works)`

```bash
docker run -d --rm -p 6379:6379 --name pfc-redis redis:7
```

Redis reference: [Install Redis on macOS using Homebrew](https://redis.io/docs/latest/operate/oss_and_stack/install/archive/install-redis/install-redis-on-mac-os/).

### 2. Install deps

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r pfc_scale/requirements.txt
```

### 3. Start gate service

```bash
uvicorn pfc_scale.gate_service:app --host 127.0.0.1 --port 8000
```

### 4. Start worker

```bash
python3 -m pfc_scale.worker --redis-url redis://127.0.0.1:6379/0 --consumer-name worker-1 --run-id run-10000 --max-messages 10000
```

### 5. Enqueue 10,000 intents

```bash
python3 scripts/enqueue_10000_intents.py --redis-url redis://127.0.0.1:6379/0 --stream pfc:intents --count 10000
```

### 6. Run replay check

```bash
python3 scripts/replay_check.py --sample-size 200
python3 scripts/replay_check.py --run-id run-10000 --sample-size 200
```

Ledger files are cumulative across runs. Use `--run-id` for a per-run audit view with the same verification rules.

### 7. Fault injection

```bash
bash scripts/fault_injection_run.sh
```

## Crash Recovery Proof

Run deterministic crash/restart proof with real Redis only:

```bash
bash scripts/run_crash_recovery_10000.sh
```

This validates:
- worker crashes mid-run after terminal receipt write (`CRASH_INJECTED`)
- restart reclaims pending messages via consumer-group recovery
- no double execution (idempotency by `intent_id`)
- replay verification remains strict and clean (`mismatches=0`)
- no stuck pending messages (`XPENDING=0` at completion)

### Expected run summary format

```text
total_messages=10000
unique_intents=9900
receipts_written=10000
duplicate_messages=100
allowed_executed=X
denied=Y
malformed=Z
expired_blocked=M
mismatches=0
```

Execution idempotency is enforced by `intent_id`. Duplicate stream messages with the same `intent_id` do not execute twice and produce a signed `duplicate_ack` receipt linked to original decision evidence.
