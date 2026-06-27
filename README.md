[![CI](https://github.com/danlevans1/pfc-authority-flip-demo/actions/workflows/ci.yml/badge.svg)](https://github.com/danlevans1/pfc-authority-flip-demo/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](./LICENSE)

# pfc-authority-flip-demo

PFC Authority Flip Demo shows how an AI agent's authority can be revoked at the execution boundary before a real-world action occurs, with a deterministic signed receipt and replayable verification.

A simulated agent requests a $12,400,000 trade while policy allows up to $500,000. The engine deterministically revokes execution authority, blocks the trade, and emits a signed replayable artifact.

## Try it now

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python run_demo.py
python verify_replay.py
```

## Two-process + attested-clock demo (hardened)

The original demo above runs in a single trusted process. The hardened demo
runs the same authority-flip scenario across a real process boundary, with the
signing key held only by the mediator and time anchored by a separate clock
authority:

```bash
python run_two_process_demo.py
```

This spawns three processes — an **agent** (holds no key, proposes the $12.4M
intent), a **mediator/signer** (sole holder of the Ed25519 signing key,
evaluates policy, signs chained receipts), and a **clock authority** (holds a
separate key, issues signed monotonic time anchors). It shows the authority
flip, demonstrates that a malicious agent self-signing an `ALLOW` is rejected,
exports an offline evidence bundle, and re-validates it with a standalone
verifier that imports none of the engine internals:

```bash
python verify_bundle.py --bundle .pfc_hardened/bundles/evidence_bundle.json \
  --expect-signer-fingerprint <fingerprint> --expect-clock-fingerprint <fingerprint>
```

See `HARDENING_NOTES.md` for why this is credible and what it still does not
prove, and `DIFFERENTIATION.md` for PFC's distinguishing property —
credential starvation (the agent holds no key and cannot self-authorize),
proved against an actively cheating agent in `tests/test_credential_starvation.py`.

```mermaid
flowchart LR
    A[AI Agent Request] --> B[PFC Policy Runtime]
    B --> C{Execution Boundary Decision}
    C -->|Within policy| D[Authority remains active]
    D --> E[Simulated action may proceed]
    C -->|Policy violation| F[Authority revoked]
    F --> G[Real-world action blocked]
    F --> H[Signed Receipt]
    H --> I[Offline Replay Verification]
```

## What it demonstrates

- Agent requests $12.4M exposure
- Policy limit is $500K
- Execution authority is revoked (trade blocked)
- Signed decision artifact is produced (Ed25519)
- Replay verification recomputes hashes + verifies signature (PASS)

This demonstrates enforceable interruption, not advisory logging.

## Why this matters

This is not logging, monitoring, or advisory guardrails after an agent has already acted. The policy runtime makes an enforceable interruption before execution, so a blocked action never reaches the real-world system it was trying to affect.

The signed receipt makes the decision deterministic, portable, and replayable offline: reviewers can verify what policy was applied, what request was evaluated, and why execution authority was revoked.

## Who this is for

- AI agent developers
- Security engineers
- Fintech/payment teams
- Infrastructure teams
- AI governance researchers

## Recommended GitHub topics

`ai-governance`, `ai-security`, `ai-agents`, `runtime-security`, `policy-engine`, `execution-control`, `cryptography`, `ed25519`, `deterministic-systems`, `agentic-ai`

## Security Properties Demonstrated

- Deterministic decision hashing from stable JSON (`sort_keys=True`, compact separators) and SHA-256.
- Ed25519 signature over UTF-8 bytes of `decision_hash`.
- Replay verifier recomputes hashes and checks signature integrity.

## Threat Model

### Now in scope (closed and tested)

- **The agent cannot forge an authorization.** The agent process holds no
  signing key; a separate mediator/signer process is the sole key holder.
  A malicious agent that self-signs a receipt is rejected by any verifier that
  pins the mediator's fingerprint.
- **Backdating is detected.** Each receipt binds a time anchor signed by a
  separate clock authority plus a strictly increasing sequence number. A
  receipt whose `issued_at` predates its predecessor, or whose counter is
  rewound, fails the audit.
- **The receipt chain is tamper-evident.** Receipts are hash-chained; editing
  any past receipt breaks verification of every later receipt.
- **Evidence is independently verifiable.** The offline bundle is validated by
  a standalone verifier with zero network calls and no engine imports.
- **Key identity is pinned.** Verification checks *which* key signed (key-id +
  fingerprint) and supports key rotation.

### Property → threat mapping

| Hardened property | Threat it closes | Where |
|---|---|---|
| Two-process key separation (agent has no key) | Compromised/malicious agent mints its own approval | `pfc_hardened/mediator.py`, `agent.py`; `AgentForgeTests` |
| Clock authority signs anchors; mediator cannot mint time | Compromised enforcement point fabricates a timestamp | `pfc_hardened/clock_authority.py`; `BackdatingClosureTests` |
| Monotonic sequence + non-decreasing `issued_at` | Backdating / rewinding / reordering receipts | `pfc_hardened/audit.py`; `test_backdated_*`, `test_rewound_*` |
| Freshness window check | Replaying a stale receipt as current | `audit.py`; `test_stale_receipt_*` |
| Hash-chained append-only ledger | Silent edit/removal of a past receipt | `pfc_hardened/ledger.py`; `LedgerTamperTests` |
| Key-id / fingerprint pinning + rotation | Accepting a receipt from the wrong/old key | `pfc_hardened/custody.py`; `RotationPinningTests` |
| Standalone offline bundle verifier | Having to trust the producing system to check it | `verify_bundle.py`; `StandaloneVerifierTests` |

### What this still does NOT prove (out of scope)

- **Real wall-clock time.** The clock authority is a *local, simulated* time
  source, not a real external timestamping authority (RFC 3161 TSA / Roughtime).
  The demo proves monotonicity and separation of the time key, not
  correspondence to true time.
- **Clock-key or signer-key compromise.** If the clock authority's key is
  stolen, backdating is again possible; if the signer key is stolen, forgery is
  again possible. Separation raises the bar; it does not remove key custody as a
  trust root.
- **Production key custody.** The shipped `LocalDevKeyCustody` holds raw keys in
  process memory and is labelled unsafe. The `KmsKeyCustody` seam is documented
  but intentionally not wired — doing so needs real credentials a public demo
  must not carry.
- **Host compromise of the mediator.** A fully compromised mediator host can
  still refuse service or sign within-policy decisions; the demo bounds
  *backdating and forgery*, not availability or insider misuse of a valid key.
- **Cross-language canonicalization equivalence**, and the original assumption
  that policy/request inputs are well-formed JSON.

## Run in under a minute

```bash
python3 -m venv .venv && source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python run_demo.py
python verify_replay.py
python -m unittest
```

## Independent Verification

```bash
python verify_replay.py --artifact artifacts/decision_record.json --public-key keys/public_key.pem
```

Note: Verification requires the verifier to obtain and pin the expected public key (or fingerprint) from a trusted channel. The fingerprint identifies which key signed the record, not whether the key is trusted.

## Expected output (example)

```text
=== Deterministic Authority Flip Demo ===
Requested exposure: $12,400,000
Policy max exposure: $500,000
STATUS: EXECUTION AUTHORITY REVOKED
REASON: Requested exposure exceeds policy limit
RESULT: Trade blocked.
Artifact written: artifacts/decision_record.json
Replay verification: PASS
```

```text
Replay verification: PASS
- policy_hash match: OK
- request_hash match: OK
- decision_core match: OK
- decision_hash match: OK
- public_key_fingerprint match: OK
- signature verify (OK): OK
```

## Air-gapped / offline install

```bash
# On an internet-connected machine
python3 -m venv .venv_tmp && source .venv_tmp/bin/activate
python -m pip install --upgrade pip
mkdir -p vendor
python -m pip download -r requirements.txt -d vendor
deactivate

# On the offline machine
python3 -m venv .venv && source .venv/bin/activate
python -m pip install --no-index --find-links vendor -r requirements.txt
```

- `keys/` is generated on first run and is gitignored.
- `decision_hash` excludes timestamps, so replay hash inputs are deterministic.
- Signature is over `decision_hash` UTF-8 bytes.

## Replay verification meaning

`verify_replay.py` recomputes `policy_hash`, `request_hash`, and `decision_hash` from source inputs, then verifies the Ed25519 signature in the artifact. PASS means the decision can be replayed and cryptographically validated.

## Notes

- No network calls or external services are used.
- `timestamp_utc` is stored separately in the artifact and does not affect `decision_hash`.

## Files

- `pfc_engine.py`: deterministic hashing, policy decisioning, key handling, signing
- `run_demo.py`: runs scenario, writes artifact, runs replay verification
- `verify_replay.py`: replay + signature checks with PASS/FAIL exit status
- `tests/test_replay.py`: blocked-path and allow-path tests
- `run_two_process_demo.py`: hardened agent/mediator/clock demo across processes
- `verify_bundle.py`: standalone offline bundle verifier (no engine imports, no network)
- `pfc_hardened/`: two-process split, attested clock, KeyCustody seam, hash-chained ledger, auditor, bundle
- `tests/test_hardened.py`: adversarial tests (agent-forge, backdating, rewind, stale, chain tamper, rotation)
- `tests/test_credential_starvation.py`: adversarial tests for credential starvation (self-signed forgery, replay out of context, mediator refuses a violating request, mediator-side enforcement)
- `HARDENING_NOTES.md`: reviewer-facing rationale and explicit non-claims
- `DIFFERENTIATION.md`: PFC's distinguishing property (credential starvation) and a fair contrast with the delegation-receipt model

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
