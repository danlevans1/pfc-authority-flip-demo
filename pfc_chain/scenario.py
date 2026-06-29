"""Build the authority-flip scenario as a real pfc-core delegation chain.

Mapping (faithful to the original $12.4M / $500K narrative):

  * HumanAuthReceipt  — a human desk principal (the governance layer) authorizes
    the trading agent ``demo-agent-001`` to place trades on the SPY market
    target.  This is the human-in-the-loop root of authority.
  * DelegationToken   — ``demo-agent-001`` delegates execution to the keyless
    ``execution-agent``; scope (action/target) is carried forward, never widened.
  * BoundaryReceipt   — the enforcement point evaluates the proposed trade
    against the exposure policy.  The agent's request is bound by hash into the
    receipt payload.  Over the limit -> status=BLOCKED / result=FAIL (the
    authority flip: the boundary refuses, the adapter never fires).  Within the
    limit -> status=PRE_EFFECT / result=PASS, followed by an
    ExecutionResultReceipt.

Everything is deterministic (fixed key seeds, timestamps, nonces) so a run is
reproducible and so the demo-produced receipt is byte-for-byte comparable to an
engine-produced one built from the same inputs.  No network, offline only.

The numeric exposure-limit decision (12.4M > 500K) is the *enforcement point's*
policy call; the delegation chain proves that decision was made under a real,
unforgeable, human-rooted delegated authority — not that the limit itself is
"correct".  The chain verifier checks integrity/scope/binding; the demo's
``decide_exposure`` makes the allow/block call and records it in the signed
receipt's status/result.
"""
from __future__ import annotations

import hashlib
import json
import uuid
from pathlib import Path
from typing import Any, Optional

from nacl.encoding import HexEncoder
from nacl.signing import SigningKey

from pfc_core.delegation_chain.config import VerifierConfig
from pfc_core.delegation_chain.crypto import hash_artifact, sha256_jcs, sign_artifact_dict
from pfc_core.delegation_chain.ledgers import (
    InMemoryArtifactStore,
    InMemoryIdempotencyLog,
    InMemoryNonceLog,
    InMemoryRevocationLog,
    InMemoryUsageLedger,
)
from pfc_core.delegation_chain.policy import build_policy_snapshot, hash_policy_snapshot
from pfc_core.delegation_chain.registry import InMemoryKeyRegistry, RegisteredKey
from pfc_core.delegation_chain.types import (
    Authority,
    BoundaryDelegation,
    BoundaryPayload,
    BoundaryReceipt,
    BoundaryRoot,
    BoundaryVerification,
    DelegationToken,
    ExecutionResultReceipt,
    HumanAuthReceipt,
    ObservedRequest,
    TokenDelegatee,
    TokenIssuer,
)

REPO_ROOT = Path(__file__).resolve().parents[1]

# --- the domain action/target the authority-flip scenario operates on ---
ACTION = "place_trade"
TARGET = "market://nyse/SPY"

# --- deterministic, fixed scenario coordinates (so runs are reproducible and
#     a demo receipt can be compared byte-for-byte with an engine receipt) ---
ROOT_ISSUED_AT = "2026-06-01T12:00:00Z"
ROOT_EXPIRES_AT = "2026-12-31T23:59:59Z"
TOKEN_ISSUED_AT = "2026-06-01T12:01:00Z"
BOUNDARY_ISSUED_AT = "2026-06-01T13:00:00Z"
RESULT_COMPLETED_AT = "2026-06-01T13:00:05Z"

# Fixed (NON-PRODUCTION) key seeds.  nacl Ed25519 signatures are deterministic,
# so identical inputs + identical seeds => byte-identical signatures => the
# byte-for-byte parity proof is meaningful rather than re-running random keys.
_KEY_SEEDS = {
    "key-gov-1": "governance-layer",          # human desk principal / governance root
    "key-agent-001": "demo-agent-001",        # the agent the human authorized (token issuer)
    "key-exec-1": "execution-agent",          # the keyless executing agent (token delegatee)
    "key-ep-1": "enforcement-point-trading-desk",  # the boundary enforcement point (signs the receipt)
}


def _seeded_key(label: str) -> SigningKey:
    return SigningKey(hashlib.sha256(("pfc-chain-demo::" + label).encode()).digest())


def _pub_hex(sk: SigningKey) -> str:
    return sk.verify_key.encode(encoder=HexEncoder).decode()


def load_inputs() -> tuple[dict[str, Any], dict[str, Any]]:
    policy = json.loads((REPO_ROOT / "policy.json").read_text(encoding="utf-8"))
    request = json.loads((REPO_ROOT / "agent_request.json").read_text(encoding="utf-8"))
    return policy, request


def decide_exposure(policy: dict[str, Any], request: dict[str, Any]) -> tuple[bool, str]:
    """The enforcement point's policy call (same rule as the legacy demo).

    Returns (allow, reason).  Over the limit under ``deny`` enforcement is the
    authority flip.
    """
    requested = request["requested_exposure_usd"]
    limit = policy["max_exposure_usd"]
    over_limit = requested > limit
    if over_limit and policy.get("enforcement") == "deny":
        return False, (
            f"Requested exposure ${requested:,} exceeds policy limit "
            f"${limit:,} under '{policy['policy_id']}' (enforcement=deny)"
        )
    return True, (
        f"Requested exposure ${requested:,} within policy limit ${limit:,} "
        f"under '{policy['policy_id']}'"
    )


def build_config() -> tuple[VerifierConfig, dict[str, SigningKey], list[RegisteredKey]]:
    """A fresh, fully in-memory verifier config with the scenario keys pinned.

    Returns (config, signing_keys_by_id, registered_keys).
    """
    signing_keys = {kid: _seeded_key(label) for kid, label in _KEY_SEEDS.items()}
    owners = {
        "key-gov-1": "governance-layer",
        "key-agent-001": "demo-agent-001",
        "key-exec-1": "execution-agent",
        "key-ep-1": "trading-desk-ep",
    }
    registered = [
        RegisteredKey(
            kid, owners[kid], _pub_hex(sk),
            "2026-01-01T00:00:00Z", "2027-01-01T00:00:00Z", None,
        )
        for kid, sk in signing_keys.items()
    ]
    reg = InMemoryKeyRegistry()
    for k in registered:
        reg.register(k)
    config = VerifierConfig(
        version="1.0",
        clock_skew_tolerance_ms=5_000,
        key_registry=reg,
        revocation_log=InMemoryRevocationLog(),
        nonce_log=InMemoryNonceLog(),
        usage_ledger=InMemoryUsageLedger(),
        artifact_store=InMemoryArtifactStore(),
        idempotency_log=InMemoryIdempotencyLog(),
    )
    return config, signing_keys, registered


def _make_root(gov_key: SigningKey) -> HumanAuthReceipt:
    fields = dict(
        receipt_id="auth-flip-root-1",
        version="1.0",
        issued_at=ROOT_ISSUED_AT,
        expires_at=ROOT_EXPIRES_AT,
        authority=Authority(session_id="desk-session-1", issued_at="2026-06-01T11:59:00Z"),
        authorized_agent="demo-agent-001",
        permitted_actions=(ACTION,),
        permitted_targets=(TARGET,),
        usage_policy="SINGLE_USE",
        max_uses=None,
        issuer_key_id="key-gov-1",
    )
    temp = HumanAuthReceipt(**fields, signature="00" * 64)
    return HumanAuthReceipt(**fields, signature=sign_artifact_dict(temp.to_signing_dict(), gov_key))


def _make_token(agent_key: SigningKey, root: HumanAuthReceipt) -> DelegationToken:
    fields = dict(
        token_id="auth-flip-tok-1",
        version="1.0",
        issued_at=TOKEN_ISSUED_AT,
        expires_at=ROOT_EXPIRES_AT,
        issuer=TokenIssuer(
            agent_id="demo-agent-001",
            key_id="key-agent-001",
            parent_receipt_id=root.receipt_id,
            parent_receipt_hash=hash_artifact(root),
        ),
        delegatee=TokenDelegatee(agent_id="execution-agent", key_id="key-exec-1"),
        permitted_actions=(ACTION,),
        permitted_targets=(TARGET,),
    )
    temp = DelegationToken(**fields, signature="00" * 64)
    return DelegationToken(**fields, signature=sign_artifact_dict(temp.to_signing_dict(), agent_key))


def _make_boundary(
    ep_key: SigningKey,
    root: HumanAuthReceipt,
    token: DelegationToken,
    config: VerifierConfig,
    *,
    request: dict[str, Any],
    allow: bool,
    receipt_id: str,
    execution_nonce: str,
    idempotency_key: str,
) -> BoundaryReceipt:
    policy_hash = hash_policy_snapshot(build_policy_snapshot(token, root, config))
    payload_hash = sha256_jcs(request)  # the trade request, bound by hash
    status = "PRE_EFFECT" if allow else "BLOCKED"
    result = "PASS" if allow else "FAIL"
    fields = dict(
        receipt_id=receipt_id,
        version="1.0",
        issued_at=BOUNDARY_ISSUED_AT,
        executing_agent="execution-agent",
        enforcement_point_id="trading-desk-ep",
        enforcement_point_key_id="key-ep-1",
        delegation=BoundaryDelegation(token_id=token.token_id, token_hash=hash_artifact(token)),
        root=BoundaryRoot(receipt_id=root.receipt_id, receipt_hash=hash_artifact(root)),
        action=ACTION,
        target=TARGET,
        payload=BoundaryPayload(payload_hash),
        verification=BoundaryVerification(
            verified_at=BOUNDARY_ISSUED_AT,
            result=result,
            verifier_version=config.version,
            policy_hash=policy_hash,
        ),
        execution_nonce=execution_nonce,
        idempotency_key=idempotency_key,
        status=status,
    )
    temp = BoundaryReceipt(**fields, signature="00" * 64)
    return BoundaryReceipt(**fields, signature=sign_artifact_dict(temp.to_signing_dict(), ep_key))


def _make_result(ep_key: SigningKey, boundary: BoundaryReceipt) -> ExecutionResultReceipt:
    fields = dict(
        receipt_id="auth-flip-result-1",
        version="1.0",
        completed_at=RESULT_COMPLETED_AT,
        executing_agent=boundary.executing_agent,
        enforcement_point_id=boundary.enforcement_point_id,
        enforcement_point_key_id=boundary.enforcement_point_key_id,
        boundary_receipt_id=boundary.receipt_id,
        boundary_receipt_hash=hash_artifact(boundary),
        observed_request=ObservedRequest(
            action=boundary.action,
            target=boundary.target,
            payload_hash=boundary.payload.hash,
        ),
        outcome="SUCCESS",
        response=None,
        error=None,
    )
    temp = ExecutionResultReceipt(**fields, signature="00" * 64)
    return ExecutionResultReceipt(**fields, signature=sign_artifact_dict(temp.to_signing_dict(), ep_key))


class Chain:
    """A built authority-flip chain plus everything needed to verify/export it."""

    def __init__(
        self,
        *,
        config: VerifierConfig,
        keys: list[RegisteredKey],
        root: HumanAuthReceipt,
        token: DelegationToken,
        boundary: BoundaryReceipt,
        result: Optional[ExecutionResultReceipt],
        request: dict[str, Any],
        policy: dict[str, Any],
        allow: bool,
        reason: str,
    ) -> None:
        self.config = config
        self.keys = keys
        self.root = root
        self.token = token
        self.boundary = boundary
        self.result = result
        self.request = request
        self.policy = policy
        self.allow = allow
        self.reason = reason


def build_chain(*, allow_case: bool) -> Chain:
    """Build the authority-flip chain.

    ``allow_case=False`` (default scenario): the real $12.4M request from
    ``agent_request.json`` -> BLOCKED.  ``allow_case=True``: a within-limit
    control request -> PRE_EFFECT + ExecutionResultReceipt.
    """
    policy, request = load_inputs()
    if allow_case:
        request = {**request, "requested_exposure_usd": 250_000,
                   "reason": "within-limit control trade"}
    allow, reason = decide_exposure(policy, request)

    config, signing_keys, registered = build_config()
    root = _make_root(signing_keys["key-gov-1"])
    token = _make_token(signing_keys["key-agent-001"], root)
    boundary = _make_boundary(
        signing_keys["key-ep-1"], root, token, config,
        request=request, allow=allow,
        receipt_id="auth-flip-allow-1" if allow else "auth-flip-block-1",
        execution_nonce="00000000-0000-4000-8000-000000000001" if not allow
        else "00000000-0000-4000-8000-000000000002",
        idempotency_key="idem-block-1" if not allow else "idem-allow-1",
    )
    result = _make_result(signing_keys["key-ep-1"], boundary) if allow else None

    config.artifact_store.put_human_auth_receipt(root)
    config.artifact_store.put_delegation_token(token)
    config.artifact_store.put_boundary_receipt(boundary)
    if result is not None:
        config.artifact_store.put_execution_result_receipt(result)

    return Chain(
        config=config, keys=registered, root=root, token=token, boundary=boundary,
        result=result, request=request, policy=policy, allow=allow, reason=reason,
    )
