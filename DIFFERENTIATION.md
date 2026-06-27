# What makes PFC different: credential starvation

The delegation-receipt pattern is standardizing. Signed receipts, hash-chaining,
revocation, replay detection, and pre-execution verification are converging
across the field — the IETF Delegation Receipt Protocol draft
(`draft-nelson-agent-delegation-receipts`, currently draft-10, an Internet-Draft
and work in progress, not a ratified standard), Authproof, Attested
Intelligence, the Microsoft Agent Governance Toolkit. PFC implements those
primitives too, and tracks the emerging spec for them (see issue #3). They are
becoming table stakes, and PFC does not position on them.

PFC's distinguishing property is architectural, and it is not present in the
receipt spec or the products tracking it: **credential starvation enforced by a
two-process boundary.** The agent process holds no signing key. A separate
mediator process is the sole key holder, and it is the mediator — not the agent —
that evaluates policy, signs, and decides what gets authorized. The agent can
propose; it cannot approve.

## Prevent, not detect

This is the core distinction. Most signed-receipt governance *detects*
self-authorization after the fact: the agent acts, a receipt is produced, and a
verifier later catches a forgery or a tampered log. Credential starvation
*prevents* it. An agent that holds no key cannot produce a valid receipt in the
first place, no matter what it is instructed or prompt-injected to do. There is
no honest receipt to forge and no dishonest one that verifies. The failure is
designed out of reach rather than caught on the way out.

The adversarial suite proves this against an agent that is *actively trying to
cheat*, not one that politely declines to misbehave (see
`tests/test_credential_starvation.py`):

- **It mints its own keypair and self-signs an ALLOW.** Rejected by the verifier:
  the key is not the pinned mediator key (`KEY_NOT_PINNED`). Spoofing the key-id
  label only moves the failure one step later (`FINGERPRINT_MISMATCH` /
  `SIG_INVALID`). The authority lives in the key, which the agent does not hold.
- **It replays a genuine receipt in a different context.** A receipt is
  cryptographically bound to the exact request it was issued for. Re-presenting a
  valid ALLOW to authorize a different action is rejected by request binding
  (`CONTEXT_MISMATCH`); editing the receipt to re-point it breaks the mediator
  signature (`SIG_INVALID`). Receipts are not bearer tokens.
- **It asks the mediator to sign a policy-violating request.** The mediator
  evaluates policy itself and signs an `AUTHORITY_REVOKED` receipt — never an
  ALLOW. The signing authority enforces policy, so no request phrasing yields a
  signed approval the agent is not entitled to.

Enforcement therefore lives where the credential lives. The agent's only path to
an effect is to *propose* across the process boundary; the mediator's protocol
exposes no sign path and never emits private-key material. This is asserted, not
just asserted-about, in `MediatorSideEnforcement`.

## A fair contrast with the receipt-spec model

This is complementary to DRP, not superior to it. The two secure different
boundaries:

- **DRP** secures the *user → operator → agent* instruction chain. The authorizing
  user signs the delegation; the agent verifies a valid receipt before it acts;
  key compromise is mitigated by hardware custody (FIDO2/TPM). The agent checks
  itself, and the trust anchor is the user's key.
- **PFC** secures the *agent → effect* execution boundary. The agent never holds
  the key, so a compromised or prompt-injected agent cannot self-authorize. The
  mediator is the verification and signing authority.

A serious deployment would want both: DRP's user-anchored delegation integrity
*and* PFC's structural prevention of agent self-authorization. They overlap but
do not substitute for each other.

A precise note on DRP §7 (Model State Attestation), since it is the closest
neighbor: §7 attests *which model* is running — it detects substitution of the
model binary or configuration. It does not change *who holds the key*. Credential
starvation is orthogonal to §7 and survives it: even with a fully attested model,
if the agent process held the signing key it could still self-authorize, and if
it holds no key it cannot — regardless of what model is attested. Prevent-vs-detect
is a separate axis from model-identity attestation.

## Honest limits

Credential starvation raises the bar; it does not remove the need for real key
custody, and it is not a completeness claim.

- **The mediator host and key are still a trust root.** Compromise the mediator —
  steal its key, or own the host it runs on — and forgery is reinstated. The
  property is that the *agent alone* cannot self-authorize, not that the system
  has no trust root. Real deployments still need the documented KMS/HSM custody
  seam wired to a real provider (`pfc_hardened/custody.py`); the shipped
  `LocalDevKeyCustody` holds raw keys in process memory and is labelled unsafe.
- **This is an enforcement-architecture property, not greater conformance.** PFC
  does not claim to be more complete or more standards-conformant than DRP on
  receipt semantics. On those it tracks the emerging spec (issue #3). The claim
  here is narrow and structural: the agent is starved of the credential.
- **This is protocol-level starvation, not OS sandbox isolation.** The demo runs
  the agent, mediator, and clock as separate processes that exchange only
  proposals and receipts — the agent is given no key and no sign path over that
  boundary. It does not run them under separate OS users, seccomp, or memory
  isolation. Hardening the *process* boundary into a real *security* boundary
  (so a compromised agent cannot read the mediator's memory or spoof the IPC) is
  a deployment concern, not something this public demo proves.
- **It is a simulation.** No real funds, no network mutation, no deployment. The
  point is to make the structural property checkable, not to ship a product.
