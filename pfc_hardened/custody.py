"""Pluggable signer interface (P1).

``KeyCustody`` is the seam where, in a real deployment, a KMS/HSM-backed
signer would drop in. The signing key material never leaves the custodian:
callers hand it bytes and get back a signature. They never see the private
key, which is what lets the *mediator* process hold the key while the *agent*
process does not.

This file ships exactly one usable implementation, ``LocalDevKeyCustody``,
which is clearly labelled UNSAFE: it generates and holds a raw Ed25519 key in
local process memory (and optionally on disk). It exists only so the demo can
run with zero external dependencies. ``KmsKeyCustody`` is a documented stub
showing where a cloud-KMS / HSM client call goes; it never holds key bytes.
"""
from __future__ import annotations

import abc
from pathlib import Path
from typing import Optional

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .canon import sha256_hex


def _fingerprint(public_pem: bytes) -> str:
    return sha256_hex(public_pem)


def _key_id_from_fingerprint(fingerprint: str, prefix: str) -> str:
    return f"{prefix}-{fingerprint[:16]}"


class KeyCustody(abc.ABC):
    """Abstract custodian of a signing key.

    Implementations expose only: which key is active (id + fingerprint), the
    public key bytes, the ability to sign a message, and the ability to
    rotate to a fresh key. Private key bytes are never returned.
    """

    #: Human-readable label for where the key lives. Verifiers and docs use
    #: this to make the trust assumption explicit.
    custody_kind: str = "abstract"
    #: True only for implementations that hold raw key bytes in the process.
    unsafe: bool = False

    @property
    @abc.abstractmethod
    def key_id(self) -> str: ...

    @property
    @abc.abstractmethod
    def fingerprint(self) -> str: ...

    @abc.abstractmethod
    def public_key_pem(self) -> bytes: ...

    @abc.abstractmethod
    def sign(self, message: bytes) -> bytes: ...

    @abc.abstractmethod
    def rotate(self) -> str:
        """Generate/activate a new key. Returns the new key_id."""


class LocalDevKeyCustody(KeyCustody):
    """UNSAFE local-dev custodian. Holds a raw Ed25519 key in process memory.

    Do not use outside a demo/test. There is no isolation, no audit, no access
    control: anyone who can read this process's memory can read the key. The
    whole point of the hardening is that the *agent* process never instantiates
    this class - only the mediator/signer process does.
    """

    custody_kind = "local-dev-unsafe"
    unsafe = True

    def __init__(self, private_pem: Optional[bytes] = None, key_id_prefix: str = "local-dev") -> None:
        self._prefix = key_id_prefix
        if private_pem is not None:
            sk = serialization.load_pem_private_key(private_pem, password=None)
            if not isinstance(sk, Ed25519PrivateKey):
                raise ValueError("Expected an Ed25519 private key")
            self._sk = sk
        else:
            self._sk = Ed25519PrivateKey.generate()
        self._refresh()

    def _refresh(self) -> None:
        pk: Ed25519PublicKey = self._sk.public_key()
        self._public_pem = pk.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        self._fingerprint = _fingerprint(self._public_pem)
        self._key_id = _key_id_from_fingerprint(self._fingerprint, self._prefix)

    @property
    def key_id(self) -> str:
        return self._key_id

    @property
    def fingerprint(self) -> str:
        return self._fingerprint

    def public_key_pem(self) -> bytes:
        return self._public_pem

    def sign(self, message: bytes) -> bytes:
        return self._sk.sign(message)

    def rotate(self) -> str:
        self._sk = Ed25519PrivateKey.generate()
        self._refresh()
        return self._key_id

    def export_private_pem_UNSAFE(self) -> bytes:
        """Test-only escape hatch. Named loudly so it cannot be used by accident."""
        return self._sk.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )


class KmsKeyCustody(KeyCustody):
    """Documented seam for a KMS/HSM-backed signer. Intentionally not wired.

    In production this is where you would hold a key *reference* (an ARN, a
    key URI, an HSM slot handle) and delegate signing to the provider:

        def sign(self, message: bytes) -> bytes:
            return kms_client.sign(
                KeyId=self._key_arn,
                Message=message,
                MessageType="RAW",
                SigningAlgorithm="ED25519",
            )["Signature"]

    The signature comes back over the wire; the private key never enters this
    process. ``rotate`` would call the provider's CreateKey / UpdateAlias.

    It raises ``NotImplementedError`` here precisely because this is a
    public-safe demo: wiring a real KMS would require real credentials, which
    the demo must never carry.
    """

    custody_kind = "kms-hsm-seam"
    unsafe = False

    def __init__(self, key_reference: str) -> None:
        self.key_reference = key_reference

    @property
    def key_id(self) -> str:
        raise NotImplementedError("KMS seam: wire a real provider client here")

    @property
    def fingerprint(self) -> str:
        raise NotImplementedError("KMS seam: fetch the public key / fingerprint from the provider")

    def public_key_pem(self) -> bytes:
        raise NotImplementedError("KMS seam: provider.get_public_key(key_reference)")

    def sign(self, message: bytes) -> bytes:
        raise NotImplementedError("KMS seam: provider.sign(key_reference, message)")

    def rotate(self) -> str:
        raise NotImplementedError("KMS seam: provider.create_key / update_alias")
