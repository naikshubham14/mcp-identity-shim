"""
Cryptographic signing for mcp-identity-shim.

Provides two concrete Signer implementations (Ed25519 and ECDSA P-256) plus
a high-level ``sign_assertion`` helper that binds them to the assertion
primitives defined in ``assertion.py``.

Design decisions:
- Abstract ``Signer`` base class keeps the verifier and sidecar decoupled from
  the concrete algorithm.
- ``kid`` (key identifier) is a stable, content-addressed fingerprint derived
  from the public key (SHA-256 hex of the DER-encoded public key bytes).
  This makes kid deterministic across serialise/deserialise round trips.
- ``sign_assertion`` returns a *new* dict, leaving the unsigned original
  untouched (copy-on-write semantics).
- Signature bytes are base64-encoded (standard alphabet, no newlines) for
  JSON safety.
- Only ``cryptography`` lib is used; no JWT library involvement here.
"""

from __future__ import annotations

import base64
import hashlib
from abc import ABC, abstractmethod
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ec import (
    ECDSA,
    EllipticCurvePrivateKey,
    generate_private_key,
)
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from mcp_identity_shim.assertion import signing_payload
from mcp_identity_shim.errors import MCPIdentitySignatureError


# ---------------------------------------------------------------------------
# Abstract base
# ---------------------------------------------------------------------------


class Signer(ABC):
    """
    Abstract interface for a signing key.

    Concrete implementations hold a private key and expose only the minimal
    surface needed by the attribution layer.
    """

    @property
    @abstractmethod
    def kid(self) -> str:
        """
        Stable key identifier (content-addressed fingerprint).

        Derived from the public key so it survives serialisation round trips
        and can be used as a lookup key in the verifier's key store.
        """

    @abstractmethod
    def sign(self, payload: bytes) -> bytes:
        """
        Sign *payload* and return the raw signature bytes.

        The caller is responsible for any further encoding (e.g. base64).
        """

    @abstractmethod
    def public_key_pem(self) -> bytes:
        """Return the public key in PEM format (SubjectPublicKeyInfo / PKCS#8)."""

    @abstractmethod
    def private_key_pem(self) -> bytes:
        """Return the private key in PEM format (PKCS#8 unencrypted)."""

    @classmethod
    @abstractmethod
    def generate(cls) -> "Signer":
        """Generate a new key pair and return a fresh Signer."""

    @classmethod
    @abstractmethod
    def from_private_key_pem(cls, pem: bytes) -> "Signer":
        """Load a Signer from a PEM-encoded private key."""


# ---------------------------------------------------------------------------
# Internal helper
# ---------------------------------------------------------------------------


def _kid_from_public_key_der(public_key_der: bytes) -> str:
    """
    Derive a stable key identifier from the DER bytes of the public key.

    SHA-256 hex of the SubjectPublicKeyInfo DER encoding.  This is stable
    across serialisation round trips for the same key.
    """
    return hashlib.sha256(public_key_der).hexdigest()


# ---------------------------------------------------------------------------
# Ed25519 implementation
# ---------------------------------------------------------------------------


class Ed25519Signer(Signer):
    """
    Ed25519 signer — the default algorithm.

    Ed25519 is:
    - Fast (both sign and verify are sub-millisecond for typical payloads)
    - Deterministic (same key + payload = same signature; no random nonce)
    - 64-byte signatures
    - Already supported by the ``cryptography`` library's Ed25519 API
    """

    def __init__(self, private_key: Ed25519PrivateKey) -> None:
        self._private_key = private_key
        # Precompute public key DER once for kid stability
        pub = private_key.public_key()
        self._pub_der = pub.public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        self._kid = _kid_from_public_key_der(self._pub_der)

    @property
    def kid(self) -> str:
        return self._kid

    def sign(self, payload: bytes) -> bytes:
        """Return the 64-byte Ed25519 signature over *payload*."""
        try:
            return self._private_key.sign(payload)
        except Exception as exc:
            raise MCPIdentitySignatureError(f"Ed25519 sign failed: {exc}") from exc

    def public_key_pem(self) -> bytes:
        return self._private_key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )

    def private_key_pem(self) -> bytes:
        return self._private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )

    @classmethod
    def generate(cls) -> "Ed25519Signer":
        """Generate a new Ed25519 key pair."""
        return cls(Ed25519PrivateKey.generate())

    @classmethod
    def from_private_key_pem(cls, pem: bytes) -> "Ed25519Signer":
        """Load an Ed25519Signer from a PEM-encoded private key."""
        from cryptography.hazmat.primitives.serialization import load_pem_private_key
        try:
            key = load_pem_private_key(pem, password=None)
        except Exception as exc:
            raise MCPIdentitySignatureError(f"Failed to load Ed25519 private key: {exc}") from exc
        if not isinstance(key, Ed25519PrivateKey):
            raise MCPIdentitySignatureError(
                f"Expected Ed25519PrivateKey, got {type(key).__name__}"
            )
        return cls(key)


# ---------------------------------------------------------------------------
# ECDSA P-256 implementation
# ---------------------------------------------------------------------------


class EcdsaP256Signer(Signer):
    """
    ECDSA P-256 (secp256r1) signer with SHA-256 hash.

    ECDSA P-256 is:
    - Widely supported (hardware security keys, TPMs, existing PKI)
    - DER-encoded signatures (variable length, typically 70–72 bytes)
    - Deterministic when using RFC 6979 (the ``cryptography`` library uses
      RFC 6979 by default for ECDSA, so same key + payload = same sig)
    """

    def __init__(self, private_key: EllipticCurvePrivateKey) -> None:
        self._private_key = private_key
        pub = private_key.public_key()
        self._pub_der = pub.public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        self._kid = _kid_from_public_key_der(self._pub_der)

    @property
    def kid(self) -> str:
        return self._kid

    def sign(self, payload: bytes) -> bytes:
        """Return DER-encoded ECDSA-SHA256 signature over *payload*."""
        try:
            return self._private_key.sign(payload, ECDSA(hashes.SHA256()))
        except Exception as exc:
            raise MCPIdentitySignatureError(f"ECDSA P-256 sign failed: {exc}") from exc

    def public_key_pem(self) -> bytes:
        return self._private_key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )

    def private_key_pem(self) -> bytes:
        return self._private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )

    @classmethod
    def generate(cls) -> "EcdsaP256Signer":
        """Generate a new ECDSA P-256 key pair."""
        from cryptography.hazmat.backends import default_backend
        return cls(generate_private_key(ec.SECP256R1(), default_backend()))

    @classmethod
    def from_private_key_pem(cls, pem: bytes) -> "EcdsaP256Signer":
        """Load an EcdsaP256Signer from a PEM-encoded private key."""
        from cryptography.hazmat.primitives.serialization import load_pem_private_key
        try:
            key = load_pem_private_key(pem, password=None)
        except Exception as exc:
            raise MCPIdentitySignatureError(f"Failed to load ECDSA P-256 private key: {exc}") from exc
        if not isinstance(key, EllipticCurvePrivateKey):
            raise MCPIdentitySignatureError(
                f"Expected EllipticCurvePrivateKey, got {type(key).__name__}"
            )
        return cls(key)


# ---------------------------------------------------------------------------
# High-level sign_assertion
# ---------------------------------------------------------------------------


def sign_assertion(unsigned_assertion: dict[str, Any], signer: Signer) -> dict[str, Any]:
    """
    Sign an unsigned assertion dict and return a new dict with a ``"sig"`` key.

    The unsigned_assertion is NOT mutated — a shallow copy is made and the
    ``"sig"`` field is appended only on the copy.

    Parameters
    ----------
    unsigned_assertion:
        Dict produced by ``build_unsigned_assertion`` (no ``"sig"`` key, or
        with a stale one — it will be stripped before signing).
    signer:
        A ``Signer`` instance holding the private key.

    Returns
    -------
    dict
        A new assertion dict identical to *unsigned_assertion* plus a
        ``"sig"`` key containing the base64-encoded raw signature bytes
        over ``signing_payload(assertion_without_sig)``.

    Raises
    ------
    MCPIdentitySignatureError
        If signing fails (key unavailable, internal crypto error, etc.).
    """
    # signing_payload already strips "sig" if present; we use it as the
    # single source of truth for what gets signed.
    payload = signing_payload(unsigned_assertion)
    try:
        raw_sig = signer.sign(payload)
    except MCPIdentitySignatureError:
        raise
    except Exception as exc:
        raise MCPIdentitySignatureError(f"Unexpected sign error: {exc}") from exc

    sig_b64 = base64.b64encode(raw_sig).decode("ascii")

    # Return a new dict (shallow copy of top-level, preserving nested refs)
    result = dict(unsigned_assertion)
    result["sig"] = sig_b64
    return result
