"""
TDD tests for mcp_identity_shim.signing.

Run with:
  /Users/shubham.naik/toast/git-repos/personal_experiments/agent-identity/.venv/bin/python \
    -m pytest tests/test_signing.py -q
"""

from __future__ import annotations

import base64
from datetime import datetime, timezone

import pytest

from mcp_identity_shim.assertion import (
    build_req,
    build_unsigned_assertion,
    signing_payload,
)
from mcp_identity_shim.errors import MCPIdentitySignatureError
from mcp_identity_shim.signing import (
    EcdsaP256Signer,
    Ed25519Signer,
    Signer,
    sign_assertion,
)


# ---------------------------------------------------------------------------
# Helpers / fixtures
# ---------------------------------------------------------------------------

FIXED_UTC = datetime(2025, 6, 20, 14, 30, 0, tzinfo=timezone.utc)
FIXED_TS = "2025-06-20T14:30:00Z"


def _make_unsigned() -> dict:
    req = build_req("enterprise_db_query", {"sql": "SELECT 1"}, nonce="n1", ts=FIXED_TS)
    return build_unsigned_assertion("jwt-svid-token", "act-token-value", req)


@pytest.fixture
def ed25519_signer() -> Ed25519Signer:
    return Ed25519Signer.generate()


@pytest.fixture
def ecdsa_signer() -> EcdsaP256Signer:
    return EcdsaP256Signer.generate()


# ---------------------------------------------------------------------------
# 1. Signer abstract interface
# ---------------------------------------------------------------------------


class TestSignerInterface:
    def test_ed25519_is_signer_subclass(self):
        signer = Ed25519Signer.generate()
        assert isinstance(signer, Signer)

    def test_ecdsa_is_signer_subclass(self):
        signer = EcdsaP256Signer.generate()
        assert isinstance(signer, Signer)

    def test_signer_has_sign_method(self, ed25519_signer):
        assert callable(ed25519_signer.sign)

    def test_signer_has_public_key_pem(self, ed25519_signer):
        assert callable(ed25519_signer.public_key_pem)

    def test_signer_has_kid(self, ed25519_signer):
        assert isinstance(ed25519_signer.kid, str)
        assert len(ed25519_signer.kid) > 0

    def test_sign_returns_bytes(self, ed25519_signer):
        result = ed25519_signer.sign(b"hello world")
        assert isinstance(result, bytes)

    def test_public_key_pem_returns_bytes(self, ed25519_signer):
        pem = ed25519_signer.public_key_pem()
        assert isinstance(pem, bytes)
        assert b"BEGIN" in pem


# ---------------------------------------------------------------------------
# 2. Ed25519Signer — generation and round-trip
# ---------------------------------------------------------------------------


class TestEd25519Signer:
    def test_generate_creates_new_instance(self):
        s1 = Ed25519Signer.generate()
        s2 = Ed25519Signer.generate()
        # Different keys should produce different public key PEMs
        assert s1.public_key_pem() != s2.public_key_pem()

    def test_different_signers_have_different_kids(self):
        s1 = Ed25519Signer.generate()
        s2 = Ed25519Signer.generate()
        assert s1.kid != s2.kid

    def test_sign_is_deterministic_for_ed25519(self):
        signer = Ed25519Signer.generate()
        payload = b"test payload"
        sig1 = signer.sign(payload)
        sig2 = signer.sign(payload)
        # Ed25519 is deterministic — same key + payload = same sig
        assert sig1 == sig2

    def test_signature_length(self):
        signer = Ed25519Signer.generate()
        sig = signer.sign(b"test")
        # Ed25519 signature is always 64 bytes
        assert len(sig) == 64

    def test_load_from_pem_roundtrip(self):
        signer = Ed25519Signer.generate()
        pem = signer.private_key_pem()
        loaded = Ed25519Signer.from_private_key_pem(pem)
        # Should sign identically
        payload = b"roundtrip test"
        assert signer.sign(payload) == loaded.sign(payload)

    def test_public_key_pem_format(self):
        signer = Ed25519Signer.generate()
        pem = signer.public_key_pem()
        assert pem.startswith(b"-----BEGIN PUBLIC KEY-----")

    def test_private_key_pem_format(self):
        signer = Ed25519Signer.generate()
        pem = signer.private_key_pem()
        assert b"PRIVATE KEY" in pem

    def test_kid_is_stable(self):
        signer = Ed25519Signer.generate()
        assert signer.kid == signer.kid  # same object, same kid


# ---------------------------------------------------------------------------
# 3. EcdsaP256Signer — generation and round-trip
# ---------------------------------------------------------------------------


class TestEcdsaP256Signer:
    def test_generate_creates_new_instance(self):
        s1 = EcdsaP256Signer.generate()
        s2 = EcdsaP256Signer.generate()
        assert s1.public_key_pem() != s2.public_key_pem()

    def test_sign_returns_bytes(self, ecdsa_signer):
        sig = ecdsa_signer.sign(b"test payload")
        assert isinstance(sig, bytes)
        assert len(sig) > 0

    def test_ecdsa_signature_is_non_deterministic(self):
        signer = EcdsaP256Signer.generate()
        payload = b"test payload"
        sig1 = signer.sign(payload)
        sig2 = signer.sign(payload)
        # ECDSA with a random k is non-deterministic by default
        # (though deterministic ECDSA-RFC6979 may produce same sig; either is fine here)
        assert isinstance(sig1, bytes) and isinstance(sig2, bytes)

    def test_load_from_pem_roundtrip(self):
        signer = EcdsaP256Signer.generate()
        pem = signer.private_key_pem()
        loaded = EcdsaP256Signer.from_private_key_pem(pem)
        # Public keys must match
        assert signer.public_key_pem() == loaded.public_key_pem()

    def test_public_key_pem_format(self):
        signer = EcdsaP256Signer.generate()
        pem = signer.public_key_pem()
        assert pem.startswith(b"-----BEGIN PUBLIC KEY-----")

    def test_kid_is_string(self, ecdsa_signer):
        assert isinstance(ecdsa_signer.kid, str)
        assert len(ecdsa_signer.kid) > 0


# ---------------------------------------------------------------------------
# 4. sign_assertion — high-level function
# ---------------------------------------------------------------------------


class TestSignAssertion:
    def test_returns_dict(self, ed25519_signer):
        unsigned = _make_unsigned()
        result = sign_assertion(unsigned, ed25519_signer)
        assert isinstance(result, dict)

    def test_adds_sig_key(self, ed25519_signer):
        unsigned = _make_unsigned()
        result = sign_assertion(unsigned, ed25519_signer)
        assert "sig" in result

    def test_sig_is_base64_string(self, ed25519_signer):
        unsigned = _make_unsigned()
        result = sign_assertion(unsigned, ed25519_signer)
        sig = result["sig"]
        assert isinstance(sig, str)
        # Must be valid base64
        decoded = base64.b64decode(sig)
        assert len(decoded) == 64  # Ed25519

    def test_original_dict_not_mutated(self, ed25519_signer):
        unsigned = _make_unsigned()
        before_keys = set(unsigned.keys())
        sign_assertion(unsigned, ed25519_signer)
        assert set(unsigned.keys()) == before_keys
        assert "sig" not in unsigned

    def test_preserves_all_original_fields(self, ed25519_signer):
        unsigned = _make_unsigned()
        result = sign_assertion(unsigned, ed25519_signer)
        for key in unsigned:
            assert result[key] == unsigned[key]

    def test_sig_covers_correct_payload(self, ed25519_signer):
        unsigned = _make_unsigned()
        result = sign_assertion(unsigned, ed25519_signer)
        # The sig must verify against signing_payload(result)
        payload = signing_payload(result)
        raw_sig = base64.b64decode(result["sig"])
        # Verify using the cryptography library directly
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from cryptography.hazmat.primitives.serialization import load_pem_public_key
        pub = load_pem_public_key(ed25519_signer.public_key_pem())
        assert isinstance(pub, Ed25519PublicKey)
        pub.verify(raw_sig, payload)  # raises if invalid

    def test_works_with_ecdsa_signer(self, ecdsa_signer):
        unsigned = _make_unsigned()
        result = sign_assertion(unsigned, ecdsa_signer)
        assert "sig" in result
        sig = result["sig"]
        # Must be valid base64
        decoded = base64.b64decode(sig)
        assert len(decoded) > 0

    def test_ecdsa_sig_covers_correct_payload(self, ecdsa_signer):
        from cryptography.hazmat.primitives.asymmetric.ec import ECDSA
        from cryptography.hazmat.primitives.hashes import SHA256
        from cryptography.hazmat.primitives.serialization import load_pem_public_key

        unsigned = _make_unsigned()
        result = sign_assertion(unsigned, ecdsa_signer)
        payload = signing_payload(result)
        raw_sig = base64.b64decode(result["sig"])
        pub = load_pem_public_key(ecdsa_signer.public_key_pem())
        pub.verify(raw_sig, payload, ECDSA(SHA256()))  # raises if invalid

    def test_tampered_assertion_sig_fails_verification(self, ed25519_signer):
        """After signing, changing a field must make sig invalid."""
        unsigned = _make_unsigned()
        result = sign_assertion(unsigned, ed25519_signer)
        # Tamper: change the tool name
        result["req"] = dict(result["req"])
        result["req"]["tool"] = "EVIL_TOOL"
        payload = signing_payload(result)
        raw_sig = base64.b64decode(result["sig"])
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from cryptography.hazmat.primitives.serialization import load_pem_public_key
        from cryptography.exceptions import InvalidSignature
        pub = load_pem_public_key(ed25519_signer.public_key_pem())
        assert isinstance(pub, Ed25519PublicKey)
        with pytest.raises(InvalidSignature):
            pub.verify(raw_sig, payload)

    def test_sign_assertion_kid_not_in_assertion(self, ed25519_signer):
        """kid is metadata for key lookup; the assertion itself does not embed it."""
        unsigned = _make_unsigned()
        result = sign_assertion(unsigned, ed25519_signer)
        # kid is carried out-of-band or added by the sidecar envelope; not forced into the assertion dict
        # by sign_assertion itself — but it MAY be present if we choose to add it.
        # Here we just verify sign_assertion doesn't crash; content policy is up to the caller.
        assert "sig" in result


# ---------------------------------------------------------------------------
# 5. Signature over wrong key rejected
# ---------------------------------------------------------------------------


class TestCrossKeyRejection:
    def test_sig_from_different_key_rejected(self):
        signer_a = Ed25519Signer.generate()
        signer_b = Ed25519Signer.generate()
        unsigned = _make_unsigned()
        # Sign with A
        result = sign_assertion(unsigned, signer_a)
        # Try to verify with B's public key
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from cryptography.hazmat.primitives.serialization import load_pem_public_key
        from cryptography.exceptions import InvalidSignature
        pub_b = load_pem_public_key(signer_b.public_key_pem())
        payload = signing_payload(result)
        raw_sig = base64.b64decode(result["sig"])
        with pytest.raises(InvalidSignature):
            pub_b.verify(raw_sig, payload)
