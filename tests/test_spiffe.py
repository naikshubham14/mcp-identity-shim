"""
TDD tests for mcp_identity_shim.spiffe.

Tests cover:
  - SvidSource interface contract (get_jwt_svid, get_x509_signing_key, spiffe_id)
  - StubSvidSource: JWT-SVID claims (sub, aud, exp, iat) and verifiability
  - StubSvidSource: multiple instances use distinct keys
  - StubSvidSource: x509 signing key is an Ed25519 private key object
  - Custom SPIFFE ID and trust domain
  - Clock injection for deterministic timestamp tests

Run with:
  /Users/shubham.naik/toast/git-repos/personal_experiments/agent-identity/.venv/bin/python \
    -m pytest tests/test_spiffe.py -q
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
)

from mcp_identity_shim.spiffe import SvidSource, StubSvidSource


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

FIXED_UTC = datetime(2025, 6, 20, 14, 30, 0, tzinfo=timezone.utc)
AUDIENCE = "mcp://test.server/v1"
SPIFFE_ID = "spiffe://example.org/ns/default/sa/agent-x"


def _decode_jwt(token: str, key_pem: bytes, audience: str) -> dict[str, Any]:
    """Decode and verify a JWT-SVID using the given PEM public key."""
    return jwt.decode(token, key_pem, algorithms=["EdDSA"], audience=audience)


# ---------------------------------------------------------------------------
# 1. Interface / ABC contract
# ---------------------------------------------------------------------------


class TestSvidSourceInterface:
    """SvidSource must be an importable abstract base class (or Protocol)."""

    def test_import(self):
        from mcp_identity_shim.spiffe import SvidSource  # noqa: F401

    def test_stub_implements_interface(self):
        stub = StubSvidSource()
        assert isinstance(stub, SvidSource)

    def test_has_get_jwt_svid(self):
        stub = StubSvidSource()
        assert callable(getattr(stub, "get_jwt_svid", None))

    def test_has_get_x509_signing_key(self):
        stub = StubSvidSource()
        assert callable(getattr(stub, "get_x509_signing_key", None))

    def test_has_spiffe_id_method(self):
        stub = StubSvidSource()
        assert callable(getattr(stub, "spiffe_id", None))


# ---------------------------------------------------------------------------
# 2. StubSvidSource — spiffe_id
# ---------------------------------------------------------------------------


class TestStubSpiffeId:
    def test_default_spiffe_id_prefix(self):
        stub = StubSvidSource()
        sid = stub.spiffe_id()
        assert sid.startswith("spiffe://")

    def test_custom_spiffe_id(self):
        stub = StubSvidSource(spiffe_id=SPIFFE_ID)
        assert stub.spiffe_id() == SPIFFE_ID

    def test_spiffe_id_is_string(self):
        stub = StubSvidSource()
        assert isinstance(stub.spiffe_id(), str)

    def test_default_id_stable_across_calls(self):
        stub = StubSvidSource()
        assert stub.spiffe_id() == stub.spiffe_id()


# ---------------------------------------------------------------------------
# 3. StubSvidSource — X.509 signing key
# ---------------------------------------------------------------------------


class TestX509SigningKey:
    def test_returns_ed25519_private_key(self):
        stub = StubSvidSource()
        key = stub.get_x509_signing_key()
        assert isinstance(key, Ed25519PrivateKey)

    def test_key_stable_across_calls(self):
        """Same stub must return the same key object (or equivalent) each call."""
        stub = StubSvidSource()
        k1 = stub.get_x509_signing_key()
        k2 = stub.get_x509_signing_key()
        # Both calls return the same private key object (identity or at least same public key)
        pub1 = k1.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        pub2 = k2.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        assert pub1 == pub2

    def test_distinct_instances_have_distinct_keys(self):
        """Each StubSvidSource generates its own independent key pair."""
        s1 = StubSvidSource()
        s2 = StubSvidSource()
        pub1 = s1.get_x509_signing_key().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        pub2 = s2.get_x509_signing_key().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        assert pub1 != pub2

    def test_signing_key_can_sign_bytes(self):
        """The key can produce a signature (proves it is usable for signing)."""
        stub = StubSvidSource()
        key = stub.get_x509_signing_key()
        payload = b"hello attribution"
        sig = key.sign(payload)
        # Verify with its own public key — should not raise
        key.public_key().verify(sig, payload)


# ---------------------------------------------------------------------------
# 4. StubSvidSource — JWT-SVID get_jwt_svid
# ---------------------------------------------------------------------------


class TestGetJwtSvid:
    def test_returns_string(self):
        stub = StubSvidSource()
        token = stub.get_jwt_svid(audience=AUDIENCE)
        assert isinstance(token, str)

    def test_three_part_jwt(self):
        stub = StubSvidSource()
        token = stub.get_jwt_svid(audience=AUDIENCE)
        assert token.count(".") == 2

    def test_sub_claim_is_spiffe_id(self):
        stub = StubSvidSource(spiffe_id=SPIFFE_ID)
        token = stub.get_jwt_svid(audience=AUDIENCE)
        pub_pem = stub.get_x509_signing_key().public_key().public_bytes(
            Encoding.PEM, PublicFormat.SubjectPublicKeyInfo
        )
        claims = _decode_jwt(token, pub_pem, AUDIENCE)
        assert claims["sub"] == SPIFFE_ID

    def test_aud_claim_matches_requested_audience(self):
        stub = StubSvidSource(spiffe_id=SPIFFE_ID)
        token = stub.get_jwt_svid(audience=AUDIENCE)
        pub_pem = stub.get_x509_signing_key().public_key().public_bytes(
            Encoding.PEM, PublicFormat.SubjectPublicKeyInfo
        )
        claims = _decode_jwt(token, pub_pem, AUDIENCE)
        # pyjwt normalises aud to list or string; accept both
        aud = claims["aud"]
        if isinstance(aud, list):
            assert AUDIENCE in aud
        else:
            assert aud == AUDIENCE

    def test_exp_claim_present_and_in_future(self):
        stub = StubSvidSource()
        token = stub.get_jwt_svid(audience=AUDIENCE)
        pub_pem = stub.get_x509_signing_key().public_key().public_bytes(
            Encoding.PEM, PublicFormat.SubjectPublicKeyInfo
        )
        claims = _decode_jwt(token, pub_pem, AUDIENCE)
        assert "exp" in claims
        now_unix = datetime.now(tz=timezone.utc).timestamp()
        assert claims["exp"] > now_unix

    def test_iat_claim_present_and_not_future(self):
        stub = StubSvidSource()
        token = stub.get_jwt_svid(audience=AUDIENCE)
        pub_pem = stub.get_x509_signing_key().public_key().public_bytes(
            Encoding.PEM, PublicFormat.SubjectPublicKeyInfo
        )
        claims = _decode_jwt(token, pub_pem, AUDIENCE)
        assert "iat" in claims
        now_unix = datetime.now(tz=timezone.utc).timestamp()
        # iat should not be more than a few seconds in the future
        assert claims["iat"] <= now_unix + 2

    def test_default_ttl_is_approximately_5_minutes(self):
        """exp - iat should be roughly 300 seconds (5 min)."""
        stub = StubSvidSource()
        token = stub.get_jwt_svid(audience=AUDIENCE)
        pub_pem = stub.get_x509_signing_key().public_key().public_bytes(
            Encoding.PEM, PublicFormat.SubjectPublicKeyInfo
        )
        claims = _decode_jwt(token, pub_pem, AUDIENCE)
        ttl = claims["exp"] - claims["iat"]
        # Allow a small delta in case of slow system
        assert 295 <= ttl <= 310

    def test_verifies_with_own_public_key(self):
        """JWT-SVID must be verifiable using the stub's own public key."""
        stub = StubSvidSource(spiffe_id=SPIFFE_ID)
        token = stub.get_jwt_svid(audience=AUDIENCE)
        pub_pem = stub.get_x509_signing_key().public_key().public_bytes(
            Encoding.PEM, PublicFormat.SubjectPublicKeyInfo
        )
        # Should not raise
        claims = _decode_jwt(token, pub_pem, AUDIENCE)
        assert claims["sub"] == SPIFFE_ID

    def test_different_audiences_produce_different_tokens(self):
        stub = StubSvidSource()
        t1 = stub.get_jwt_svid(audience="aud:one")
        t2 = stub.get_jwt_svid(audience="aud:two")
        assert t1 != t2

    def test_wrong_audience_raises(self):
        stub = StubSvidSource(spiffe_id=SPIFFE_ID)
        token = stub.get_jwt_svid(audience=AUDIENCE)
        pub_pem = stub.get_x509_signing_key().public_key().public_bytes(
            Encoding.PEM, PublicFormat.SubjectPublicKeyInfo
        )
        with pytest.raises(Exception):
            jwt.decode(token, pub_pem, algorithms=["EdDSA"], audience="wrong://audience")

    def test_clock_injection(self):
        """Stub accepts a clock callable for deterministic timestamps."""
        fixed_clock = lambda: FIXED_UTC
        stub = StubSvidSource(spiffe_id=SPIFFE_ID, clock=fixed_clock)
        token = stub.get_jwt_svid(audience=AUDIENCE)
        pub_pem = stub.get_x509_signing_key().public_key().public_bytes(
            Encoding.PEM, PublicFormat.SubjectPublicKeyInfo
        )
        # Decode without verifying exp (it will be "expired" relative to real now)
        claims = jwt.decode(
            token,
            pub_pem,
            algorithms=["EdDSA"],
            audience=AUDIENCE,
            options={"verify_exp": False},
        )
        assert claims["iat"] == int(FIXED_UTC.timestamp())

    def test_custom_ttl(self):
        """Stub should accept a ttl_seconds parameter."""
        stub = StubSvidSource(ttl_seconds=600)
        token = stub.get_jwt_svid(audience=AUDIENCE)
        pub_pem = stub.get_x509_signing_key().public_key().public_bytes(
            Encoding.PEM, PublicFormat.SubjectPublicKeyInfo
        )
        claims = _decode_jwt(token, pub_pem, AUDIENCE)
        ttl = claims["exp"] - claims["iat"]
        assert 595 <= ttl <= 610

    def test_real_spire_note_in_docstring(self):
        """Stub docstring or module must document real-SPIRE limitation."""
        import mcp_identity_shim.spiffe as m
        doc = (m.__doc__ or "") + (StubSvidSource.__doc__ or "")
        assert "SPIRE" in doc or "spire" in doc
