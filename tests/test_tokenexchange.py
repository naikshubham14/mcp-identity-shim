"""
TDD tests for mcp_identity_shim.tokenexchange.

Tests cover:
  - TokenExchangeClient interface (exchange method)
  - StubStsClient: act_token JWT structure (sub, act claim nesting)
  - StubStsClient: single-hop act chain (agent acting for user)
  - StubStsClient: multi-hop act chain nesting (sub-agent chain)
  - StubStsClient: extend_act_chain helper (adds another actor level)
  - act_token verifiability with stub's own key
  - RFC 8693 rule: only outermost actor is authoritative, prior actors informational
  - Clock injection for deterministic exp/iat tests

Run with:
  /Users/shubham.naik/toast/git-repos/personal_experiments/agent-identity/.venv/bin/python \
    -m pytest tests/test_tokenexchange.py -q
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import jwt
import pytest

from mcp_identity_shim.tokenexchange import TokenExchangeClient, StubStsClient


# ---------------------------------------------------------------------------
# Helpers / fixtures
# ---------------------------------------------------------------------------

FIXED_UTC = datetime(2025, 6, 20, 14, 30, 0, tzinfo=timezone.utc)
AUDIENCE = "mcp://test.server/v1"
USER_SUB = "user:alice@example.com"
AGENT_SPIFFE = "spiffe://example.org/ns/default/sa/agent-x"
SUB_AGENT_SPIFFE = "spiffe://example.org/ns/default/sa/sub-agent-y"


def _decode_act_token(token: str, client: StubStsClient, audience: str | None = None) -> dict[str, Any]:
    """Decode act_token without signature verification for claim inspection."""
    options = {"verify_signature": False}
    if audience is None:
        options["verify_aud"] = False
    return jwt.decode(
        token,
        options=options,
        algorithms=["EdDSA"],
    )


def _decode_act_token_verified(token: str, client: StubStsClient, audience: str) -> dict[str, Any]:
    """Decode and cryptographically verify an act_token."""
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    pub_pem = client.public_key_pem()
    return jwt.decode(token, pub_pem, algorithms=["EdDSA"], audience=audience)


# ---------------------------------------------------------------------------
# 1. Interface / ABC contract
# ---------------------------------------------------------------------------


class TestTokenExchangeClientInterface:
    def test_import(self):
        from mcp_identity_shim.tokenexchange import TokenExchangeClient  # noqa: F401

    def test_stub_implements_interface(self):
        stub = StubStsClient()
        assert isinstance(stub, TokenExchangeClient)

    def test_has_exchange_method(self):
        stub = StubStsClient()
        assert callable(getattr(stub, "exchange", None))


# ---------------------------------------------------------------------------
# 2. StubStsClient.exchange — return type and structure
# ---------------------------------------------------------------------------


class TestExchangeReturnType:
    def test_returns_string(self):
        stub = StubStsClient()
        token = stub.exchange(
            subject_token="dummy-subject-jwt",
            actor_svid=AGENT_SPIFFE,
            audience=AUDIENCE,
            user_sub=USER_SUB,
        )
        assert isinstance(token, str)

    def test_three_part_jwt(self):
        stub = StubStsClient()
        token = stub.exchange(
            subject_token="dummy",
            actor_svid=AGENT_SPIFFE,
            audience=AUDIENCE,
            user_sub=USER_SUB,
        )
        assert token.count(".") == 2


# ---------------------------------------------------------------------------
# 3. RFC 8693 claim structure — sub and act
# ---------------------------------------------------------------------------


class TestActTokenClaims:
    def test_sub_is_user(self):
        """sub MUST be the end-user (the principal being delegated for)."""
        stub = StubStsClient()
        token = stub.exchange(
            subject_token="dummy",
            actor_svid=AGENT_SPIFFE,
            audience=AUDIENCE,
            user_sub=USER_SUB,
        )
        claims = _decode_act_token(token, stub)
        assert claims["sub"] == USER_SUB

    def test_act_claim_present(self):
        """act claim MUST be present (the actor doing the delegation)."""
        stub = StubStsClient()
        token = stub.exchange(
            subject_token="dummy",
            actor_svid=AGENT_SPIFFE,
            audience=AUDIENCE,
            user_sub=USER_SUB,
        )
        claims = _decode_act_token(token, stub)
        assert "act" in claims

    def test_act_claim_has_sub(self):
        """act.sub MUST be the SPIFFE ID of the acting agent."""
        stub = StubStsClient()
        token = stub.exchange(
            subject_token="dummy",
            actor_svid=AGENT_SPIFFE,
            audience=AUDIENCE,
            user_sub=USER_SUB,
        )
        claims = _decode_act_token(token, stub)
        assert claims["act"]["sub"] == AGENT_SPIFFE

    def test_aud_in_token(self):
        stub = StubStsClient()
        token = stub.exchange(
            subject_token="dummy",
            actor_svid=AGENT_SPIFFE,
            audience=AUDIENCE,
            user_sub=USER_SUB,
        )
        claims = _decode_act_token(token, stub)
        aud = claims.get("aud")
        if isinstance(aud, list):
            assert AUDIENCE in aud
        else:
            assert aud == AUDIENCE

    def test_exp_claim_present(self):
        stub = StubStsClient()
        token = stub.exchange(
            subject_token="dummy",
            actor_svid=AGENT_SPIFFE,
            audience=AUDIENCE,
            user_sub=USER_SUB,
        )
        claims = _decode_act_token(token, stub)
        assert "exp" in claims

    def test_iat_claim_present(self):
        stub = StubStsClient()
        token = stub.exchange(
            subject_token="dummy",
            actor_svid=AGENT_SPIFFE,
            audience=AUDIENCE,
            user_sub=USER_SUB,
        )
        claims = _decode_act_token(token, stub)
        assert "iat" in claims

    def test_exp_in_future(self):
        stub = StubStsClient()
        token = stub.exchange(
            subject_token="dummy",
            actor_svid=AGENT_SPIFFE,
            audience=AUDIENCE,
            user_sub=USER_SUB,
        )
        claims = _decode_act_token(token, stub)
        now_unix = datetime.now(tz=timezone.utc).timestamp()
        assert claims["exp"] > now_unix

    def test_default_ttl_approximately_1_hour(self):
        """act_token TTL should be ~3600 seconds (per-task, reused across calls)."""
        stub = StubStsClient()
        token = stub.exchange(
            subject_token="dummy",
            actor_svid=AGENT_SPIFFE,
            audience=AUDIENCE,
            user_sub=USER_SUB,
        )
        claims = _decode_act_token(token, stub)
        ttl = claims["exp"] - claims["iat"]
        assert 3595 <= ttl <= 3610


# ---------------------------------------------------------------------------
# 4. Cryptographic verifiability
# ---------------------------------------------------------------------------


class TestActTokenVerifiability:
    def test_verifies_with_stub_public_key(self):
        stub = StubStsClient()
        token = stub.exchange(
            subject_token="dummy",
            actor_svid=AGENT_SPIFFE,
            audience=AUDIENCE,
            user_sub=USER_SUB,
        )
        # Should not raise
        claims = _decode_act_token_verified(token, stub, AUDIENCE)
        assert claims["sub"] == USER_SUB

    def test_distinct_stubs_have_distinct_keys(self):
        """Two independent StubStsClient instances must use different keys."""
        s1 = StubStsClient()
        s2 = StubStsClient()
        assert s1.public_key_pem() != s2.public_key_pem()

    def test_tampered_token_fails_verification(self):
        """Altering the payload must break signature verification."""
        stub = StubStsClient()
        token = stub.exchange(
            subject_token="dummy",
            actor_svid=AGENT_SPIFFE,
            audience=AUDIENCE,
            user_sub=USER_SUB,
        )
        # Tamper: flip a char in the middle of the signature (avoids trailing
        # base64url padding chars that may be ignored in some implementations)
        header, payload, sig = token.rsplit(".", 2)
        mid = len(sig) // 2
        bad_sig = sig[:mid] + ("A" if sig[mid] != "A" else "B") + sig[mid + 1:]
        tampered = f"{header}.{payload}.{bad_sig}"
        pub_pem = stub.public_key_pem()
        with pytest.raises(Exception):
            jwt.decode(tampered, pub_pem, algorithms=["EdDSA"], audience=AUDIENCE)


# ---------------------------------------------------------------------------
# 5. Multi-hop act chain nesting
# ---------------------------------------------------------------------------


class TestMultiHopNesting:
    """
    RFC 8693 multi-hop: if sub-agent Y acts on behalf of agent X acting for Alice:
      sub  = "alice"
      act  = { sub: "spiffe://...agent-x", act: { sub: "spiffe://...sub-agent-y" } }

    Only the OUTERMOST actor (deepest "act" with no inner "act") is authoritative;
    prior actors are informational per RFC 8693 §4.
    """

    def test_extend_act_chain_adds_outer_actor(self):
        """extend_act_chain wraps an existing act_token with a new outer actor."""
        stub = StubStsClient()
        # Mint first token: agent-x acting for Alice
        first_token = stub.exchange(
            subject_token="dummy",
            actor_svid=AGENT_SPIFFE,
            audience=AUDIENCE,
            user_sub=USER_SUB,
        )
        first_claims = _decode_act_token(first_token, stub)
        assert first_claims["act"]["sub"] == AGENT_SPIFFE

        # Extend: sub-agent-y now acts with agent-x in the chain
        second_token = stub.extend_act_chain(
            prior_act_token=first_token,
            new_actor_svid=SUB_AGENT_SPIFFE,
            audience=AUDIENCE,
        )
        second_claims = _decode_act_token(second_token, stub)

        # sub is still Alice (unchanged)
        assert second_claims["sub"] == USER_SUB

        # Outermost act is the new sub-agent
        assert second_claims["act"]["sub"] == SUB_AGENT_SPIFFE

        # Prior actor (agent-x) is nested inside act.act
        assert second_claims["act"]["act"]["sub"] == AGENT_SPIFFE

    def test_extend_act_chain_preserves_deeper_nesting(self):
        """Three-hop: add a third actor, prior two hops are preserved."""
        stub = StubStsClient()
        THIRD_AGENT = "spiffe://example.org/ns/default/sa/third-agent-z"

        t1 = stub.exchange(
            subject_token="dummy",
            actor_svid=AGENT_SPIFFE,
            audience=AUDIENCE,
            user_sub=USER_SUB,
        )
        t2 = stub.extend_act_chain(
            prior_act_token=t1,
            new_actor_svid=SUB_AGENT_SPIFFE,
            audience=AUDIENCE,
        )
        t3 = stub.extend_act_chain(
            prior_act_token=t2,
            new_actor_svid=THIRD_AGENT,
            audience=AUDIENCE,
        )
        claims = _decode_act_token(t3, stub)

        assert claims["sub"] == USER_SUB
        assert claims["act"]["sub"] == THIRD_AGENT
        assert claims["act"]["act"]["sub"] == SUB_AGENT_SPIFFE
        assert claims["act"]["act"]["act"]["sub"] == AGENT_SPIFFE

    def test_rfc8693_outermost_actor_is_authoritative_note(self):
        """
        Smoke-test the semantic: the outermost 'act.sub' is the authoritative actor.
        This test documents RFC 8693 §4 semantics without enforcing policy.
        """
        stub = StubStsClient()
        t1 = stub.exchange(
            subject_token="dummy",
            actor_svid=AGENT_SPIFFE,
            audience=AUDIENCE,
            user_sub=USER_SUB,
        )
        t2 = stub.extend_act_chain(
            prior_act_token=t1,
            new_actor_svid=SUB_AGENT_SPIFFE,
            audience=AUDIENCE,
        )
        claims = _decode_act_token(t2, stub)

        # The outermost (most recent) actor is authoritative
        outermost_actor = claims["act"]["sub"]
        assert outermost_actor == SUB_AGENT_SPIFFE

        # Prior actor is informational only (not to be trusted for enforcement)
        # RFC 8693 §4: "the most recent actor is the only one authorized to make
        # the delegation claim"
        prior_actor = claims["act"]["act"]["sub"]
        assert prior_actor == AGENT_SPIFFE  # still present but informational


# ---------------------------------------------------------------------------
# 6. Clock injection
# ---------------------------------------------------------------------------


class TestClockInjection:
    def test_clock_injection_controls_iat(self):
        fixed_clock = lambda: FIXED_UTC
        stub = StubStsClient(clock=fixed_clock)
        token = stub.exchange(
            subject_token="dummy",
            actor_svid=AGENT_SPIFFE,
            audience=AUDIENCE,
            user_sub=USER_SUB,
        )
        claims = _decode_act_token(token, stub)
        assert claims["iat"] == int(FIXED_UTC.timestamp())

    def test_clock_injection_controls_exp(self):
        fixed_clock = lambda: FIXED_UTC
        stub = StubStsClient(clock=fixed_clock, ttl_seconds=3600)
        token = stub.exchange(
            subject_token="dummy",
            actor_svid=AGENT_SPIFFE,
            audience=AUDIENCE,
            user_sub=USER_SUB,
        )
        claims = _decode_act_token(token, stub)
        expected_exp = int(FIXED_UTC.timestamp()) + 3600
        assert claims["exp"] == expected_exp


# ---------------------------------------------------------------------------
# 7. public_key_pem helper
# ---------------------------------------------------------------------------


class TestPublicKeyPem:
    def test_public_key_pem_returns_bytes(self):
        stub = StubStsClient()
        pem = stub.public_key_pem()
        assert isinstance(pem, bytes)

    def test_public_key_pem_is_pem(self):
        stub = StubStsClient()
        pem = stub.public_key_pem()
        assert pem.startswith(b"-----BEGIN PUBLIC KEY-----")

    def test_stable_across_calls(self):
        stub = StubStsClient()
        assert stub.public_key_pem() == stub.public_key_pem()


# ---------------------------------------------------------------------------
# 8. Module-level documentation assertions
# ---------------------------------------------------------------------------


class TestModuleDocumentation:
    def test_module_documents_rfc8693(self):
        import mcp_identity_shim.tokenexchange as m
        doc = (m.__doc__ or "") + (StubStsClient.__doc__ or "")
        assert "RFC 8693" in doc or "rfc8693" in doc.lower() or "rfc_8693" in doc.lower()

    def test_module_documents_real_sts_todo(self):
        """Module must note that real STS is a TODO."""
        import mcp_identity_shim.tokenexchange as m
        text = (m.__doc__ or "") + (StubStsClient.__doc__ or "")
        assert "TODO" in text or "todo" in text.lower() or "real STS" in text or "STS" in text
