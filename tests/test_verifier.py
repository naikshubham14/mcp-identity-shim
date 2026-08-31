"""
TDD tests for mcp_identity_shim.verifier.

Run with:
  /Users/shubham.naik/toast/git-repos/personal_experiments/agent-identity/.venv/bin/python \
    -m pytest tests/test_verifier.py -q
"""

from __future__ import annotations

import base64
import copy
from datetime import datetime, timedelta, timezone

import pytest

from mcp_identity_shim.assertion import (
    args_sha256,
    build_req,
    build_unsigned_assertion,
    now_rfc3339,
    signing_payload,
)
from mcp_identity_shim.errors import MCPIdentityVerificationError
from mcp_identity_shim.signing import Ed25519Signer, EcdsaP256Signer, sign_assertion
from mcp_identity_shim.verifier import VerificationResult, Verifier, verify_assertion


# ---------------------------------------------------------------------------
# Helpers / fixtures
# ---------------------------------------------------------------------------

FIXED_UTC = datetime(2025, 6, 20, 14, 30, 0, tzinfo=timezone.utc)
FIXED_TS = "2025-06-20T14:30:00Z"
TOOL_NAME = "enterprise_db_query"
ARGUMENTS = {"sql": "SELECT 1", "timeout": 30}


@pytest.fixture
def signer() -> Ed25519Signer:
    return Ed25519Signer.generate()


@pytest.fixture
def ecdsa_signer() -> EcdsaP256Signer:
    return EcdsaP256Signer.generate()


def _make_signed_assertion(signer, tool=TOOL_NAME, arguments=None, ts=FIXED_TS, nonce=None) -> dict:
    if arguments is None:
        arguments = ARGUMENTS
    req = build_req(tool, arguments, nonce=nonce or "test-nonce-123", ts=ts)
    unsigned = build_unsigned_assertion("jwt-svid-token", "act-token-value", req)
    return sign_assertion(unsigned, signer)


# ---------------------------------------------------------------------------
# 1. VerificationResult data class
# ---------------------------------------------------------------------------


class TestVerificationResult:
    def test_ok_result(self):
        r = VerificationResult(ok=True, reason="OK")
        assert r.ok is True
        assert r.reason == "OK"

    def test_fail_result(self):
        r = VerificationResult(ok=False, reason="bad sig")
        assert r.ok is False

    def test_result_is_truthy_when_ok(self):
        assert VerificationResult(ok=True, reason="OK")

    def test_result_is_falsy_when_not_ok(self):
        assert not VerificationResult(ok=False, reason="fail")


# ---------------------------------------------------------------------------
# 2. Verifier construction
# ---------------------------------------------------------------------------


class TestVerifierConstruction:
    def test_from_public_key_pem(self, signer):
        v = Verifier.from_public_key_pem(signer.kid, signer.public_key_pem())
        assert v is not None

    def test_from_multiple_keys(self, signer):
        signer2 = Ed25519Signer.generate()
        keys = {signer.kid: signer.public_key_pem(), signer2.kid: signer2.public_key_pem()}
        v = Verifier.from_public_key_pem_map(keys)
        assert v is not None

    def test_verifier_has_verify_assertion(self, signer):
        v = Verifier.from_public_key_pem(signer.kid, signer.public_key_pem())
        assert callable(v.verify)


# ---------------------------------------------------------------------------
# 3. Happy-path verification
# ---------------------------------------------------------------------------


class TestHappyPath:
    def test_valid_ed25519_assertion_passes(self, signer):
        assertion = _make_signed_assertion(signer)
        v = Verifier.from_public_key_pem(signer.kid, signer.public_key_pem())
        result = verify_assertion(
            assertion,
            verifier=v,
            expected_tool=TOOL_NAME,
            expected_arguments=ARGUMENTS,
            now=FIXED_UTC,
        )
        assert result.ok is True

    def test_valid_ecdsa_assertion_passes(self, ecdsa_signer):
        assertion = _make_signed_assertion(ecdsa_signer)
        v = Verifier.from_public_key_pem(ecdsa_signer.kid, ecdsa_signer.public_key_pem())
        result = verify_assertion(
            assertion,
            verifier=v,
            expected_tool=TOOL_NAME,
            expected_arguments=ARGUMENTS,
            now=FIXED_UTC,
        )
        assert result.ok is True

    def test_no_expected_tool_skips_tool_check(self, signer):
        assertion = _make_signed_assertion(signer)
        v = Verifier.from_public_key_pem(signer.kid, signer.public_key_pem())
        result = verify_assertion(
            assertion,
            verifier=v,
            expected_tool=None,
            expected_arguments=ARGUMENTS,
            now=FIXED_UTC,
        )
        assert result.ok is True

    def test_no_expected_arguments_skips_args_check(self, signer):
        assertion = _make_signed_assertion(signer)
        v = Verifier.from_public_key_pem(signer.kid, signer.public_key_pem())
        result = verify_assertion(
            assertion,
            verifier=v,
            expected_tool=TOOL_NAME,
            expected_arguments=None,
            now=FIXED_UTC,
        )
        assert result.ok is True

    def test_result_contains_assertion_data(self, signer):
        assertion = _make_signed_assertion(signer)
        v = Verifier.from_public_key_pem(signer.kid, signer.public_key_pem())
        result = verify_assertion(
            assertion,
            verifier=v,
            expected_tool=TOOL_NAME,
            expected_arguments=ARGUMENTS,
            now=FIXED_UTC,
        )
        assert result.ok
        # Optionally the result may carry the verified assertion
        assert result.reason is not None


# ---------------------------------------------------------------------------
# 4. Tampered arguments -> reject
# ---------------------------------------------------------------------------


class TestTamperedArguments:
    def test_wrong_arguments_rejected(self, signer):
        """Passing different arguments than what was signed must fail."""
        assertion = _make_signed_assertion(signer, arguments={"sql": "SELECT 1"})
        v = Verifier.from_public_key_pem(signer.kid, signer.public_key_pem())
        result = verify_assertion(
            assertion,
            verifier=v,
            expected_tool=TOOL_NAME,
            expected_arguments={"sql": "DROP TABLE users"},  # tampered
            now=FIXED_UTC,
        )
        assert result.ok is False
        assert "args" in result.reason.lower() or "hash" in result.reason.lower() or "mismatch" in result.reason.lower()

    def test_tampered_args_sha256_in_assertion_rejected(self, signer):
        """If an attacker changes req.args_sha256 in the assertion, the sig check fails."""
        assertion = _make_signed_assertion(signer, arguments={"sql": "SELECT 1"})
        # Tamper the args_sha256 field — sig now won't match
        tampered = copy.deepcopy(assertion)
        tampered["req"]["args_sha256"] = args_sha256({"sql": "DROP TABLE users"})
        v = Verifier.from_public_key_pem(signer.kid, signer.public_key_pem())
        result = verify_assertion(
            tampered,
            verifier=v,
            expected_tool=TOOL_NAME,
            expected_arguments={"sql": "DROP TABLE users"},
            now=FIXED_UTC,
        )
        assert result.ok is False

    def test_extra_argument_key_rejected(self, signer):
        """Extra key not in original args must produce hash mismatch."""
        original_args = {"sql": "SELECT 1"}
        assertion = _make_signed_assertion(signer, arguments=original_args)
        v = Verifier.from_public_key_pem(signer.kid, signer.public_key_pem())
        result = verify_assertion(
            assertion,
            verifier=v,
            expected_tool=TOOL_NAME,
            expected_arguments={"sql": "SELECT 1", "extra": "injected"},
            now=FIXED_UTC,
        )
        assert result.ok is False


# ---------------------------------------------------------------------------
# 5. Signature verification failures
# ---------------------------------------------------------------------------


class TestSignatureFailures:
    def test_corrupted_sig_rejected(self, signer):
        assertion = _make_signed_assertion(signer)
        tampered = copy.deepcopy(assertion)
        # Corrupt the signature
        raw = base64.b64decode(tampered["sig"])
        corrupted = bytes([b ^ 0xFF for b in raw[:4]]) + raw[4:]
        tampered["sig"] = base64.b64encode(corrupted).decode()
        v = Verifier.from_public_key_pem(signer.kid, signer.public_key_pem())
        result = verify_assertion(
            tampered,
            verifier=v,
            expected_tool=TOOL_NAME,
            expected_arguments=ARGUMENTS,
            now=FIXED_UTC,
        )
        assert result.ok is False

    def test_missing_sig_rejected(self, signer):
        unsigned = build_req(TOOL_NAME, ARGUMENTS, nonce="n", ts=FIXED_TS)
        assertion_no_sig = build_unsigned_assertion("jwt", "act", unsigned)
        v = Verifier.from_public_key_pem(signer.kid, signer.public_key_pem())
        result = verify_assertion(
            assertion_no_sig,
            verifier=v,
            expected_tool=TOOL_NAME,
            expected_arguments=ARGUMENTS,
            now=FIXED_UTC,
        )
        assert result.ok is False

    def test_wrong_key_rejected(self, signer):
        """Signature from signer_a must fail with signer_b's public key."""
        signer_b = Ed25519Signer.generate()
        assertion = _make_signed_assertion(signer)
        v = Verifier.from_public_key_pem(signer.kid, signer_b.public_key_pem())
        result = verify_assertion(
            assertion,
            verifier=v,
            expected_tool=TOOL_NAME,
            expected_arguments=ARGUMENTS,
            now=FIXED_UTC,
        )
        assert result.ok is False

    def test_unknown_kid_rejected(self, signer):
        """If no key for kid is known, verification must fail."""
        assertion = _make_signed_assertion(signer)
        unknown_signer = Ed25519Signer.generate()
        v = Verifier.from_public_key_pem(unknown_signer.kid, unknown_signer.public_key_pem())
        result = verify_assertion(
            assertion,
            verifier=v,
            expected_tool=TOOL_NAME,
            expected_arguments=ARGUMENTS,
            now=FIXED_UTC,
        )
        assert result.ok is False


# ---------------------------------------------------------------------------
# 6. Lifted / replayed assertion onto a different call -> reject
# ---------------------------------------------------------------------------


class TestReplayAndLift:
    def test_sig_lifted_to_different_tool_rejected(self, signer):
        """
        Sign an assertion for tool A. Then change req.tool to B.
        The sig must no longer be valid because signing_payload changed.
        """
        assertion = _make_signed_assertion(signer, tool="safe_tool")
        lifted = copy.deepcopy(assertion)
        lifted["req"]["tool"] = "dangerous_tool"
        v = Verifier.from_public_key_pem(signer.kid, signer.public_key_pem())
        result = verify_assertion(
            lifted,
            verifier=v,
            expected_tool="dangerous_tool",
            expected_arguments=ARGUMENTS,
            now=FIXED_UTC,
        )
        assert result.ok is False

    def test_valid_sig_but_different_expected_tool_rejected(self, signer):
        """Signature is valid but we expect a different tool — must reject."""
        assertion = _make_signed_assertion(signer, tool="tool_a")
        v = Verifier.from_public_key_pem(signer.kid, signer.public_key_pem())
        result = verify_assertion(
            assertion,
            verifier=v,
            expected_tool="tool_b",  # mismatch
            expected_arguments=ARGUMENTS,
            now=FIXED_UTC,
        )
        assert result.ok is False

    def test_complete_assertion_replayed_with_different_nonce_args(self, signer):
        """
        If a valid assertion is replayed (same sig but re-used on another call context),
        args mismatch catches it.
        """
        original_args = {"sql": "SELECT 1"}
        assertion = _make_signed_assertion(signer, arguments=original_args)
        v = Verifier.from_public_key_pem(signer.kid, signer.public_key_pem())
        # Replay the same assertion but claim different arguments were made
        result = verify_assertion(
            assertion,
            verifier=v,
            expected_tool=TOOL_NAME,
            expected_arguments={"sql": "DELETE FROM sensitive_table"},
            now=FIXED_UTC,
        )
        assert result.ok is False


# ---------------------------------------------------------------------------
# 7. Freshness / stale timestamp -> reject
# ---------------------------------------------------------------------------


class TestFreshness:
    def test_stale_ts_rejected(self, signer):
        stale_dt = FIXED_UTC - timedelta(seconds=901)
        stale_ts = now_rfc3339(stale_dt)
        assertion = _make_signed_assertion(signer, ts=stale_ts)
        v = Verifier.from_public_key_pem(signer.kid, signer.public_key_pem())
        result = verify_assertion(
            assertion,
            verifier=v,
            expected_tool=TOOL_NAME,
            expected_arguments=ARGUMENTS,
            now=FIXED_UTC,
        )
        assert result.ok is False
        assert "fresh" in result.reason.lower() or "stale" in result.reason.lower() or "expired" in result.reason.lower() or "age" in result.reason.lower()

    def test_fresh_recent_assertion_passes(self, signer):
        recent_dt = FIXED_UTC - timedelta(seconds=60)
        recent_ts = now_rfc3339(recent_dt)
        assertion = _make_signed_assertion(signer, ts=recent_ts)
        v = Verifier.from_public_key_pem(signer.kid, signer.public_key_pem())
        result = verify_assertion(
            assertion,
            verifier=v,
            expected_tool=TOOL_NAME,
            expected_arguments=ARGUMENTS,
            now=FIXED_UTC,
        )
        assert result.ok is True

    def test_far_future_ts_rejected(self, signer):
        future_dt = FIXED_UTC + timedelta(seconds=200)
        future_ts = now_rfc3339(future_dt)
        assertion = _make_signed_assertion(signer, ts=future_ts)
        v = Verifier.from_public_key_pem(signer.kid, signer.public_key_pem())
        result = verify_assertion(
            assertion,
            verifier=v,
            expected_tool=TOOL_NAME,
            expected_arguments=ARGUMENTS,
            now=FIXED_UTC,
        )
        assert result.ok is False

    def test_custom_max_age_respected(self, signer):
        dt_50s_old = FIXED_UTC - timedelta(seconds=50)
        ts = now_rfc3339(dt_50s_old)
        assertion = _make_signed_assertion(signer, ts=ts)
        v = Verifier.from_public_key_pem(signer.kid, signer.public_key_pem())
        # max_age=30 -> stale
        result_stale = verify_assertion(
            assertion,
            verifier=v,
            expected_tool=TOOL_NAME,
            expected_arguments=ARGUMENTS,
            now=FIXED_UTC,
            max_age_seconds=30,
        )
        assert result_stale.ok is False
        # max_age=60 -> fresh
        result_fresh = verify_assertion(
            assertion,
            verifier=v,
            expected_tool=TOOL_NAME,
            expected_arguments=ARGUMENTS,
            now=FIXED_UTC,
            max_age_seconds=60,
        )
        assert result_fresh.ok is True


# ---------------------------------------------------------------------------
# 8. Required-fields validation
# ---------------------------------------------------------------------------


class TestRequiredFields:
    def _base(self, signer):
        return _make_signed_assertion(signer)

    def test_missing_v_field_rejected(self, signer):
        a = copy.deepcopy(self._base(signer))
        del a["v"]
        v = Verifier.from_public_key_pem(signer.kid, signer.public_key_pem())
        result = verify_assertion(a, verifier=v, expected_tool=TOOL_NAME,
                                  expected_arguments=ARGUMENTS, now=FIXED_UTC)
        assert result.ok is False

    def test_missing_req_rejected(self, signer):
        a = copy.deepcopy(self._base(signer))
        del a["req"]
        v = Verifier.from_public_key_pem(signer.kid, signer.public_key_pem())
        result = verify_assertion(a, verifier=v, expected_tool=TOOL_NAME,
                                  expected_arguments=ARGUMENTS, now=FIXED_UTC)
        assert result.ok is False

    def test_missing_jwt_svid_rejected(self, signer):
        a = copy.deepcopy(self._base(signer))
        del a["jwt_svid"]
        v = Verifier.from_public_key_pem(signer.kid, signer.public_key_pem())
        result = verify_assertion(a, verifier=v, expected_tool=TOOL_NAME,
                                  expected_arguments=ARGUMENTS, now=FIXED_UTC)
        assert result.ok is False

    def test_missing_sig_rejected(self, signer):
        a = copy.deepcopy(self._base(signer))
        del a["sig"]
        v = Verifier.from_public_key_pem(signer.kid, signer.public_key_pem())
        result = verify_assertion(a, verifier=v, expected_tool=TOOL_NAME,
                                  expected_arguments=ARGUMENTS, now=FIXED_UTC)
        assert result.ok is False

    def test_missing_req_ts_rejected(self, signer):
        a = copy.deepcopy(self._base(signer))
        del a["req"]["ts"]
        v = Verifier.from_public_key_pem(signer.kid, signer.public_key_pem())
        result = verify_assertion(a, verifier=v, expected_tool=TOOL_NAME,
                                  expected_arguments=ARGUMENTS, now=FIXED_UTC)
        assert result.ok is False

    def test_missing_req_args_sha256_rejected(self, signer):
        a = copy.deepcopy(self._base(signer))
        del a["req"]["args_sha256"]
        v = Verifier.from_public_key_pem(signer.kid, signer.public_key_pem())
        result = verify_assertion(a, verifier=v, expected_tool=TOOL_NAME,
                                  expected_arguments=ARGUMENTS, now=FIXED_UTC)
        assert result.ok is False


# ---------------------------------------------------------------------------
# 9. Module-level verify_assertion convenience function
# ---------------------------------------------------------------------------


class TestModuleLevelVerifyAssertion:
    def test_convenience_fn_works_with_pem(self, signer):
        assertion = _make_signed_assertion(signer)
        result = verify_assertion(
            assertion,
            verifier=Verifier.from_public_key_pem(signer.kid, signer.public_key_pem()),
            expected_tool=TOOL_NAME,
            expected_arguments=ARGUMENTS,
            now=FIXED_UTC,
        )
        assert result.ok is True

    def test_raises_on_failure_when_requested(self, signer):
        signer_b = Ed25519Signer.generate()
        assertion = _make_signed_assertion(signer)
        v = Verifier.from_public_key_pem(signer.kid, signer_b.public_key_pem())
        with pytest.raises(MCPIdentityVerificationError):
            verify_assertion(
                assertion,
                verifier=v,
                expected_tool=TOOL_NAME,
                expected_arguments=ARGUMENTS,
                now=FIXED_UTC,
                raise_on_failure=True,
            )
