"""
TDD tests for mcp_identity_shim.assertion and mcp_identity_shim.errors.

Run with:
  /Users/shubham.naik/toast/git-repos/personal_experiments/agent-identity/.venv/bin/python \
    -m pytest tests/test_assertion.py -q
"""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timedelta, timezone

import pytest

from mcp_identity_shim.assertion import (
    META_KEY,
    VERSION,
    args_sha256,
    build_req,
    build_unsigned_assertion,
    canonical_bytes,
    is_fresh,
    new_nonce,
    now_rfc3339,
    parse_ts,
    signing_payload,
    to_meta,
)
from mcp_identity_shim.errors import (
    MCPIdentityError,
    MCPIdentitySignatureError,
    MCPIdentityTokenExpiredException,
    MCPIdentityVerificationError,
)


# ---------------------------------------------------------------------------
# Helpers / fixtures
# ---------------------------------------------------------------------------

FIXED_UTC = datetime(2025, 6, 20, 14, 30, 0, tzinfo=timezone.utc)
FIXED_TS = "2025-06-20T14:30:00Z"


def _fixed_now() -> datetime:
    return FIXED_UTC


# ---------------------------------------------------------------------------
# 1. Constants
# ---------------------------------------------------------------------------


class TestConstants:
    def test_meta_key_value(self):
        assert META_KEY == "dev.mcpshim/identity"

    def test_version_value(self):
        assert VERSION == "1"

    def test_meta_key_no_reserved_prefix(self):
        assert not META_KEY.startswith("mcp")
        assert not META_KEY.startswith("modelcontextprotocol")


# ---------------------------------------------------------------------------
# 2. canonical_bytes — determinism and key-order independence
# ---------------------------------------------------------------------------


class TestCanonicalBytes:
    def test_basic_string(self):
        result = canonical_bytes({"z": 1, "a": 2})
        assert result == b'{"a":2,"z":1}'

    def test_key_order_independence(self):
        """Keys in any insertion order must produce the same bytes."""
        obj1 = {"b": 1, "a": 2, "c": 3}
        obj2 = {"a": 2, "c": 3, "b": 1}
        obj3 = {"c": 3, "b": 1, "a": 2}
        assert canonical_bytes(obj1) == canonical_bytes(obj2) == canonical_bytes(obj3)

    def test_no_extra_whitespace(self):
        raw = canonical_bytes({"x": [1, 2, 3]}).decode("utf-8")
        assert " " not in raw

    def test_nested_dict_sorted(self):
        obj = {"req": {"ts": "t", "nonce": "n", "tool": "my_tool"}}
        decoded = json.loads(canonical_bytes(obj))
        inner_keys = list(decoded["req"].keys())
        assert inner_keys == sorted(inner_keys)

    def test_unicode_preserved(self):
        obj = {"msg": "中文"}
        raw = canonical_bytes(obj)
        assert "中文".encode("utf-8") in raw

    def test_ensure_ascii_false(self):
        obj = {"emoji": "\U0001f600"}
        raw = canonical_bytes(obj)
        # If ensure_ascii were True the emoji would be escaped
        assert b"\\u" not in raw

    def test_returns_bytes(self):
        assert isinstance(canonical_bytes({}), bytes)

    def test_empty_dict(self):
        assert canonical_bytes({}) == b"{}"

    def test_list_value(self):
        # Lists should serialise as-is (no sorting of list elements)
        assert canonical_bytes({"k": [3, 1, 2]}) == b'{"k":[3,1,2]}'


# ---------------------------------------------------------------------------
# 3. args_sha256
# ---------------------------------------------------------------------------


class TestArgsSha256:
    def test_stability(self):
        """Same arguments must always produce the same hash."""
        args = {"query": "SELECT 1", "timeout": 30}
        h1 = args_sha256(args)
        h2 = args_sha256(args)
        assert h1 == h2

    def test_key_order_independence(self):
        a = {"b": 2, "a": 1}
        b = {"a": 1, "b": 2}
        assert args_sha256(a) == args_sha256(b)

    def test_none_equals_empty_dict(self):
        assert args_sha256(None) == args_sha256({})

    def test_returns_hex_string(self):
        h = args_sha256({"x": 1})
        assert isinstance(h, str)
        assert len(h) == 64  # SHA-256 = 32 bytes = 64 hex chars
        int(h, 16)  # raises if not valid hex

    def test_matches_manual_computation(self):
        args = {"tool": "ping", "count": 1}
        expected = hashlib.sha256(canonical_bytes(args)).hexdigest()
        assert args_sha256(args) == expected

    def test_different_values_different_hash(self):
        assert args_sha256({"x": 1}) != args_sha256({"x": 2})


# ---------------------------------------------------------------------------
# 4. new_nonce
# ---------------------------------------------------------------------------


class TestNewNonce:
    def test_is_valid_uuid4(self):
        n = new_nonce()
        parsed = uuid.UUID(n, version=4)
        assert str(parsed) == n

    def test_is_string(self):
        assert isinstance(new_nonce(), str)

    def test_unique(self):
        nonces = {new_nonce() for _ in range(100)}
        assert len(nonces) == 100


# ---------------------------------------------------------------------------
# 5. now_rfc3339 and parse_ts
# ---------------------------------------------------------------------------


class TestNowRfc3339:
    def test_explicit_dt(self):
        dt = datetime(2025, 1, 15, 12, 0, 0, tzinfo=timezone.utc)
        assert now_rfc3339(dt) == "2025-01-15T12:00:00Z"

    def test_ends_with_z(self):
        ts = now_rfc3339(FIXED_UTC)
        assert ts.endswith("Z")

    def test_no_plus00(self):
        ts = now_rfc3339(FIXED_UTC)
        assert "+00:00" not in ts

    def test_wall_clock_is_utc(self):
        ts = now_rfc3339()
        # Must be parseable as UTC
        dt = parse_ts(ts)
        assert dt.tzinfo is not None

    def test_with_microseconds(self):
        dt = datetime(2025, 6, 20, 14, 30, 0, 123456, tzinfo=timezone.utc)
        ts = now_rfc3339(dt)
        assert "123456" in ts


class TestParseTs:
    def test_parses_z_suffix(self):
        dt = parse_ts("2025-06-20T14:30:00Z")
        assert dt == FIXED_UTC

    def test_parses_plus00_suffix(self):
        dt = parse_ts("2025-06-20T14:30:00+00:00")
        assert dt == FIXED_UTC

    def test_returns_aware_datetime(self):
        dt = parse_ts(FIXED_TS)
        assert dt.tzinfo is not None


# ---------------------------------------------------------------------------
# 6. is_fresh
# ---------------------------------------------------------------------------


class TestIsFresh:
    def test_fresh_exact_now(self):
        ts = now_rfc3339(FIXED_UTC)
        assert is_fresh(ts, now=FIXED_UTC) is True

    def test_fresh_recent_past(self):
        old = FIXED_UTC - timedelta(seconds=60)
        ts = now_rfc3339(old)
        assert is_fresh(ts, now=FIXED_UTC) is True

    def test_expired_too_old(self):
        very_old = FIXED_UTC - timedelta(seconds=901)
        ts = now_rfc3339(very_old)
        assert is_fresh(ts, now=FIXED_UTC) is False

    def test_at_max_age_boundary_is_fresh(self):
        exactly_old = FIXED_UTC - timedelta(seconds=900)
        ts = now_rfc3339(exactly_old)
        assert is_fresh(ts, now=FIXED_UTC) is True

    def test_future_within_skew(self):
        slightly_future = FIXED_UTC + timedelta(seconds=100)
        ts = now_rfc3339(slightly_future)
        assert is_fresh(ts, now=FIXED_UTC) is True

    def test_future_beyond_skew(self):
        far_future = FIXED_UTC + timedelta(seconds=121)
        ts = now_rfc3339(far_future)
        assert is_fresh(ts, now=FIXED_UTC) is False

    def test_at_skew_boundary_is_fresh(self):
        at_skew = FIXED_UTC + timedelta(seconds=120)
        ts = now_rfc3339(at_skew)
        assert is_fresh(ts, now=FIXED_UTC) is True

    def test_custom_windows(self):
        old = FIXED_UTC - timedelta(seconds=50)
        ts = now_rfc3339(old)
        # With a 30-second max_age it should be stale
        assert is_fresh(ts, now=FIXED_UTC, max_age_seconds=30) is False
        # With a 60-second max_age it should be fresh
        assert is_fresh(ts, now=FIXED_UTC, max_age_seconds=60) is True


# ---------------------------------------------------------------------------
# 7. build_req
# ---------------------------------------------------------------------------


class TestBuildReq:
    def test_required_keys(self):
        req = build_req("my_tool", {"a": 1}, nonce="n1", ts=FIXED_TS)
        assert set(req.keys()) == {"tool", "args_sha256", "nonce", "ts"}

    def test_tool_name_preserved(self):
        req = build_req("enterprise_db_query", None, nonce="n", ts=FIXED_TS)
        assert req["tool"] == "enterprise_db_query"

    def test_args_sha256_matches_helper(self):
        args = {"q": "hello"}
        req = build_req("t", args, nonce="n", ts=FIXED_TS)
        assert req["args_sha256"] == args_sha256(args)

    def test_default_nonce_is_uuid4(self):
        req = build_req("t", {}, ts=FIXED_TS)
        parsed = uuid.UUID(req["nonce"], version=4)
        assert str(parsed) == req["nonce"]

    def test_default_ts_is_string(self):
        req = build_req("t", {})
        assert isinstance(req["ts"], str)
        parse_ts(req["ts"])  # must be parseable

    def test_explicit_nonce_ts(self):
        req = build_req("t", {}, nonce="fixed-nonce", ts=FIXED_TS)
        assert req["nonce"] == "fixed-nonce"
        assert req["ts"] == FIXED_TS


# ---------------------------------------------------------------------------
# 8. build_unsigned_assertion
# ---------------------------------------------------------------------------


class TestBuildUnsignedAssertion:
    def _req(self):
        return build_req("tool", {"x": 1}, nonce="nonce-1", ts=FIXED_TS)

    def test_version(self):
        a = build_unsigned_assertion("jwt", "act", self._req())
        assert a["v"] == VERSION

    def test_required_keys(self):
        a = build_unsigned_assertion("jwt", "act", self._req())
        assert set(a.keys()) == {"v", "jwt_svid", "act_token", "req"}

    def test_no_sig_key(self):
        a = build_unsigned_assertion("jwt", "act", self._req())
        assert "sig" not in a

    def test_jwt_and_act_stored(self):
        a = build_unsigned_assertion("my-jwt", "my-act", self._req())
        assert a["jwt_svid"] == "my-jwt"
        assert a["act_token"] == "my-act"

    def test_req_is_same_object_or_equal(self):
        req = self._req()
        a = build_unsigned_assertion("j", "t", req)
        assert a["req"] == req


# ---------------------------------------------------------------------------
# 9. signing_payload — "sig" key exclusion
# ---------------------------------------------------------------------------


class TestSigningPayload:
    def _make_assertion(self, with_sig: bool) -> dict:
        req = build_req("tool", {"k": "v"}, nonce="n", ts=FIXED_TS)
        a = build_unsigned_assertion("jwt", "act", req)
        if with_sig:
            a["sig"] = "base64fakesig=="
        return a

    def test_payload_excludes_sig_when_present(self):
        a = self._make_assertion(with_sig=True)
        payload = signing_payload(a)
        parsed = json.loads(payload.decode("utf-8"))
        assert "sig" not in parsed

    def test_payload_same_with_or_without_sig(self):
        without = self._make_assertion(with_sig=False)
        with_sig = dict(without)
        with_sig["sig"] = "some-sig"
        assert signing_payload(without) == signing_payload(with_sig)

    def test_payload_is_canonical(self):
        a = self._make_assertion(with_sig=False)
        payload = signing_payload(a)
        # Must be valid JSON with no spaces
        decoded = payload.decode("utf-8")
        assert " " not in decoded
        json.loads(decoded)  # must parse without error

    def test_payload_returns_bytes(self):
        a = self._make_assertion(with_sig=False)
        assert isinstance(signing_payload(a), bytes)

    def test_payload_covers_req(self):
        a = self._make_assertion(with_sig=False)
        payload_json = json.loads(signing_payload(a))
        assert "req" in payload_json
        assert payload_json["req"]["tool"] == "tool"


# ---------------------------------------------------------------------------
# 10. to_meta
# ---------------------------------------------------------------------------


class TestToMeta:
    def test_structure(self):
        assertion = {"v": "1", "jwt_svid": "j", "act_token": "a", "req": {}}
        meta = to_meta(assertion)
        assert set(meta.keys()) == {META_KEY}
        assert meta[META_KEY] is assertion

    def test_meta_key_correct(self):
        meta = to_meta({})
        assert META_KEY in meta

    def test_round_trip(self):
        assertion = {"v": VERSION, "jwt_svid": "j", "act_token": "a",
                     "req": {"tool": "t", "args_sha256": "abc", "nonce": "n", "ts": FIXED_TS},
                     "sig": "s"}
        meta = to_meta(assertion)
        recovered = meta[META_KEY]
        assert recovered == assertion


# ---------------------------------------------------------------------------
# 11. Error hierarchy
# ---------------------------------------------------------------------------


class TestErrors:
    def test_base_error_is_exception(self):
        assert issubclass(MCPIdentityError, Exception)

    def test_token_expired_is_identity_error(self):
        assert issubclass(MCPIdentityTokenExpiredException, MCPIdentityError)

    def test_signature_error_is_identity_error(self):
        assert issubclass(MCPIdentitySignatureError, MCPIdentityError)

    def test_verification_error_is_identity_error(self):
        assert issubclass(MCPIdentityVerificationError, MCPIdentityError)

    def test_can_catch_all_as_base(self):
        for exc_class in (
            MCPIdentityTokenExpiredException,
            MCPIdentitySignatureError,
            MCPIdentityVerificationError,
        ):
            try:
                raise exc_class("test")
            except MCPIdentityError:
                pass  # expected
            else:
                pytest.fail(f"{exc_class} not caught as MCPIdentityError")

    def test_errors_carry_message(self):
        err = MCPIdentityVerificationError("args hash mismatch")
        assert "args hash mismatch" in str(err)

    def test_subclasses_are_distinct(self):
        assert MCPIdentitySignatureError is not MCPIdentityVerificationError
        assert MCPIdentitySignatureError is not MCPIdentityTokenExpiredException
        assert MCPIdentityVerificationError is not MCPIdentityTokenExpiredException


# ---------------------------------------------------------------------------
# 12. __init__ re-exports
# ---------------------------------------------------------------------------


class TestInitReexports:
    def test_meta_key_from_package(self):
        import mcp_identity_shim as pkg
        assert pkg.META_KEY == META_KEY

    def test_version_from_package(self):
        import mcp_identity_shim as pkg
        assert pkg.__version__ == "0.1.0a1"

    def test_errors_from_package(self):
        import mcp_identity_shim as pkg
        assert pkg.MCPIdentityError is MCPIdentityError
        assert pkg.MCPIdentityVerificationError is MCPIdentityVerificationError

    def test_helpers_from_package(self):
        import mcp_identity_shim as pkg
        assert callable(pkg.canonical_bytes)
        assert callable(pkg.args_sha256)
        assert callable(pkg.signing_payload)
        assert callable(pkg.to_meta)
