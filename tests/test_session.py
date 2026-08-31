"""
TDD tests for session.py — IdentityClientSession and UserContext.

Strategy: no live MCP server.  We stub the sidecar via a subclass that
overrides _request_signature, and we monkeypatch super().call_tool to
capture the meta= kwarg.  All tests are synchronous-friendly via anyio.
"""

from __future__ import annotations

import threading
import os
import tempfile
from datetime import datetime, timedelta, timezone
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from mcp_identity_shim.assertion import (
    META_KEY,
    args_sha256,
    build_req,
    build_unsigned_assertion,
    now_rfc3339,
)
from mcp_identity_shim.errors import MCPIdentityTokenExpiredException
from mcp_identity_shim.signing import Ed25519Signer, sign_assertion
from mcp_identity_shim.verifier import Verifier, verify_assertion
from mcp_identity_shim.spiffe import StubSvidSource
from mcp_identity_shim.tokenexchange import StubStsClient
from mcp_identity_shim.sink import MemorySink
from mcp_identity_shim.sidecar import Sidecar
from mcp_identity_shim.session import IdentityClientSession, UserContext


# ---------------------------------------------------------------------------
# Helpers — build a real signed assertion from test keys
# ---------------------------------------------------------------------------

def _make_signed_assertion(tool: str, arguments: dict | None = None) -> tuple[dict, Ed25519Signer]:
    """Return (signed_assertion, signer) for the given tool/arguments."""
    signer = Ed25519Signer.generate()
    req = build_req(tool=tool, arguments=arguments)
    unsigned = build_unsigned_assertion(
        jwt_svid="jwt.stub.token",
        act_token="act.stub.token",
        req=req,
    )
    signed = sign_assertion(unsigned, signer)
    return signed, signer


# ---------------------------------------------------------------------------
# UserContext tests
# ---------------------------------------------------------------------------

class TestUserContext:
    def test_fields_set(self):
        uc = UserContext(oidc_access_token="tok123", user_id="alice")
        assert uc.oidc_access_token == "tok123"
        assert uc.user_id == "alice"

    def test_equality(self):
        a = UserContext(oidc_access_token="tok", user_id="u1")
        b = UserContext(oidc_access_token="tok", user_id="u1")
        assert a == b

    def test_is_expired_false_for_fresh_token(self):
        # A freshly minted real JWT via StubStsClient should not be expired
        sts = StubStsClient(ttl_seconds=3600)
        token = sts.exchange(
            subject_token="user-token",
            actor_svid="spiffe://test/agent",
            audience="mcp://test",
            user_sub="alice",
        )
        uc = UserContext(oidc_access_token=token, user_id="alice")
        assert not uc.is_expired()

    def test_is_expired_true_for_past_exp(self):
        # A token with exp in the past
        import jwt
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        private_key = Ed25519PrivateKey.generate()
        past = datetime.now(tz=timezone.utc) - timedelta(seconds=10)
        payload = {
            "sub": "alice",
            "exp": int(past.timestamp()),
            "iat": int((past - timedelta(seconds=60)).timestamp()),
            "aud": "mcp://test",
        }
        expired_token = jwt.encode(payload, private_key, algorithm="EdDSA")
        uc = UserContext(oidc_access_token=expired_token, user_id="alice")
        assert uc.is_expired()

    def test_is_expired_plain_string_not_expired(self):
        # A plain non-JWT string token (not parseable) → treat as not expired
        uc = UserContext(oidc_access_token="plain-api-key-xyz", user_id="alice")
        assert not uc.is_expired()


# ---------------------------------------------------------------------------
# IdentityClientSession — meta injection tests
# ---------------------------------------------------------------------------

class TestIdentityClientSessionMetaInjection:
    """
    Tests for call_tool's meta injection, without a live MCP server.

    We subclass IdentityClientSession and override _request_signature to
    avoid needing a running sidecar.  We also patch super().call_tool to
    capture the meta= kwarg actually passed.
    """

    def _make_session(self, signed_assertion: dict, expired: bool = False):
        """
        Build an IdentityClientSession with stubbed internals.

        Returns (session, captured_meta_holder) where captured_meta_holder
        is a list that receives the meta dict passed to super().call_tool.
        """
        # Fake streams (session needs them but we won't actually send anything)
        read_stream = MagicMock()
        write_stream = MagicMock()

        if expired:
            import jwt
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
            private_key = Ed25519PrivateKey.generate()
            past = datetime.now(tz=timezone.utc) - timedelta(seconds=10)
            payload = {
                "sub": "alice",
                "exp": int(past.timestamp()),
                "iat": int((past - timedelta(seconds=60)).timestamp()),
                "aud": "mcp://test",
            }
            token = jwt.encode(payload, private_key, algorithm="EdDSA")
        else:
            sts = StubStsClient(ttl_seconds=3600)
            token = sts.exchange(
                subject_token="user-tok",
                actor_svid="spiffe://test/agent",
                audience="mcp://test",
                user_sub="alice",
            )

        user_context = UserContext(oidc_access_token=token, user_id="alice")

        captured: list[dict | None] = []

        class StubSession(IdentityClientSession):
            def _request_signature(self, tool, arguments, subject_token, audience):
                return signed_assertion

        session = StubSession(
            read_stream,
            write_stream,
            sidecar_socket="/tmp/fake.sock",
            user_context=user_context,
        )
        return session, captured

    @pytest.mark.anyio
    async def test_meta_key_present_in_call_tool(self):
        """call_tool injects META_KEY into meta before delegating."""
        arguments = {"query": "select 1", "limit": 10}
        signed, signer = _make_signed_assertion("db_query", arguments)

        session, _captured = self._make_session(signed)

        captured_meta: list[dict | None] = []

        async def fake_super_call_tool(name, arguments=None, read_timeout_seconds=None,
                                        progress_callback=None, *, meta=None):
            captured_meta.append(meta)
            # Return a minimal fake result
            from mcp.types import CallToolResult
            return CallToolResult(content=[])

        session._call_tool_upstream = fake_super_call_tool

        await session.call_tool("db_query", arguments)

        assert len(captured_meta) == 1
        assert captured_meta[0] is not None
        assert META_KEY in captured_meta[0]

    @pytest.mark.anyio
    async def test_assertion_is_bound_to_tool(self):
        """The injected assertion's req.tool matches the tool name."""
        arguments = {"query": "select 1"}
        signed, signer = _make_signed_assertion("my_tool", arguments)

        session, _captured = self._make_session(signed)

        captured_meta: list[dict | None] = []

        async def fake_super_call_tool(name, arguments=None, read_timeout_seconds=None,
                                        progress_callback=None, *, meta=None):
            captured_meta.append(meta)
            from mcp.types import CallToolResult
            return CallToolResult(content=[])

        session._call_tool_upstream = fake_super_call_tool

        await session.call_tool("my_tool", arguments)

        assertion = captured_meta[0][META_KEY]
        assert assertion["req"]["tool"] == "my_tool"

    @pytest.mark.anyio
    async def test_assertion_args_sha256_matches(self):
        """The injected assertion's args_sha256 matches the actual arguments."""
        arguments = {"x": 42, "y": "hello"}
        signed, signer = _make_signed_assertion("compute", arguments)

        session, _captured = self._make_session(signed)

        captured_meta: list[dict | None] = []

        async def fake_super_call_tool(name, arguments=None, read_timeout_seconds=None,
                                        progress_callback=None, *, meta=None):
            captured_meta.append(meta)
            from mcp.types import CallToolResult
            return CallToolResult(content=[])

        session._call_tool_upstream = fake_super_call_tool

        await session.call_tool("compute", arguments)

        assertion = captured_meta[0][META_KEY]
        expected_hash = args_sha256(arguments)
        assert assertion["req"]["args_sha256"] == expected_hash

    @pytest.mark.anyio
    async def test_assertion_verifies(self):
        """The injected assertion passes full cryptographic verification."""
        arguments = {"param": "value"}
        signed, signer = _make_signed_assertion("secure_tool", arguments)

        session, _captured = self._make_session(signed)

        captured_meta: list[dict | None] = []

        async def fake_super_call_tool(name, arguments=None, read_timeout_seconds=None,
                                        progress_callback=None, *, meta=None):
            captured_meta.append(meta)
            from mcp.types import CallToolResult
            return CallToolResult(content=[])

        session._call_tool_upstream = fake_super_call_tool

        await session.call_tool("secure_tool", arguments)

        assertion = captured_meta[0][META_KEY]
        verifier = Verifier.from_public_key_pem(signer.kid, signer.public_key_pem())

        result = verify_assertion(
            assertion,
            verifier=verifier,
            expected_tool="secure_tool",
            expected_arguments=arguments,
            now=datetime.now(tz=timezone.utc),
        )
        assert result.ok, f"Verification failed: {result.reason}"

    @pytest.mark.anyio
    async def test_caller_supplied_meta_is_merged(self):
        """Caller-supplied meta is preserved; META_KEY is added on top."""
        arguments = {"a": 1}
        signed, signer = _make_signed_assertion("tool_x", arguments)

        session, _captured = self._make_session(signed)

        captured_meta: list[dict | None] = []

        async def fake_super_call_tool(name, arguments=None, read_timeout_seconds=None,
                                        progress_callback=None, *, meta=None):
            captured_meta.append(meta)
            from mcp.types import CallToolResult
            return CallToolResult(content=[])

        session._call_tool_upstream = fake_super_call_tool

        await session.call_tool("tool_x", arguments, meta={"progressToken": "tok-42"})

        assert captured_meta[0]["progressToken"] == "tok-42"
        assert META_KEY in captured_meta[0]

    @pytest.mark.anyio
    async def test_expired_user_token_raises_before_call(self):
        """An expired user token raises MCPIdentityTokenExpiredException before any sidecar call."""
        arguments = {"q": "test"}
        signed, _ = _make_signed_assertion("tool", arguments)

        session, _captured = self._make_session(signed, expired=True)

        call_count = [0]

        async def fake_super_call_tool(name, arguments=None, read_timeout_seconds=None,
                                        progress_callback=None, *, meta=None):
            call_count[0] += 1
            from mcp.types import CallToolResult
            return CallToolResult(content=[])

        session._call_tool_upstream = fake_super_call_tool

        with pytest.raises(MCPIdentityTokenExpiredException):
            await session.call_tool("tool", arguments)

        # The upstream call must NOT have been made
        assert call_count[0] == 0

    @pytest.mark.anyio
    async def test_none_arguments_treated_as_empty(self):
        """call_tool(name, None) correctly hashes None → empty dict."""
        signed, signer = _make_signed_assertion("noop", None)

        session, _captured = self._make_session(signed)

        captured_meta: list[dict | None] = []

        async def fake_super_call_tool(name, arguments=None, read_timeout_seconds=None,
                                        progress_callback=None, *, meta=None):
            captured_meta.append(meta)
            from mcp.types import CallToolResult
            return CallToolResult(content=[])

        session._call_tool_upstream = fake_super_call_tool

        await session.call_tool("noop", None)

        assertion = captured_meta[0][META_KEY]
        assert assertion["req"]["args_sha256"] == args_sha256(None)


# ---------------------------------------------------------------------------
# Integration test: real in-process sidecar + IdentityClientSession
# ---------------------------------------------------------------------------

class TestIdentityClientSessionWithRealSidecar:
    """
    Spin up a real Sidecar in a background thread on a temp socket and verify
    that IdentityClientSession.call_tool injects a verifiable assertion.
    """

    def _make_session_with_sidecar(self, socket_path: str) -> tuple:
        svid_source = StubSvidSource(spiffe_id="spiffe://test/agent", ttl_seconds=300)
        sts_client = StubStsClient(ttl_seconds=3600)
        sink = MemorySink()
        sidecar = Sidecar(
            socket_path=socket_path,
            svid_source=svid_source,
            sts_client=sts_client,
            sink=sink,
        )

        stop_event = threading.Event()
        t = threading.Thread(target=sidecar.serve, kwargs={"stop_event": stop_event}, daemon=True)
        t.start()

        # Give the sidecar a moment to bind
        import time
        time.sleep(0.05)

        sts_fresh = StubStsClient(ttl_seconds=3600)
        token = sts_fresh.exchange(
            subject_token="user-tok",
            actor_svid="spiffe://test/agent",
            audience="mcp://test",
            user_sub="alice",
        )
        user_context = UserContext(oidc_access_token=token, user_id="alice")

        read_stream = MagicMock()
        write_stream = MagicMock()

        session = IdentityClientSession(
            read_stream,
            write_stream,
            sidecar_socket=socket_path,
            user_context=user_context,
        )
        return session, sidecar, stop_event, svid_source, sink

    @pytest.mark.anyio
    async def test_real_sidecar_assertion_injected(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            socket_path = os.path.join(tmpdir, "sidecar.sock")
            session, sidecar, stop_event, svid_source, sink = self._make_session_with_sidecar(socket_path)

            captured_meta: list[dict | None] = []

            async def fake_super_call_tool(name, arguments=None, read_timeout_seconds=None,
                                            progress_callback=None, *, meta=None):
                captured_meta.append(meta)
                from mcp.types import CallToolResult
                return CallToolResult(content=[])

            session._call_tool_upstream = fake_super_call_tool

            try:
                arguments = {"query": "select * from users"}
                await session.call_tool("db_query", arguments)
            finally:
                stop_event.set()

            assert len(captured_meta) == 1
            assert captured_meta[0] is not None
            assert META_KEY in captured_meta[0]

            assertion = captured_meta[0][META_KEY]
            assert assertion["req"]["tool"] == "db_query"
            assert assertion["req"]["args_sha256"] == args_sha256(arguments)
            assert "sig" in assertion
            assert len(sink) == 1

    @pytest.mark.anyio
    async def test_real_sidecar_assertion_cryptographically_verifiable(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            socket_path = os.path.join(tmpdir, "sidecar2.sock")
            session, sidecar, stop_event, svid_source, sink = self._make_session_with_sidecar(socket_path)

            captured_meta: list[dict | None] = []

            async def fake_super_call_tool(name, arguments=None, read_timeout_seconds=None,
                                            progress_callback=None, *, meta=None):
                captured_meta.append(meta)
                from mcp.types import CallToolResult
                return CallToolResult(content=[])

            session._call_tool_upstream = fake_super_call_tool

            try:
                arguments = {"cmd": "echo hello"}
                await session.call_tool("run_cmd", arguments)
            finally:
                stop_event.set()

            assertion = captured_meta[0][META_KEY]

            # Build verifier using the sidecar's public key (via svid_source)
            from mcp_identity_shim.signing import Ed25519Signer
            pub_pem = svid_source.public_key_pem()
            # The kid is derived from the public key DER bytes
            signer_for_kid = Ed25519Signer(svid_source.get_x509_signing_key())
            verifier = Verifier.from_public_key_pem(signer_for_kid.kid, pub_pem)

            result = verify_assertion(
                assertion,
                verifier=verifier,
                expected_tool="run_cmd",
                expected_arguments=arguments,
                now=datetime.now(tz=timezone.utc),
            )
            assert result.ok, f"Verification failed: {result.reason}"
