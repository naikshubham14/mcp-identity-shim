"""
Tests for sidecar.py and sidecar_client.py.

TDD approach:
  1. Tests are written first to define the contract.
  2. Tests cover:
     - Sidecar starts, accepts a sign request, returns a valid signed assertion.
     - The returned assertion verifies with the verifier.
     - A record lands in the sink after signing.
     - The client never sees key material (private key PEM is not in the response).
     - act_token caching: same (subject_token, audience) reuses the cached token.
     - Peer-credential allow/deny decision logic (pure-function tests, cross-platform).
     - Full socket round-trip (integration test, no UID assertion on macOS).
     - Malformed request handling (unknown op, missing fields).
     - Freshness: the returned assertion has a fresh timestamp.

Platform note: macOS has no SO_PEERCRED; the peer_credentials() abstraction
degrades gracefully. We test the decision logic (allow_peer) as a pure function
and test the socket round-trip without asserting peer UIDs on darwin.
"""

from __future__ import annotations

import json
import os
import socket
import tempfile
import threading
import time
from datetime import datetime, timezone
from typing import Any

import pytest

from mcp_identity_shim.assertion import (
    META_KEY,
    args_sha256,
    build_req,
    new_nonce,
    now_rfc3339,
)
from mcp_identity_shim.signing import Ed25519Signer
from mcp_identity_shim.sink import MemorySink
from mcp_identity_shim.spiffe import StubSvidSource
from mcp_identity_shim.tokenexchange import StubStsClient
from mcp_identity_shim.verifier import Verifier, verify_assertion


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_sidecar_components():
    """Create a fresh set of sidecar components (svid, sts, sink)."""
    svid_source = StubSvidSource(spiffe_id="spiffe://test.local/agent")
    sts_client = StubStsClient(ttl_seconds=3600)
    sink = MemorySink()
    return svid_source, sts_client, sink


def _make_verifier(svid_source: StubSvidSource) -> Verifier:
    """Build a verifier for the signing key used by the sidecar."""
    signer = Ed25519Signer(svid_source.get_x509_signing_key())
    return Verifier.from_public_key_pem(signer.kid, signer.public_key_pem())


def _spin_up_sidecar(svid_source, sts_client, sink, socket_path: str) -> threading.Thread:
    """Start the sidecar on socket_path in a daemon thread, return the thread."""
    from mcp_identity_shim.sidecar import Sidecar

    sidecar = Sidecar(
        socket_path=socket_path,
        svid_source=svid_source,
        sts_client=sts_client,
        sink=sink,
    )

    def run():
        sidecar.serve(max_connections=10, stop_event=threading.Event())

    # We need to be able to stop the sidecar; use a stop_event we can set.
    stop_event = threading.Event()

    def run_with_stop():
        sidecar.serve(max_connections=10, stop_event=stop_event)

    t = threading.Thread(target=run_with_stop, daemon=True)
    t.stop_event = stop_event  # type: ignore[attr-defined]
    t.sidecar = sidecar  # type: ignore[attr-defined]
    t.start()

    # Wait until the socket file appears (up to 2 s)
    deadline = time.monotonic() + 2.0
    while not os.path.exists(socket_path):
        if time.monotonic() > deadline:
            raise RuntimeError(f"Sidecar socket did not appear at {socket_path} within 2s")
        time.sleep(0.01)

    return t


# ---------------------------------------------------------------------------
# Pure-function unit tests (cross-platform, no socket required)
# ---------------------------------------------------------------------------


class TestPeerCredentialDecisionLogic:
    """Test the allow_peer decision function independently of OS peer-cred APIs."""

    def test_same_uid_allowed(self):
        """A connection from the same UID should be allowed."""
        from mcp_identity_shim.sidecar import allow_peer

        my_uid = os.getuid()
        # peer_info with same UID as current process — must be allowed
        assert allow_peer(peer_uid=my_uid, own_uid=my_uid) is True

    def test_different_uid_denied(self):
        """A connection from a different UID should be denied."""
        from mcp_identity_shim.sidecar import allow_peer

        my_uid = os.getuid()
        other_uid = my_uid + 1  # guaranteed different
        assert allow_peer(peer_uid=other_uid, own_uid=my_uid) is False

    def test_root_always_allowed(self):
        """Root (uid=0) connecting to any process is allowed (privileged)."""
        from mcp_identity_shim.sidecar import allow_peer

        # Root peer connecting to a non-root server
        assert allow_peer(peer_uid=0, own_uid=1000) is True

    def test_none_peer_uid_degraded(self):
        """When peer UID cannot be determined (macOS degraded), allow by default."""
        from mcp_identity_shim.sidecar import allow_peer

        # None signals that peer credentials are unavailable
        assert allow_peer(peer_uid=None, own_uid=os.getuid()) is True


class TestPeerCredentialsAbstraction:
    """Test the peer_credentials() abstraction's cross-platform behaviour."""

    def test_peer_credentials_returns_optional_int_or_none(self):
        """peer_credentials() should return an int or None, never raise."""
        from mcp_identity_shim.sidecar import peer_credentials

        with tempfile.TemporaryDirectory() as tmpdir:
            sock_path = os.path.join(tmpdir, "test.sock")
            # Create a connected pair of Unix domain sockets
            server_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            server_sock.bind(sock_path)
            server_sock.listen(1)

            client_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            client_sock.connect(sock_path)

            conn, _ = server_sock.accept()

            try:
                result = peer_credentials(conn)
                # Must be int or None (never raises)
                assert result is None or isinstance(result, int)
                if result is not None:
                    # If we got a uid, it should be our own (same process)
                    assert result == os.getuid()
            finally:
                conn.close()
                client_sock.close()
                server_sock.close()


# ---------------------------------------------------------------------------
# act_token caching unit test (no socket needed)
# ---------------------------------------------------------------------------


class TestActTokenCaching:
    """Verify per-task act_token caching in the Sidecar."""

    def test_same_subject_audience_reuses_token(self):
        """Two requests with the same (subject_token, audience) get the same act_token."""
        from mcp_identity_shim.sidecar import Sidecar

        svid_source, sts_client, sink = _make_sidecar_components()
        sidecar = Sidecar(
            socket_path="/tmp/unused.sock",  # not bound for this test
            svid_source=svid_source,
            sts_client=sts_client,
            sink=sink,
        )

        subject_token = "user_token_alice"
        audience = "mcp://server/v1"

        token1 = sidecar._get_or_mint_act_token(subject_token, audience)
        token2 = sidecar._get_or_mint_act_token(subject_token, audience)
        assert token1 == token2, "Same (subject_token, audience) must return the same cached act_token"

    def test_different_subject_gets_different_token(self):
        """Different subject tokens produce different act_tokens."""
        from mcp_identity_shim.sidecar import Sidecar

        svid_source, sts_client, sink = _make_sidecar_components()
        sidecar = Sidecar(
            socket_path="/tmp/unused.sock",
            svid_source=svid_source,
            sts_client=sts_client,
            sink=sink,
        )

        token1 = sidecar._get_or_mint_act_token("alice_token", "mcp://server/v1")
        token2 = sidecar._get_or_mint_act_token("bob_token", "mcp://server/v1")
        assert token1 != token2

    def test_different_audience_gets_different_token(self):
        """Different audiences produce different act_tokens."""
        from mcp_identity_shim.sidecar import Sidecar

        svid_source, sts_client, sink = _make_sidecar_components()
        sidecar = Sidecar(
            socket_path="/tmp/unused.sock",
            svid_source=svid_source,
            sts_client=sts_client,
            sink=sink,
        )

        token1 = sidecar._get_or_mint_act_token("alice_token", "mcp://server-a/v1")
        token2 = sidecar._get_or_mint_act_token("alice_token", "mcp://server-b/v1")
        assert token1 != token2


# ---------------------------------------------------------------------------
# Sidecar._handle_sign unit test (no socket, direct method call)
# ---------------------------------------------------------------------------


class TestSidecarHandleSign:
    """Test _handle_sign directly (no socket needed)."""

    def _make_sidecar(self):
        svid_source, sts_client, sink = _make_sidecar_components()
        from mcp_identity_shim.sidecar import Sidecar
        sidecar = Sidecar(
            socket_path="/tmp/unused.sock",
            svid_source=svid_source,
            sts_client=sts_client,
            sink=sink,
        )
        return sidecar, svid_source, sts_client, sink

    def test_returns_signed_assertion(self):
        """_handle_sign must return a dict with all required assertion fields."""
        sidecar, svid_source, _, _ = self._make_sidecar()
        request = {
            "op": "sign",
            "tool": "test_tool",
            "args_sha256": args_sha256({"key": "value"}),
            "nonce": new_nonce(),
            "ts": now_rfc3339(),
            "subject_token": "user_token",
            "audience": "mcp://test/v1",
        }
        response = sidecar._handle_sign(request)
        assert response.get("ok") is True
        assertion = response["assertion"]
        for field in ("v", "jwt_svid", "act_token", "req", "sig"):
            assert field in assertion, f"Missing field: {field!r}"

    def test_signed_assertion_verifies(self):
        """The signed assertion must pass cryptographic verification."""
        sidecar, svid_source, _, sink = self._make_sidecar()
        tool = "enterprise_db_query"
        arguments = {"query": "SELECT 1", "db": "prod"}
        request = {
            "op": "sign",
            "tool": tool,
            "args_sha256": args_sha256(arguments),
            "nonce": new_nonce(),
            "ts": now_rfc3339(),
            "subject_token": "user_jwt",
            "audience": "mcp://db-server/v1",
        }
        response = sidecar._handle_sign(request)
        assert response.get("ok") is True

        verifier = _make_verifier(svid_source)
        result = verify_assertion(
            response["assertion"],
            verifier=verifier,
            expected_tool=tool,
            expected_arguments=arguments,
            now=datetime.now(tz=timezone.utc),
        )
        assert result.ok, f"Verification failed: {result.reason}"

    def test_record_lands_in_sink(self):
        """_handle_sign must append a record to the sink before returning."""
        sidecar, _, _, sink = self._make_sidecar()
        assert len(sink) == 0
        request = {
            "op": "sign",
            "tool": "my_tool",
            "args_sha256": args_sha256({}),
            "nonce": new_nonce(),
            "ts": now_rfc3339(),
            "subject_token": "tok",
            "audience": "mcp://srv/v1",
        }
        sidecar._handle_sign(request)
        assert len(sink) == 1

    def test_response_contains_no_private_key(self):
        """The response must NOT contain the private key material."""
        sidecar, svid_source, _, _ = self._make_sidecar()
        request = {
            "op": "sign",
            "tool": "tool",
            "args_sha256": args_sha256({}),
            "nonce": new_nonce(),
            "ts": now_rfc3339(),
            "subject_token": "tok",
            "audience": "mcp://srv/v1",
        }
        response = sidecar._handle_sign(request)
        # Serialize the response to check for any PEM-like content
        response_str = json.dumps(response)
        assert "PRIVATE KEY" not in response_str, "Private key PEM must not appear in response"
        assert "BEGIN EC" not in response_str

    def test_assertion_args_sha256_matches_request(self):
        """The assertion req.args_sha256 must match the one in the sign request."""
        sidecar, _, _, _ = self._make_sidecar()
        arguments = {"x": 1, "y": 2}
        expected_hash = args_sha256(arguments)
        request = {
            "op": "sign",
            "tool": "calc",
            "args_sha256": expected_hash,
            "nonce": new_nonce(),
            "ts": now_rfc3339(),
            "subject_token": "tok",
            "audience": "mcp://srv/v1",
        }
        response = sidecar._handle_sign(request)
        assert response["assertion"]["req"]["args_sha256"] == expected_hash

    def test_unknown_op_returns_error(self):
        """Unknown ops must return an error response (not raise)."""
        sidecar, _, _, _ = self._make_sidecar()
        request = {"op": "unknown_op"}
        response = sidecar._handle_request(request)
        assert response.get("ok") is False
        assert "error" in response

    def test_missing_tool_returns_error(self):
        """A sign request missing 'tool' must return an error (not crash)."""
        sidecar, _, _, _ = self._make_sidecar()
        request = {
            "op": "sign",
            # "tool" is deliberately missing
            "args_sha256": args_sha256({}),
            "nonce": new_nonce(),
            "ts": now_rfc3339(),
        }
        response = sidecar._handle_request(request)
        assert response.get("ok") is False


# ---------------------------------------------------------------------------
# Integration test: full socket round-trip
# ---------------------------------------------------------------------------


class TestSidecarIntegration:
    """
    Integration tests: spin up a real Sidecar on a temp UDS, use SidecarClient
    to request a signature, verify the returned assertion end-to-end.

    On macOS we do NOT assert peer UID matching (SO_PEERCRED unavailable);
    we only check that the round-trip produces a valid signed assertion that
    the verifier accepts and that a record lands in the sink.
    """

    def setup_method(self):
        self._tmpdir = tempfile.mkdtemp()
        self._socket_path = os.path.join(self._tmpdir, "test_sidecar.sock")
        self._svid_source, self._sts_client, self._sink = _make_sidecar_components()
        self._thread = _spin_up_sidecar(
            self._svid_source, self._sts_client, self._sink, self._socket_path
        )

    def teardown_method(self):
        # Signal the sidecar to stop
        if hasattr(self._thread, "stop_event"):
            self._thread.stop_event.set()
        self._thread.join(timeout=2.0)
        # Clean up
        try:
            os.unlink(self._socket_path)
        except FileNotFoundError:
            pass
        try:
            os.rmdir(self._tmpdir)
        except OSError:
            pass

    def test_roundtrip_sign_and_verify(self):
        """Full round-trip: client requests signature, verifier accepts it."""
        from mcp_identity_shim.sidecar_client import SidecarClient

        client = SidecarClient(socket_path=self._socket_path)
        tool = "file_read"
        arguments = {"path": "/etc/hosts", "encoding": "utf-8"}

        assertion = client.request_signature(
            tool=tool,
            arguments=arguments,
            subject_token="alice_token",
            audience="mcp://fs-server/v1",
        )

        # Verify the assertion is structurally correct
        for field in ("v", "jwt_svid", "act_token", "req", "sig"):
            assert field in assertion

        # Cryptographic verification
        verifier = _make_verifier(self._svid_source)
        result = verify_assertion(
            assertion,
            verifier=verifier,
            expected_tool=tool,
            expected_arguments=arguments,
            now=datetime.now(tz=timezone.utc),
        )
        assert result.ok, f"Verification failed: {result.reason}"

    def test_record_lands_in_sink_after_roundtrip(self):
        """After a successful sign request, exactly one record must be in the sink."""
        from mcp_identity_shim.sidecar_client import SidecarClient

        assert len(self._sink) == 0
        client = SidecarClient(socket_path=self._socket_path)
        client.request_signature(
            tool="tool_a",
            arguments={"n": 42},
            subject_token="tok",
            audience="mcp://srv/v1",
        )
        # Allow the sidecar thread a moment to write the record
        deadline = time.monotonic() + 1.0
        while len(self._sink) == 0 and time.monotonic() < deadline:
            time.sleep(0.01)
        assert len(self._sink) == 1

    def test_client_holds_no_keys(self):
        """SidecarClient must have no key-related attributes after signing."""
        from mcp_identity_shim.sidecar_client import SidecarClient

        client = SidecarClient(socket_path=self._socket_path)
        client.request_signature(
            tool="t",
            arguments={},
            subject_token="tok",
            audience="mcp://srv/v1",
        )
        # Inspect the client object — it must hold no signing key material
        client_dict = vars(client)
        client_json = json.dumps({k: str(v) for k, v in client_dict.items()})
        assert "PRIVATE KEY" not in client_json
        assert "Ed25519PrivateKey" not in client_json
        assert "EllipticCurvePrivateKey" not in client_json

    def test_multiple_calls_chain_in_sink(self):
        """Multiple sign calls produce multiple chained records in the sink."""
        from mcp_identity_shim.sidecar_client import SidecarClient

        client = SidecarClient(socket_path=self._socket_path)
        for i in range(3):
            client.request_signature(
                tool=f"tool_{i}",
                arguments={"i": i},
                subject_token="tok",
                audience="mcp://srv/v1",
            )

        # Wait for all records
        deadline = time.monotonic() + 2.0
        while len(self._sink) < 3 and time.monotonic() < deadline:
            time.sleep(0.01)

        assert len(self._sink) == 3
        chain_result = self._sink.verify_chain()
        assert chain_result.ok, f"Chain broken at index {chain_result.broken_index}"

    def test_act_token_cached_across_calls(self):
        """Two calls with the same subject+audience must reuse the same act_token."""
        from mcp_identity_shim.sidecar_client import SidecarClient

        client = SidecarClient(socket_path=self._socket_path)
        a1 = client.request_signature(
            tool="t1",
            arguments={"x": 1},
            subject_token="alice",
            audience="mcp://srv/v1",
        )
        a2 = client.request_signature(
            tool="t2",
            arguments={"x": 2},
            subject_token="alice",
            audience="mcp://srv/v1",
        )
        # act_token must be the same (cached)
        assert a1["act_token"] == a2["act_token"]

    def test_assertion_tool_matches_request(self):
        """The assertion must record the exact tool name requested."""
        from mcp_identity_shim.sidecar_client import SidecarClient

        client = SidecarClient(socket_path=self._socket_path)
        tool = "specific_tool_name"
        assertion = client.request_signature(
            tool=tool,
            arguments={},
            subject_token="tok",
            audience="mcp://srv/v1",
        )
        assert assertion["req"]["tool"] == tool

    def test_tampered_args_fail_verification(self):
        """If the caller tampers with args post-signing, verification fails."""
        from mcp_identity_shim.sidecar_client import SidecarClient

        client = SidecarClient(socket_path=self._socket_path)
        original_args = {"query": "SELECT 1"}
        tampered_args = {"query": "DROP TABLE users"}

        assertion = client.request_signature(
            tool="db_query",
            arguments=original_args,
            subject_token="tok",
            audience="mcp://srv/v1",
        )

        verifier = _make_verifier(self._svid_source)
        result = verify_assertion(
            assertion,
            verifier=verifier,
            expected_tool="db_query",
            expected_arguments=tampered_args,  # tampered!
            now=datetime.now(tz=timezone.utc),
        )
        assert not result.ok, "Tampered args must fail verification"
        assert "args_sha256" in result.reason

    def test_lifted_assertion_on_different_tool_fails(self):
        """Lifting an assertion onto a different tool name fails verification."""
        from mcp_identity_shim.sidecar_client import SidecarClient

        client = SidecarClient(socket_path=self._socket_path)
        assertion = client.request_signature(
            tool="safe_tool",
            arguments={},
            subject_token="tok",
            audience="mcp://srv/v1",
        )

        verifier = _make_verifier(self._svid_source)
        result = verify_assertion(
            assertion,
            verifier=verifier,
            expected_tool="dangerous_tool",  # different tool!
            expected_arguments={},
            now=datetime.now(tz=timezone.utc),
        )
        assert not result.ok, "Lifted assertion on different tool must fail"
        assert "tool" in result.reason


# ---------------------------------------------------------------------------
# SidecarClient unit tests (without a live server — tests the request-building)
# ---------------------------------------------------------------------------


class TestSidecarClientRequestBuilding:
    """Test that SidecarClient builds the correct request payload."""

    def test_client_computes_args_sha256(self):
        """SidecarClient._build_request must hash the arguments correctly."""
        from mcp_identity_shim.sidecar_client import SidecarClient

        client = SidecarClient(socket_path="/tmp/unused.sock")
        arguments = {"a": 1, "b": "hello"}
        request = client._build_request(
            tool="my_tool",
            arguments=arguments,
            subject_token="tok",
            audience="mcp://srv/v1",
        )
        expected_hash = args_sha256(arguments)
        assert request["args_sha256"] == expected_hash

    def test_client_includes_tool_name(self):
        from mcp_identity_shim.sidecar_client import SidecarClient

        client = SidecarClient(socket_path="/tmp/unused.sock")
        request = client._build_request(
            tool="special_tool",
            arguments={},
            subject_token="tok",
            audience="mcp://srv/v1",
        )
        assert request["tool"] == "special_tool"
        assert request["op"] == "sign"

    def test_client_includes_nonce_and_ts(self):
        """The request must include a nonce (uuid4) and a ts (RFC3339)."""
        import uuid
        from mcp_identity_shim.sidecar_client import SidecarClient

        client = SidecarClient(socket_path="/tmp/unused.sock")
        request = client._build_request(
            tool="t",
            arguments={},
            subject_token="tok",
            audience="mcp://srv/v1",
        )
        # nonce must be parseable as UUID4
        nonce = request["nonce"]
        parsed = uuid.UUID(nonce, version=4)
        assert str(parsed) == nonce

        # ts must be parseable as a datetime
        from mcp_identity_shim.assertion import parse_ts
        ts = request["ts"]
        dt = parse_ts(ts)
        assert dt.tzinfo is not None
