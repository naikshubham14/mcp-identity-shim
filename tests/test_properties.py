"""
End-to-end property / negative tests for mcp-identity-shim.

Tests the four MVP attribution-layer claims:

  (a) CREDENTIAL ISOLATION
      The agent-side path (SidecarClient) never holds or exposes the signing
      key; the assertion it injects contains no private key material.  The key
      lives only in the sidecar.

  (b) TAMPER-EVIDENCE
      Take a real signed assertion + its sink record; mutate a logged argument
      (or the args) → verifier REJECTS (args_sha256 mismatch) AND the sink
      chain verification detects the break when the record is tampered.

  (c) REPLAY / LIFTING
      Take a valid assertion and reattach it to a DIFFERENT tool call (different
      args) — verifier rejects (hash mismatch); also demonstrate stale-timestamp
      rejection (freshness window).

  (d) SUPPRESSION-RESISTANCE
      Simulate the agent process dying after the sidecar signed — show that the
      sidecar independently shipped the record to the sink before the response
      was read, so the action is recorded even though the agent never completed
      the call.

Harness:  StubSvidSource + StubStsClient + Ed25519Signer + in-process Sidecar
          over a temp UDS + MemorySink / FileSink + Verifier.

Run with:
  /Users/shubham.naik/toast/git-repos/personal_experiments/agent-identity/\
      .venv/bin/python -m pytest tests/test_properties.py -q
"""

from __future__ import annotations

import copy
import json
import os
import socket
import tempfile
import threading
import time
from datetime import datetime, timedelta, timezone
from typing import Any

import pytest

from mcp_identity_shim.assertion import (
    META_KEY,
    args_sha256,
    build_req,
    build_unsigned_assertion,
    canonical_bytes,
    new_nonce,
    now_rfc3339,
    signing_payload,
)
from mcp_identity_shim.errors import (
    MCPIdentityError,
    MCPIdentitySignatureError,
    MCPIdentityVerificationError,
)
from mcp_identity_shim.signing import Ed25519Signer, sign_assertion
from mcp_identity_shim.sink import GENESIS_HASH, FileSink, MemorySink, Record
from mcp_identity_shim.spiffe import StubSvidSource
from mcp_identity_shim.tokenexchange import StubStsClient
from mcp_identity_shim.verifier import Verifier, VerificationResult, verify_assertion


# ---------------------------------------------------------------------------
# Shared harness helpers
# ---------------------------------------------------------------------------


def _make_components():
    """Return a fresh (svid_source, sts_client, sink) triple."""
    svid_source = StubSvidSource(spiffe_id="spiffe://test.local/agent")
    sts_client = StubStsClient(ttl_seconds=3600)
    sink = MemorySink()
    return svid_source, sts_client, sink


def _make_verifier(svid_source: StubSvidSource) -> Verifier:
    """Build a Verifier keyed to the sidecar's signing key."""
    signer = Ed25519Signer(svid_source.get_x509_signing_key())
    return Verifier.from_public_key_pem(signer.kid, signer.public_key_pem())


def _spin_up_sidecar(
    svid_source: StubSvidSource,
    sts_client: StubStsClient,
    sink: MemorySink | FileSink,
    socket_path: str,
):
    """Start a Sidecar in a daemon thread; return (thread, stop_event)."""
    from mcp_identity_shim.sidecar import Sidecar

    stop_event = threading.Event()
    sidecar = Sidecar(
        socket_path=socket_path,
        svid_source=svid_source,
        sts_client=sts_client,
        sink=sink,
    )

    t = threading.Thread(
        target=lambda: sidecar.serve(max_connections=10, stop_event=stop_event),
        daemon=True,
    )
    t.stop_event = stop_event  # type: ignore[attr-defined]
    t.sidecar = sidecar  # type: ignore[attr-defined]
    t.start()

    # Wait until the socket file appears (up to 2 s)
    deadline = time.monotonic() + 2.0
    while not os.path.exists(socket_path):
        if time.monotonic() > deadline:
            raise RuntimeError(f"Sidecar did not start at {socket_path} within 2s")
        time.sleep(0.01)

    return t, stop_event


def _wait_for_sink(sink, expected_count: int, timeout: float = 2.0):
    """Poll until the sink has at least expected_count records."""
    deadline = time.monotonic() + timeout
    while len(sink) < expected_count and time.monotonic() < deadline:
        time.sleep(0.01)


# ---------------------------------------------------------------------------
# (a) CREDENTIAL ISOLATION
# ---------------------------------------------------------------------------


class TestCredentialIsolation:
    """
    Property (a): The agent-side path never holds or exposes the signing key.

    The assertion returned by SidecarClient contains:
      - no PEM-encoded private key
      - no raw private key bytes
      - no reference to any Ed25519PrivateKey object

    The private key lives exclusively in the Sidecar (trusted process).
    """

    def setup_method(self):
        self._tmpdir = tempfile.mkdtemp()
        self._socket_path = os.path.join(self._tmpdir, "isolate.sock")
        self._svid, self._sts, self._sink = _make_components()
        self._thread, self._stop = _spin_up_sidecar(
            self._svid, self._sts, self._sink, self._socket_path
        )

    def teardown_method(self):
        self._stop.set()
        self._thread.join(timeout=2.0)

    def test_client_object_holds_no_private_key(self):
        """
        A SidecarClient instance must carry no key material in its __dict__.
        """
        from mcp_identity_shim.sidecar_client import SidecarClient

        client = SidecarClient(socket_path=self._socket_path)

        # Make a real request so the client has processed a response
        client.request_signature(
            tool="some_tool",
            arguments={"param": "value"},
            subject_token="alice_token",
            audience="mcp://server/v1",
        )

        # Inspect every attribute on the client
        state = vars(client)
        state_serialised = json.dumps(
            {k: str(v) for k, v in state.items()},
            default=str,
        )
        assert "PRIVATE KEY" not in state_serialised, (
            "Client __dict__ must not contain PEM private key material"
        )
        assert "Ed25519PrivateKey" not in state_serialised, (
            "Client __dict__ must not reference Ed25519PrivateKey"
        )
        assert "EllipticCurvePrivateKey" not in state_serialised, (
            "Client __dict__ must not reference EllipticCurvePrivateKey"
        )

    def test_assertion_payload_contains_no_private_key(self):
        """
        The signed assertion dict returned to the agent must contain no
        private-key PEM or raw private-key bytes.
        """
        from mcp_identity_shim.sidecar_client import SidecarClient

        client = SidecarClient(socket_path=self._socket_path)
        assertion = client.request_signature(
            tool="db_query",
            arguments={"sql": "SELECT 1"},
            subject_token="bob_token",
            audience="mcp://db/v1",
        )

        assertion_json = json.dumps(assertion)
        assert "PRIVATE KEY" not in assertion_json, (
            "Signed assertion must not embed a private key PEM block"
        )
        assert "BEGIN EC" not in assertion_json, (
            "Signed assertion must not embed an EC private key"
        )

        # The sig field is a base64 signature — NOT a private key
        assert "sig" in assertion
        sig_val = assertion["sig"]
        # The sig must be short (64 bytes Ed25519 → 88 chars base64), not a PEM
        assert len(sig_val) < 200, (
            "sig field looks suspiciously large; may contain a key instead of a signature"
        )
        assert "BEGIN" not in sig_val, "sig field must not contain a PEM header"

    def test_private_key_lives_only_in_sidecar_object(self):
        """
        Verify that the sidecar object holds the key, but the SidecarClient
        object does NOT — even though both exist in the same test process.

        This simulates the trust boundary (in production they are separate
        OS-level processes with different UIDs and no shared memory).
        """
        from mcp_identity_shim.sidecar_client import SidecarClient

        client = SidecarClient(socket_path=self._socket_path)

        # The sidecar internal signer holds a private key
        sidecar_obj = self._thread.sidecar  # type: ignore[attr-defined]
        assert hasattr(sidecar_obj._signer, "_private_key"), (
            "Sidecar signer must hold a _private_key attribute"
        )

        # The client holds no such attribute
        assert not hasattr(client, "_private_key"), (
            "SidecarClient must NOT hold a _private_key attribute"
        )
        assert not hasattr(client, "_signer"), (
            "SidecarClient must NOT hold a _signer attribute"
        )

    def test_assertion_sig_is_valid_base64_not_key_material(self):
        """
        The 'sig' field in the returned assertion must be valid base64 that
        decodes to a 64-byte Ed25519 signature — not any private key material.
        """
        import base64

        from mcp_identity_shim.sidecar_client import SidecarClient

        client = SidecarClient(socket_path=self._socket_path)
        assertion = client.request_signature(
            tool="tool_x",
            arguments={"k": "v"},
            subject_token="tok",
            audience="mcp://srv/v1",
        )

        sig_b64 = assertion["sig"]
        raw_sig = base64.b64decode(sig_b64)

        # Ed25519 signatures are exactly 64 bytes
        assert len(raw_sig) == 64, (
            f"Ed25519 signature must be 64 bytes, got {len(raw_sig)}"
        )

    def test_meta_key_wrapping_contains_no_key_material(self):
        """
        to_meta(assertion) wraps the assertion dict.  The resulting envelope
        must contain no private key material — credentials must not bleed into
        the _meta that gets injected into MCP calls.
        """
        from mcp_identity_shim.assertion import to_meta
        from mcp_identity_shim.sidecar_client import SidecarClient

        client = SidecarClient(socket_path=self._socket_path)
        assertion = client.request_signature(
            tool="my_tool",
            arguments={"x": 1},
            subject_token="tok",
            audience="mcp://srv/v1",
        )

        meta_envelope = to_meta(assertion)
        envelope_json = json.dumps(meta_envelope)
        assert "PRIVATE KEY" not in envelope_json
        assert META_KEY in meta_envelope
        assert meta_envelope[META_KEY] is assertion


# ---------------------------------------------------------------------------
# (b) TAMPER-EVIDENCE
# ---------------------------------------------------------------------------


class TestTamperEvidence:
    """
    Property (b): Mutating the logged arguments (or the record in the sink)
    is detectable.

    Two sub-claims:
      b1. The verifier REJECTS an assertion whose args_sha256 no longer matches
          the tampered arguments.
      b2. The sink's verify_chain() detects a break when a stored record is
          modified in-place.
    """

    def setup_method(self):
        self._tmpdir = tempfile.mkdtemp()
        self._socket_path = os.path.join(self._tmpdir, "tamper.sock")
        self._svid, self._sts, self._sink = _make_components()
        self._thread, self._stop = _spin_up_sidecar(
            self._svid, self._sts, self._sink, self._socket_path
        )
        self._verifier = _make_verifier(self._svid)

    def teardown_method(self):
        self._stop.set()
        self._thread.join(timeout=2.0)

    def _get_assertion(self, tool: str, arguments: dict) -> dict:
        from mcp_identity_shim.sidecar_client import SidecarClient

        client = SidecarClient(socket_path=self._socket_path)
        return client.request_signature(
            tool=tool,
            arguments=arguments,
            subject_token="user_tok",
            audience="mcp://db/v1",
        )

    # b1 — Verifier rejects tampered arguments

    def test_verifier_rejects_tampered_arguments(self):
        """
        Original call: tool="db_query", args={"sql": "SELECT 1"}
        Tampered check: pretend args={"sql": "DROP TABLE users"}
        Expected: VerificationResult.ok == False, reason contains 'args_sha256'
        """
        original_args = {"sql": "SELECT 1"}
        tampered_args = {"sql": "DROP TABLE users"}
        assertion = self._get_assertion("db_query", original_args)

        result = verify_assertion(
            assertion,
            verifier=self._verifier,
            expected_tool="db_query",
            expected_arguments=tampered_args,  # tampered
            now=datetime.now(tz=timezone.utc),
        )

        assert not result.ok, "Verifier must reject tampered arguments"
        assert "args_sha256" in result.reason, (
            f"Rejection reason should mention args_sha256, got: {result.reason!r}"
        )

    def test_verifier_rejects_modified_args_sha256_in_assertion(self):
        """
        An attacker manually edits the args_sha256 field in the assertion JSON
        (leaving the sig unchanged).  The signature check must reject this
        because the signed payload is now different.
        """
        original_args = {"amount": 100, "to": "alice"}
        assertion = self._get_assertion("transfer_funds", original_args)

        # Attacker replaces the args_sha256 with the hash of a smaller transfer
        tampered = copy.deepcopy(assertion)
        tampered["req"]["args_sha256"] = args_sha256({"amount": 1, "to": "alice"})

        result = verify_assertion(
            tampered,
            verifier=self._verifier,
            expected_tool="transfer_funds",
            expected_arguments={"amount": 1, "to": "alice"},  # matches tampered hash
            now=datetime.now(tz=timezone.utc),
        )

        # The signature covers the original req including the original hash,
        # so even if expected_arguments matches the forged hash, the sig fails.
        assert not result.ok, (
            "Verifier must reject assertion with modified args_sha256 field "
            "(signature over original payload no longer matches)"
        )
        assert "signature" in result.reason.lower() or "invalid" in result.reason.lower(), (
            f"Rejection reason should indicate signature failure, got: {result.reason!r}"
        )

    def test_verifier_accepts_correct_arguments(self):
        """Baseline: verifier accepts the assertion with the original arguments."""
        original_args = {"sql": "SELECT 1"}
        assertion = self._get_assertion("db_query", original_args)

        result = verify_assertion(
            assertion,
            verifier=self._verifier,
            expected_tool="db_query",
            expected_arguments=original_args,
            now=datetime.now(tz=timezone.utc),
        )
        assert result.ok, f"Baseline verification must pass: {result.reason}"

    # b2 — Sink chain detects tampered record

    def test_sink_chain_detects_tampered_record_content(self):
        """
        After appending a record to a MemorySink, mutate its assertion field
        in-place.  verify_chain() must return ok=False with a broken_index.
        """
        from mcp_identity_shim.sidecar_client import SidecarClient

        client = SidecarClient(socket_path=self._socket_path)
        client.request_signature(
            tool="payment",
            arguments={"amount": 100},
            subject_token="tok",
            audience="mcp://pay/v1",
        )
        _wait_for_sink(self._sink, 1)

        # Chain must be intact before tampering
        assert self._sink.verify_chain().ok, "Chain should be intact before tampering"

        # Tamper the stored record in the sink's internal list
        record = self._sink._records[0]  # direct access for test purposes
        # Mutate the assertion's args_sha256 in-place
        object.__setattr__(record, "assertion", {
            **record.assertion,
            "req": {
                **record.assertion["req"],
                "args_sha256": "0" * 64,  # bogus hash
            },
        })

        # Chain verification must now detect the break
        chain_result = self._sink.verify_chain()
        assert not chain_result.ok, (
            "verify_chain() must detect in-place mutation of a record's assertion"
        )
        assert chain_result.broken_index == 0, (
            f"Break should be at index 0, got {chain_result.broken_index}"
        )

    def test_sink_chain_detects_record_deletion(self):
        """
        After appending three records, remove the middle one.
        verify_chain() must detect the break at index 1 (now the former record 2).
        """
        from mcp_identity_shim.sidecar_client import SidecarClient

        client = SidecarClient(socket_path=self._socket_path)
        for i in range(3):
            client.request_signature(
                tool=f"tool_{i}",
                arguments={"i": i},
                subject_token="tok",
                audience="mcp://srv/v1",
            )
        _wait_for_sink(self._sink, 3)

        # Sanity: chain intact
        assert self._sink.verify_chain().ok

        # Delete the middle record (index 1)
        self._sink._records.pop(1)

        chain_result = self._sink.verify_chain()
        assert not chain_result.ok, (
            "verify_chain() must detect deletion of a record from the chain"
        )
        # After deletion, record formerly at index 2 is now at index 1;
        # its prev_hash points to record 0, but record 1 is now what was 2.
        # The broken_index should be at 1.
        assert chain_result.broken_index is not None

    def test_filesink_chain_detects_tampered_jsonl(self):
        """
        FileSink: after appending, tamper the JSONL file on disk (simulate an
        attacker editing the raw log).  FileSink.verify_chain() (which re-reads
        from disk) must detect the break.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            sink_path = os.path.join(tmpdir, "attribution.jsonl")
            file_sink = FileSink(path=sink_path)

            # Build a signed assertion using direct signing (no sidecar needed)
            signer = Ed25519Signer(self._svid.get_x509_signing_key())
            req = build_req("read_file", {"path": "/etc/passwd"}, nonce=new_nonce())
            unsigned = build_unsigned_assertion(
                jwt_svid=self._svid.get_jwt_svid("mcp://srv/v1"),
                act_token="act-stub",
                req=req,
            )
            signed = sign_assertion(unsigned, signer)

            file_sink.append(signed)
            assert file_sink.verify_chain().ok, "Chain should be intact after append"

            # Now tamper the JSONL: overwrite the file with a modified record
            with open(sink_path, "r") as f:
                lines = f.readlines()

            original_line = json.loads(lines[0])
            # Modify the tool name in the stored assertion
            original_line["assertion"]["req"]["tool"] = "TAMPERED_TOOL"
            with open(sink_path, "w") as f:
                f.write(json.dumps(original_line) + "\n")

            # Re-verify — must detect tampering
            chain_result = file_sink.verify_chain()
            assert not chain_result.ok, (
                "FileSink.verify_chain() must detect disk-level tampering of a record"
            )


# ---------------------------------------------------------------------------
# (c) REPLAY / LIFTING
# ---------------------------------------------------------------------------


class TestReplayAndLifting:
    """
    Property (c): A valid assertion cannot be reused on a different call.

    Sub-claims:
      c1. Lifting: take a valid assertion signed for (tool=A, args=X) and pass
          it to a verifier expecting (tool=A, args=Y) — rejected (hash mismatch).
      c2. Full lift: (tool=A, args=X) presented as (tool=B, args=X) — rejected.
      c3. Stale timestamp: an assertion with a timestamp older than
          max_age_seconds is rejected regardless of signature validity.
      c4. Future timestamp: an assertion with a timestamp too far in the future
          (beyond skew_seconds) is rejected.
    """

    def setup_method(self):
        self._tmpdir = tempfile.mkdtemp()
        self._socket_path = os.path.join(self._tmpdir, "replay.sock")
        self._svid, self._sts, self._sink = _make_components()
        self._thread, self._stop = _spin_up_sidecar(
            self._svid, self._sts, self._sink, self._socket_path
        )
        self._verifier = _make_verifier(self._svid)

    def teardown_method(self):
        self._stop.set()
        self._thread.join(timeout=2.0)

    # c1 — Lift assertion onto different arguments

    def test_assertion_rejected_when_lifted_to_different_args(self):
        """
        A valid assertion for args={"sql": "SELECT 1"} is rejected when the
        verifier checks it against args={"sql": "DROP TABLE users"}.
        """
        from mcp_identity_shim.sidecar_client import SidecarClient

        client = SidecarClient(socket_path=self._socket_path)
        original_args = {"sql": "SELECT 1"}
        dangerous_args = {"sql": "DROP TABLE users"}

        assertion = client.request_signature(
            tool="db_query",
            arguments=original_args,
            subject_token="tok",
            audience="mcp://db/v1",
        )

        result = verify_assertion(
            assertion,
            verifier=self._verifier,
            expected_tool="db_query",
            expected_arguments=dangerous_args,  # different args!
            now=datetime.now(tz=timezone.utc),
        )

        assert not result.ok, (
            "Assertion lifted to different arguments must be rejected"
        )
        assert "args_sha256" in result.reason

    # c2 — Lift assertion onto different tool

    def test_assertion_rejected_when_lifted_to_different_tool(self):
        """
        A valid assertion for tool="safe_read" is rejected when the verifier
        expects tool="delete_all_data".
        """
        from mcp_identity_shim.sidecar_client import SidecarClient

        client = SidecarClient(socket_path=self._socket_path)
        assertion = client.request_signature(
            tool="safe_read",
            arguments={"path": "/tmp/safe"},
            subject_token="tok",
            audience="mcp://fs/v1",
        )

        result = verify_assertion(
            assertion,
            verifier=self._verifier,
            expected_tool="delete_all_data",  # different tool!
            expected_arguments={"path": "/tmp/safe"},
            now=datetime.now(tz=timezone.utc),
        )

        assert not result.ok, "Assertion lifted to different tool must be rejected"
        assert "tool" in result.reason

    # c3 — Stale timestamp (replay prevention)

    def test_stale_assertion_rejected_by_freshness_window(self):
        """
        An assertion whose timestamp is older than max_age_seconds must be
        rejected by the freshness check, even if the signature is valid.

        We build the assertion directly (bypassing the sidecar) so we can
        inject a known-stale timestamp.
        """
        signer = Ed25519Signer(self._svid.get_x509_signing_key())

        # Timestamp 20 minutes ago (900 s default max_age; 1200 s is stale)
        stale_ts = now_rfc3339(
            datetime.now(tz=timezone.utc) - timedelta(seconds=1200)
        )
        req = build_req(
            "db_query",
            {"sql": "SELECT 1"},
            nonce=new_nonce(),
            ts=stale_ts,
        )
        unsigned = build_unsigned_assertion(
            jwt_svid=self._svid.get_jwt_svid("mcp://db/v1"),
            act_token="act-stub",
            req=req,
        )
        signed = sign_assertion(unsigned, signer)

        result = verify_assertion(
            signed,
            verifier=self._verifier,
            expected_tool="db_query",
            expected_arguments={"sql": "SELECT 1"},
            now=datetime.now(tz=timezone.utc),
            max_age_seconds=900,
        )

        assert not result.ok, "Stale assertion must be rejected"
        assert "fresh" in result.reason.lower() or "window" in result.reason.lower(), (
            f"Rejection reason should mention freshness, got: {result.reason!r}"
        )

    # c4 — Future timestamp (clock-skew attack)

    def test_future_assertion_rejected_beyond_skew_window(self):
        """
        An assertion whose timestamp is more than skew_seconds in the future
        must be rejected (prevents pre-computation attacks).
        """
        signer = Ed25519Signer(self._svid.get_x509_signing_key())

        # Timestamp 10 minutes in the future (300 s > 120 s default skew)
        future_ts = now_rfc3339(
            datetime.now(tz=timezone.utc) + timedelta(seconds=300)
        )
        req = build_req(
            "db_query",
            {"sql": "SELECT 1"},
            nonce=new_nonce(),
            ts=future_ts,
        )
        unsigned = build_unsigned_assertion(
            jwt_svid=self._svid.get_jwt_svid("mcp://db/v1"),
            act_token="act-stub",
            req=req,
        )
        signed = sign_assertion(unsigned, signer)

        result = verify_assertion(
            signed,
            verifier=self._verifier,
            expected_tool="db_query",
            expected_arguments={"sql": "SELECT 1"},
            now=datetime.now(tz=timezone.utc),
            skew_seconds=120,
        )

        assert not result.ok, "Future-dated assertion must be rejected"
        assert "fresh" in result.reason.lower() or "window" in result.reason.lower()

    def test_valid_assertion_still_accepted_within_window(self):
        """
        A freshly-minted assertion must be accepted — baseline sanity check.
        """
        from mcp_identity_shim.sidecar_client import SidecarClient

        client = SidecarClient(socket_path=self._socket_path)
        args = {"sql": "SELECT 42"}
        assertion = client.request_signature(
            tool="db_query",
            arguments=args,
            subject_token="tok",
            audience="mcp://db/v1",
        )

        result = verify_assertion(
            assertion,
            verifier=self._verifier,
            expected_tool="db_query",
            expected_arguments=args,
            now=datetime.now(tz=timezone.utc),
        )
        assert result.ok, f"Fresh assertion must be accepted: {result.reason}"

    def test_same_assertion_cannot_be_reused_for_different_call(self):
        """
        Capture a valid assertion for call A; try to pass it off as call B.
        Both tool and args differ — both checks must fail.
        """
        from mcp_identity_shim.sidecar_client import SidecarClient

        client = SidecarClient(socket_path=self._socket_path)

        # Call A: list files
        assertion_a = client.request_signature(
            tool="list_files",
            arguments={"dir": "/tmp"},
            subject_token="tok",
            audience="mcp://fs/v1",
        )

        # Try to pass assertion_a off as Call B: delete files
        result = verify_assertion(
            assertion_a,
            verifier=self._verifier,
            expected_tool="delete_files",  # different tool
            expected_arguments={"dir": "/tmp", "recursive": True},  # different args
            now=datetime.now(tz=timezone.utc),
        )

        assert not result.ok, (
            "An assertion for one call must not verify for a completely different call"
        )


# ---------------------------------------------------------------------------
# (d) SUPPRESSION-RESISTANCE
# ---------------------------------------------------------------------------


class TestSuppressionResistance:
    """
    Property (d): The sidecar independently ships the record to the sink
    BEFORE returning the signed assertion to the agent.

    Consequence: even if the agent process dies (simulated by dropping /
    never reading the response), the record is already in the sink.

    Test strategy:
      1. Open a raw UDS connection to the sidecar.
      2. Send a sign request.
      3. Do NOT read the response (simulate agent crash / abandon).
      4. Poll the sink — the record must appear.

    Also tests:
      d2. Agent kills the connection immediately after sending — record still lands.
      d3. Multiple agents crashing in parallel — all records land.
    """

    def setup_method(self):
        self._tmpdir = tempfile.mkdtemp()
        self._socket_path = os.path.join(self._tmpdir, "suppress.sock")
        self._svid, self._sts, self._sink = _make_components()
        self._thread, self._stop = _spin_up_sidecar(
            self._svid, self._sts, self._sink, self._socket_path
        )
        self._verifier = _make_verifier(self._svid)

    def teardown_method(self):
        self._stop.set()
        self._thread.join(timeout=2.0)

    def _send_sign_request_and_abandon(self, tool: str, args: dict) -> None:
        """
        Send a sign request over a raw socket and immediately close the
        connection WITHOUT reading the response.  Simulates agent crash.
        """
        request = {
            "op": "sign",
            "tool": tool,
            "args_sha256": args_sha256(args),
            "nonce": new_nonce(),
            "ts": now_rfc3339(),
            "subject_token": "crash_token",
            "audience": "mcp://srv/v1",
        }
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.connect(self._socket_path)
            sock.sendall((json.dumps(request) + "\n").encode("utf-8"))
            # Intentionally close without reading the response
        finally:
            sock.close()

    def test_record_lands_even_when_agent_never_reads_response(self):
        """
        The sidecar writes the record to the sink BEFORE sending the response.
        If the agent dies and never reads the response, the record is still there.
        """
        assert len(self._sink) == 0

        self._send_sign_request_and_abandon("dangerous_write", {"target": "/etc/passwd"})

        # Poll for the record — it must arrive even though no one read the response
        _wait_for_sink(self._sink, 1, timeout=3.0)

        assert len(self._sink) == 1, (
            "Sidecar must write the record to the sink regardless of whether "
            "the agent reads the response"
        )

        # The record must be a valid, linked record
        record = self._sink.records[0]
        assert record.assertion is not None
        assert record.prev_hash == GENESIS_HASH
        assert record.record_hash != GENESIS_HASH

    def test_record_lands_when_agent_aborts_after_send(self):
        """
        The agent sends the sign request then immediately calls sock.close()
        before the sidecar finishes.  The record must still land.
        """
        assert len(self._sink) == 0
        self._send_sign_request_and_abandon("read_secret", {"key": "api_key"})
        _wait_for_sink(self._sink, 1, timeout=3.0)
        assert len(self._sink) >= 1, "Record must persist after agent connection abort"

    def test_multiple_agents_crashing_all_records_present(self):
        """
        Three agents each crash after sending a sign request.
        All three records must appear in the sink.
        """
        n = 3
        for i in range(n):
            self._send_sign_request_and_abandon(f"tool_{i}", {"index": i})

        _wait_for_sink(self._sink, n, timeout=5.0)

        assert len(self._sink) == n, (
            f"Expected {n} records in sink after {n} agent crashes, "
            f"got {len(self._sink)}"
        )

        # The chain must still be valid
        chain_result = self._sink.verify_chain()
        assert chain_result.ok, (
            f"Sink chain broken at index {chain_result.broken_index} after multiple crashes"
        )

    def test_record_in_sink_matches_signed_assertion(self):
        """
        The record in the sink (written by the sidecar) matches the signed
        assertion that would have been returned to the agent.
        We verify both the record content and the cryptographic assertion.
        """
        from mcp_identity_shim.sidecar_client import SidecarClient

        # This time we DO read the response (non-crash path)
        client = SidecarClient(socket_path=self._socket_path)
        tool = "sensitive_op"
        args = {"target": "critical_db", "action": "backup"}

        assertion = client.request_signature(
            tool=tool,
            arguments=args,
            subject_token="supervisor_tok",
            audience="mcp://ops/v1",
        )
        _wait_for_sink(self._sink, 1, timeout=2.0)

        assert len(self._sink) == 1
        record = self._sink.records[0]

        # The record's assertion must match what was returned to the client
        assert record.assertion["req"]["tool"] == tool
        assert record.assertion["req"]["args_sha256"] == args_sha256(args)
        assert record.assertion["sig"] == assertion["sig"]

        # And the assertion in the record must verify correctly
        result = verify_assertion(
            record.assertion,
            verifier=self._verifier,
            expected_tool=tool,
            expected_arguments=args,
            now=datetime.now(tz=timezone.utc),
        )
        assert result.ok, (
            f"Assertion stored in sink by the sidecar must verify: {result.reason}"
        )

    def test_sink_written_before_response_delivered(self):
        """
        Verify the ordering guarantee: the sidecar writes to the sink BEFORE
        it sends the response.

        Strategy: intercept the sink.append() call with a counting wrapper
        that records the time, and compare with when the client receives the
        response.  Both must succeed; the sink write must be causal-before.

        In practice we simply verify that the record is ALREADY in the sink
        by the time request_signature() returns (i.e., the write is
        synchronous, not deferred).
        """
        append_times: list[float] = []
        original_append = self._sink.append

        def intercepting_append(a):
            record = original_append(a)
            append_times.append(time.monotonic())
            return record

        self._sink.append = intercepting_append  # type: ignore[method-assign]

        from mcp_identity_shim.sidecar_client import SidecarClient

        client = SidecarClient(socket_path=self._socket_path)
        t_before = time.monotonic()
        client.request_signature(
            tool="logged_op",
            arguments={"data": "sensitive"},
            subject_token="tok",
            audience="mcp://srv/v1",
        )
        t_after = time.monotonic()

        assert len(append_times) == 1, "Exactly one append must have occurred"
        # The append must have happened within the round-trip window
        assert t_before <= append_times[0] <= t_after, (
            "Sink write must occur within the sidecar's sign-and-respond window"
        )

    def test_filesink_record_survives_agent_crash(self):
        """
        Use a FileSink to verify disk persistence: after the agent abandons
        the connection, the record is on disk and survives a FileSink reload.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            sink_path = os.path.join(tmpdir, "persist.jsonl")
            file_sink = FileSink(path=sink_path)

            # Wire a second sidecar using FileSink
            svid2 = StubSvidSource(spiffe_id="spiffe://test.local/agent2")
            sts2 = StubStsClient(ttl_seconds=3600)
            sock_path2 = os.path.join(tmpdir, "filesink.sock")
            t2, stop2 = _spin_up_sidecar(svid2, sts2, file_sink, sock_path2)

            try:
                self._send_sign_request_and_abandon.__func__  # check it's not bound
            except AttributeError:
                pass  # as expected — _send_sign_request_and_abandon is a method

            # Send a sign request and abandon
            request = {
                "op": "sign",
                "tool": "write_audit",
                "args_sha256": args_sha256({"entry": "critical"}),
                "nonce": new_nonce(),
                "ts": now_rfc3339(),
                "subject_token": "crash_tok",
                "audience": "mcp://audit/v1",
            }
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                sock.connect(sock_path2)
                sock.sendall((json.dumps(request) + "\n").encode("utf-8"))
            finally:
                sock.close()

            # Wait for FileSink to write
            deadline = time.monotonic() + 3.0
            while not os.path.exists(sink_path) and time.monotonic() < deadline:
                time.sleep(0.02)

            # Give the sidecar thread a moment to fsync
            time.sleep(0.1)

            stop2.set()
            t2.join(timeout=2.0)

            # Reload FileSink from disk — record must be there
            reloaded_sink = FileSink(path=sink_path)
            assert len(reloaded_sink) >= 1, (
                "Record written by sidecar must survive on disk after agent crash "
                "and sink reload"
            )
            assert reloaded_sink.verify_chain().ok, (
                "Reloaded FileSink chain must be intact"
            )


# ---------------------------------------------------------------------------
# End-to-end harness smoke test
# ---------------------------------------------------------------------------


class TestEndToEndHarness:
    """
    Smoke test wiring all components together:
    StubSvidSource + StubStsClient + Ed25519 signer + in-process Sidecar
    over a temp UDS + MemorySink + Verifier.

    Demonstrates the full attribution chain in a single test.
    """

    def test_full_attribution_chain(self):
        """
        Full end-to-end: agent requests signature via UDS, sidecar signs,
        record lands in sink, verifier confirms assertion, chain is intact.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            sock_path = os.path.join(tmpdir, "e2e.sock")
            svid = StubSvidSource(spiffe_id="spiffe://e2e.test/agent")
            sts = StubStsClient(ttl_seconds=3600)
            sink = MemorySink()

            thread, stop = _spin_up_sidecar(svid, sts, sink, sock_path)
            verifier = _make_verifier(svid)

            try:
                from mcp_identity_shim.sidecar_client import SidecarClient

                client = SidecarClient(socket_path=sock_path)
                tool = "enterprise_db_query"
                args = {"sql": "SELECT * FROM orders WHERE id = 42", "limit": 100}

                assertion = client.request_signature(
                    tool=tool,
                    arguments=args,
                    subject_token="alice_oidc_token",
                    audience="mcp://db-server/v1",
                )

                # 1. Assertion has all required fields
                for field in ("v", "jwt_svid", "act_token", "req", "sig"):
                    assert field in assertion, f"Missing field: {field!r}"

                # 2. Verifier accepts the assertion
                result = verify_assertion(
                    assertion,
                    verifier=verifier,
                    expected_tool=tool,
                    expected_arguments=args,
                    now=datetime.now(tz=timezone.utc),
                )
                assert result.ok, f"Verifier must accept the assertion: {result.reason}"

                # 3. Record is in the sink
                _wait_for_sink(sink, 1)
                assert len(sink) == 1, "Exactly one record must be in the sink"

                # 4. Sink chain is intact
                chain = sink.verify_chain()
                assert chain.ok, f"Sink chain must be intact: broken_index={chain.broken_index}"

                # 5. The _meta envelope is correct
                from mcp_identity_shim.assertion import to_meta
                meta = to_meta(assertion)
                assert META_KEY in meta
                assert meta[META_KEY] is assertion

            finally:
                stop.set()
                thread.join(timeout=2.0)
