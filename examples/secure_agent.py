"""
secure_agent.py — illustrative end-to-end example for mcp-identity-shim.

This script mirrors the PRD §9 blueprint.  It does NOT require a live MCP
server or a real SPIRE installation: all heavy-lifting components are
replaced with in-process stubs that produce real cryptographic artifacts.

Run with:
    # From the project root (preferred — pytest sets PYTHONPATH=src):
    .venv/bin/python -m pytest examples/secure_agent.py  # not a test, but path is set

    # Or directly with PYTHONPATH:
    PYTHONPATH=src .venv/bin/python examples/secure_agent.py

What happens:
  1. A stub SVID source mints a fresh JWT-SVID (Ed25519-signed, SPIFFE-shaped).
  2. A stub STS client runs an RFC 8693 token exchange to produce an act_token
     that represents "agent acting on behalf of Alice".
  3. The sidecar signing daemon starts on a temporary UDS socket.
  4. An IdentityClientSession is constructed with the user's context.
  5. Two simulated tool calls are made; for each one:
       • The session checks the user token is fresh.
       • The sidecar builds and signs the per-call assertion (real Ed25519 sig).
       • The signed assertion is injected into _meta under META_KEY.
       • A reference verifier confirms the assertion is cryptographically valid.
       • The attribution sink shows the tamper-evident hash-chained log.
  6. We demonstrate tamper-resistance: changing the arguments after signing
     causes the verifier to reject the assertion.
"""

from __future__ import annotations

import os
import tempfile
import threading
import time
from datetime import datetime, timezone
from typing import Any
from unittest.mock import MagicMock

from mcp.types import CallToolResult

from mcp_identity_shim import (
    META_KEY,
    IdentityClientSession,
    MCPIdentityTokenExpiredException,
    UserContext,
    args_sha256,
)
from mcp_identity_shim.sidecar import Sidecar
from mcp_identity_shim.signing import Ed25519Signer
from mcp_identity_shim.sink import MemorySink
from mcp_identity_shim.spiffe import StubSvidSource
from mcp_identity_shim.tokenexchange import StubStsClient
from mcp_identity_shim.verifier import Verifier, verify_assertion


# ---------------------------------------------------------------------------
# Pretty-printer helper
# ---------------------------------------------------------------------------


def banner(title: str) -> None:
    print(f"\n{'='*60}")
    print(f"  {title}")
    print('='*60)


def ok(msg: str) -> None:
    print(f"  [PASS] {msg}")


def fail(msg: str) -> None:
    print(f"  [FAIL] {msg}")


# ---------------------------------------------------------------------------
# Fake upstream (replaces the real MCP server round-trip)
# ---------------------------------------------------------------------------


class FakeUpstream:
    """
    Pretends to be the MCP server.  Records every (tool_name, meta) pair
    it receives so we can assert on them.
    """

    def __init__(self) -> None:
        self.calls: list[dict] = []

    async def __call__(
        self,
        name: str,
        arguments: Any = None,
        read_timeout_seconds: Any = None,
        progress_callback: Any = None,
        *,
        meta: dict | None = None,
    ) -> CallToolResult:
        self.calls.append({"name": name, "arguments": arguments, "meta": meta})
        return CallToolResult(content=[])


# ---------------------------------------------------------------------------
# Session builder
# ---------------------------------------------------------------------------


def make_session(
    socket_path: str,
    user_token: str,
    user_id: str,
    upstream: FakeUpstream,
) -> IdentityClientSession:
    """Build an IdentityClientSession wired to the fake upstream."""
    user_context = UserContext(oidc_access_token=user_token, user_id=user_id)
    session = IdentityClientSession(
        MagicMock(),  # read_stream (unused — we intercept call_tool)
        MagicMock(),  # write_stream (unused)
        sidecar_socket=socket_path,
        user_context=user_context,
    )
    session._call_tool_upstream = upstream
    return session


# ---------------------------------------------------------------------------
# Main demo
# ---------------------------------------------------------------------------


async def run_demo() -> None:
    banner("Setup: SPIFFE stubs + sidecar")

    # 1. SVID source (would be a real SPIRE Workload API in production)
    svid_source = StubSvidSource(
        spiffe_id="spiffe://example.com/agents/analyst-bot",
        ttl_seconds=300,
    )
    print(f"  SPIFFE ID: {svid_source.spiffe_id()}")

    # 2. STS client (would be a real RFC 8693 STS endpoint in production)
    sts_client = StubStsClient(ttl_seconds=3600)
    user_token = sts_client.exchange(
        subject_token="user-oidc-token-alice",
        actor_svid=svid_source.spiffe_id(),
        audience="mcp://example.com/db-service/v1",
        user_sub="alice@example.com",
    )
    print(f"  act_token minted (first 60 chars): {user_token[:60]}...")

    # 3. Attribution sink
    sink = MemorySink()

    # 4. Start sidecar on a temp socket
    with tempfile.TemporaryDirectory() as tmpdir:
        socket_path = os.path.join(tmpdir, "sign.sock")

        sidecar = Sidecar(
            socket_path=socket_path,
            svid_source=svid_source,
            sts_client=sts_client,
            sink=sink,
        )
        stop_event = threading.Event()
        t = threading.Thread(
            target=sidecar.serve,
            kwargs={"stop_event": stop_event},
            daemon=True,
        )
        t.start()
        time.sleep(0.05)  # let the sidecar bind
        print(f"  Sidecar listening on {socket_path}")

        # Build verifier from the sidecar's public key
        signer_for_kid = Ed25519Signer(svid_source.get_x509_signing_key())
        verifier = Verifier.from_public_key_pem(
            signer_for_kid.kid,
            svid_source.public_key_pem(),
        )

        # ---------------------------------------------------------------
        banner("Demo 1: Normal tool call with identity injection")
        # ---------------------------------------------------------------

        upstream1 = FakeUpstream()
        session1 = make_session(socket_path, user_token, "alice@example.com", upstream1)

        arguments1 = {"sql": "SELECT * FROM orders WHERE user_id = ?", "params": ["alice"]}
        await session1.call_tool("enterprise_db_query", arguments1)

        assert len(upstream1.calls) == 1
        meta = upstream1.calls[0]["meta"]
        assertion = meta[META_KEY]

        result = verify_assertion(
            assertion,
            verifier=verifier,
            expected_tool="enterprise_db_query",
            expected_arguments=arguments1,
            now=datetime.now(tz=timezone.utc),
        )

        if result.ok:
            ok("Assertion injected and cryptographically verified")
            ok(f"  req.tool      = {assertion['req']['tool']}")
            ok(f"  args_sha256   = {assertion['req']['args_sha256'][:16]}...")
            ok(f"  nonce         = {assertion['req']['nonce']}")
            ok(f"  sig (first 20) = {assertion['sig'][:20]}...")
        else:
            fail(f"Verification failed: {result.reason}")

        # ---------------------------------------------------------------
        banner("Demo 2: Tamper resistance — altered arguments")
        # ---------------------------------------------------------------

        # Use the assertion from demo 1 but swap in different arguments
        tampered_arguments = {"sql": "DROP TABLE orders; --", "params": []}
        tamper_result = verify_assertion(
            assertion,
            verifier=verifier,
            expected_tool="enterprise_db_query",
            expected_arguments=tampered_arguments,
            now=datetime.now(tz=timezone.utc),
        )
        if not tamper_result.ok:
            ok(f"Tampered args correctly rejected: {tamper_result.reason}")
        else:
            fail("BUG: tampered args were not rejected")

        # ---------------------------------------------------------------
        banner("Demo 3: Credentials never in LLM context")
        # ---------------------------------------------------------------

        # The session.call_tool call_tool_upstream only gets (name, arguments,
        # meta).  The sidecar socket path, signing key, and user token are
        # never passed into the meta dict — they're used only to build it.
        meta_keys = set(meta.keys())
        if "oidc_access_token" not in str(meta) and "private_key" not in str(meta):
            ok("No raw credentials appear in the meta dict sent to the server")
        else:
            fail("Credentials leaked into the meta dict")

        # ---------------------------------------------------------------
        banner("Demo 4: Expired user token raises before any call")
        # ---------------------------------------------------------------

        import jwt
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from datetime import timedelta

        priv = Ed25519PrivateKey.generate()
        past = datetime.now(tz=timezone.utc) - timedelta(seconds=30)
        expired_payload = {
            "sub": "bob@example.com",
            "exp": int(past.timestamp()),
            "iat": int((past - timedelta(seconds=60)).timestamp()),
            "aud": "mcp://example.com/db-service/v1",
        }
        expired_token = jwt.encode(expired_payload, priv, algorithm="EdDSA")

        upstream_expired = FakeUpstream()
        session_expired = make_session(
            socket_path, expired_token, "bob@example.com", upstream_expired
        )

        try:
            await session_expired.call_tool("enterprise_db_query", {"sql": "..."})
            fail("Expected MCPIdentityTokenExpiredException — none raised")
        except MCPIdentityTokenExpiredException as exc:
            ok(f"Correctly raised MCPIdentityTokenExpiredException: {exc}")
            # Crucially, nothing was sent to the upstream
            if len(upstream_expired.calls) == 0:
                ok("Upstream received zero calls (token check is pre-flight)")
            else:
                fail("BUG: upstream received calls despite expired token")

        # ---------------------------------------------------------------
        banner("Demo 5: Tamper-evident attribution sink")
        # ---------------------------------------------------------------

        # A second tool call lands in the sink
        upstream2 = FakeUpstream()
        session2 = make_session(socket_path, user_token, "alice@example.com", upstream2)
        await session2.call_tool("send_email", {"to": "mgr@example.com", "subject": "Report"})

        from mcp_identity_shim.sink import ChainVerificationResult

        chain_result = sink.verify_chain()
        if chain_result.ok:
            ok(f"Hash chain intact — {len(sink)} records, chain verified")
        else:
            fail(f"Chain broken at index {chain_result.broken_index}")

        # Stop sidecar
        stop_event.set()

    banner("All demos complete")


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


if __name__ == "__main__":
    import asyncio

    asyncio.run(run_demo())
