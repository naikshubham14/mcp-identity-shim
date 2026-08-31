"""
Out-of-process signing daemon for mcp-identity-shim.

The Sidecar is the SPIFFE workload.  It owns:
  - The SvidSource (holds the X.509 signing key — never sent to the agent).
  - The TokenExchangeClient (mints act_tokens per task via RFC 8693).
  - The AttributionSink (independently logs every signing request).

Wire protocol
-------------
Newline-delimited JSON over a Unix domain socket (SOCK_STREAM).

Request shape::

    {"op": "sign",
     "tool": "<tool name>",
     "args_sha256": "<hex>",
     "nonce": "<uuid4>",
     "ts": "<rfc3339>",
     "subject_token": "<user JWT>",   # optional — defaults to ""
     "audience": "<URI>"}             # optional — defaults to ""

Response shape (success)::

    {"ok": true, "assertion": { <signed assertion dict> }}

Response shape (error)::

    {"ok": false, "error": "<human-readable reason>"}

Peer-credential abstraction
----------------------------
On Linux, SO_PEERCRED is used to read the connecting UID.
On macOS (darwin), LOCAL_PEERCRED is available on the *connected* socket
but is unreliable in all cases; we degrade gracefully to None.
The allow/deny decision (``allow_peer``) is a **pure function** that can be
tested cross-platform.

act_token caching
-----------------
act_tokens are expensive (STS round-trip ~1–10 ms) and are minted per-task.
We cache them keyed by (subject_token, audience).  Per-call freshness comes
from the sidecar signature over req.nonce + req.ts, not from re-exchange.

Security contract
-----------------
  - The agent process NEVER receives the private signing key.
  - The sink is written BEFORE returning the response; the agent cannot
    suppress the record.
  - Signing key is held only in memory, never serialised to the response.
"""

from __future__ import annotations

import json
import logging
import os
import platform
import socket
import struct
import threading
from typing import Any

from mcp_identity_shim.assertion import (
    build_req,
    build_unsigned_assertion,
)
from mcp_identity_shim.errors import MCPIdentityError
from mcp_identity_shim.signing import Ed25519Signer, sign_assertion
from mcp_identity_shim.sink import AttributionSink
from mcp_identity_shim.spiffe import SvidSource
from mcp_identity_shim.tokenexchange import TokenExchangeClient

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Peer-credential abstraction
# ---------------------------------------------------------------------------


def peer_credentials(conn: socket.socket) -> int | None:
    """
    Attempt to read the UID of the connecting peer from *conn*.

    Returns
    -------
    int | None
        The peer's UID, or ``None`` if peer credentials are unavailable
        on this platform / connection type.

    Platform notes
    --------------
    - **Linux**: Uses ``SO_PEERCRED`` (``struct ucred``; pid, uid, gid).
    - **macOS (darwin)**: Uses ``LOCAL_PEERCRED`` with ``struct xucred``.
      This is best-effort; if it fails for any reason we return ``None``
      (degrade gracefully).
    - **Other**: Return ``None`` (no known mechanism).

    This function NEVER raises; callers treat ``None`` as "credentials
    unavailable" and apply the ``allow_peer(peer_uid=None, ...)`` policy.
    """
    system = platform.system()
    try:
        if system == "Linux":
            # struct ucred: pid (int32), uid (uint32), gid (uint32) — 12 bytes
            SO_PEERCRED = 17  # <linux/socket.h>
            cred = conn.getsockopt(socket.SOL_SOCKET, SO_PEERCRED, 12)
            _pid, uid, _gid = struct.unpack("3I", cred)
            return uid
        elif system == "Darwin":
            # LOCAL_PEERCRED (0x001) on SOL_LOCAL (0) returns struct xucred
            # struct xucred: cr_version (uint32), cr_uid (uid_t/uint32),
            #                cr_ngroups (short), cr_groups (16 x gid_t)  → 76 bytes
            SOL_LOCAL = 0
            LOCAL_PEERCRED = 0x001
            xucred_size = 76
            try:
                raw = conn.getsockopt(SOL_LOCAL, LOCAL_PEERCRED, xucred_size)
                if len(raw) >= 8:
                    _version, uid = struct.unpack_from("II", raw, 0)
                    return uid
            except OSError:
                pass
            return None
        else:
            return None
    except Exception:
        return None


def allow_peer(peer_uid: int | None, own_uid: int) -> bool:
    """
    Pure-function allow/deny decision for an incoming connection.

    Parameters
    ----------
    peer_uid:
        UID of the connecting peer, or ``None`` if unavailable (degrade gracefully).
    own_uid:
        UID of the sidecar process (i.e. ``os.getuid()``).

    Returns
    -------
    bool
        True  → accept the connection.
        False → reject the connection.

    Policy (adjustable in production)
    ----------------------------------
    - ``None`` → credentials unavailable (macOS degraded) → **allow** (best-effort;
      OS-level socket permissions are the outer boundary in dev).
    - peer_uid == 0 → root → **allow** (privileged service/orchestrator).
    - peer_uid == own_uid → same UID → **allow** (the agent process we launched).
    - otherwise → **deny**.
    """
    if peer_uid is None:
        # Platform doesn't support peer credentials; degrade gracefully.
        return True
    if peer_uid == 0:
        # Root is always allowed (orchestrator, systemd, etc.)
        return True
    return peer_uid == own_uid


# ---------------------------------------------------------------------------
# Sidecar
# ---------------------------------------------------------------------------


class Sidecar:
    """
    Out-of-process signing daemon.

    Parameters
    ----------
    socket_path:
        Filesystem path for the Unix domain socket.
    svid_source:
        SPIFFE SVID source (holds the signing key; NEVER sent to the agent).
    sts_client:
        RFC 8693 token-exchange client for minting act_tokens.
    sink:
        Attribution sink; records are written before returning the response.
    own_uid:
        The UID to compare peer credentials against.  Defaults to
        ``os.getuid()`` (the current process UID).
    """

    def __init__(
        self,
        socket_path: str,
        svid_source: SvidSource,
        sts_client: TokenExchangeClient,
        sink: AttributionSink,
        own_uid: int | None = None,
    ) -> None:
        self._socket_path = socket_path
        self._svid_source = svid_source
        self._sts_client = sts_client
        self._sink = sink
        self._own_uid = own_uid if own_uid is not None else os.getuid()

        # Build the signer once from the SVID source's signing key.
        # The signer (and its private key) live ONLY here; never sent out.
        self._signer = Ed25519Signer(svid_source.get_x509_signing_key())

        # act_token cache: keyed by (subject_token, audience) → act_token str
        self._act_token_cache: dict[tuple[str, str], str] = {}
        self._cache_lock = threading.Lock()

    # ------------------------------------------------------------------
    # act_token caching
    # ------------------------------------------------------------------

    def _get_or_mint_act_token(self, subject_token: str, audience: str) -> str:
        """
        Return a cached act_token for (subject_token, audience), minting one
        via the STS client if not yet cached.

        Per the design: act_tokens are minted per-task and reused across
        multiple tool calls.  Per-call freshness comes from the sidecar
        signature (req.nonce + req.ts), not re-exchange.
        """
        key = (subject_token, audience)
        with self._cache_lock:
            if key in self._act_token_cache:
                return self._act_token_cache[key]

        # Mint outside the lock to avoid blocking other threads unnecessarily.
        actor_svid = self._svid_source.spiffe_id()
        # user_sub: in a real system this would come from validating subject_token.
        # For alpha: use the subject_token itself as user_sub if it's a plain
        # identifier, or default to "user:unknown" to keep the act_token valid.
        user_sub = subject_token if subject_token else "user:unknown"
        act_token = self._sts_client.exchange(
            subject_token=subject_token,
            actor_svid=actor_svid,
            audience=audience,
            user_sub=user_sub,
        )

        with self._cache_lock:
            # Double-checked locking: another thread may have minted one.
            if key not in self._act_token_cache:
                self._act_token_cache[key] = act_token
            return self._act_token_cache[key]

    # ------------------------------------------------------------------
    # Request handling
    # ------------------------------------------------------------------

    def _handle_sign(self, request: dict[str, Any]) -> dict[str, Any]:
        """
        Handle a ``sign`` operation request.

        Builds the unsigned assertion, signs it, appends to the sink,
        and returns the signed assertion (no private key material).
        """
        try:
            tool: str = request["tool"]
            args_sha256_val: str = request["args_sha256"]
            nonce: str = request["nonce"]
            ts: str = request["ts"]
        except KeyError as exc:
            return {"ok": False, "error": f"missing required field: {exc}"}

        subject_token: str = request.get("subject_token", "")
        audience: str = request.get("audience", "mcp://default/v1")

        try:
            # 1. Get (or mint) the JWT-SVID
            jwt_svid = self._svid_source.get_jwt_svid(audience)

            # 2. Get (or mint) the act_token (cached per task)
            act_token = self._get_or_mint_act_token(subject_token, audience)

            # 3. Build the req block using the provided fields
            req = {
                "tool": tool,
                "args_sha256": args_sha256_val,
                "nonce": nonce,
                "ts": ts,
            }

            # 4. Build the unsigned assertion
            unsigned = build_unsigned_assertion(
                jwt_svid=jwt_svid,
                act_token=act_token,
                req=req,
            )

            # 5. Sign it (private key never leaves the sidecar)
            signed = sign_assertion(unsigned, self._signer)

            # 6. Write to the sink BEFORE returning
            self._sink.append(signed)

            return {"ok": True, "assertion": signed}

        except MCPIdentityError as exc:
            logger.error("MCPIdentityError during sign: %s", exc)
            return {"ok": False, "error": str(exc)}
        except Exception as exc:
            logger.exception("Unexpected error during sign")
            return {"ok": False, "error": f"internal error: {exc}"}

    def _handle_request(self, request: dict[str, Any]) -> dict[str, Any]:
        """
        Dispatch a parsed request dict to the appropriate handler.

        Currently the only supported op is ``"sign"``.
        """
        op = request.get("op")
        if op == "sign":
            return self._handle_sign(request)
        else:
            return {"ok": False, "error": f"unknown op: {op!r}"}

    # ------------------------------------------------------------------
    # Connection handler
    # ------------------------------------------------------------------

    def _handle_connection(self, conn: socket.socket) -> None:
        """
        Handle a single client connection.

        Reads one newline-delimited JSON request, dispatches it, writes
        the JSON response, and closes the connection.
        """
        try:
            # Peer-credential check
            peer_uid = peer_credentials(conn)
            if not allow_peer(peer_uid=peer_uid, own_uid=self._own_uid):
                logger.warning("Rejected connection from uid=%s", peer_uid)
                err = json.dumps({"ok": False, "error": "peer credentials rejected"})
                conn.sendall((err + "\n").encode("utf-8"))
                return

            # Read the request (newline-delimited JSON)
            buf = b""
            while b"\n" not in buf:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                buf += chunk

            if not buf.strip():
                return

            line = buf.split(b"\n", 1)[0].strip()
            try:
                request = json.loads(line)
            except json.JSONDecodeError as exc:
                err = json.dumps({"ok": False, "error": f"invalid JSON: {exc}"})
                conn.sendall((err + "\n").encode("utf-8"))
                return

            response = self._handle_request(request)
            conn.sendall((json.dumps(response) + "\n").encode("utf-8"))

        except Exception:
            logger.exception("Error handling connection")
        finally:
            try:
                conn.close()
            except Exception:
                pass

    # ------------------------------------------------------------------
    # Server loop
    # ------------------------------------------------------------------

    def serve(
        self,
        max_connections: int = 100,
        stop_event: threading.Event | None = None,
    ) -> None:
        """
        Start the server loop.

        Binds to ``self._socket_path``, accepts connections, and dispatches
        each one to ``_handle_connection`` in a new daemon thread.

        Parameters
        ----------
        max_connections:
            Maximum number of queued connections (listen backlog).
        stop_event:
            A ``threading.Event`` that, when set, causes the server loop
            to exit gracefully.  The server socket has a short timeout
            (0.2 s) so it wakes up frequently to check the event.
        """
        # Remove stale socket file if present
        try:
            os.unlink(self._socket_path)
        except FileNotFoundError:
            pass

        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            server.bind(self._socket_path)
            server.listen(max_connections)
            server.settimeout(0.2)  # Wake up periodically to check stop_event

            logger.info("Sidecar listening on %s", self._socket_path)

            while True:
                if stop_event is not None and stop_event.is_set():
                    break
                try:
                    conn, _ = server.accept()
                except socket.timeout:
                    continue
                except OSError:
                    # Socket was closed externally
                    break

                t = threading.Thread(
                    target=self._handle_connection,
                    args=(conn,),
                    daemon=True,
                )
                t.start()

        finally:
            server.close()
            try:
                os.unlink(self._socket_path)
            except FileNotFoundError:
                pass
            logger.info("Sidecar stopped")
