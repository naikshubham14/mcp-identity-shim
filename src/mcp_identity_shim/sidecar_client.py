"""
Thin client for the mcp-identity-shim sidecar signing daemon.

The agent process uses ``SidecarClient`` to request a per-call signed
assertion from the out-of-process sidecar.  The client:

  - Holds NO signing keys.
  - Computes ``args_sha256``, ``nonce``, and ``ts`` locally using the
    shared assertion helpers (these are pure functions that need no secrets).
  - Sends a single ``sign`` request over a Unix domain socket.
  - Returns the signed assertion dict as-is.

The session agent (``session.py``) depends on this interface; keep the public
API stable.

Public API
----------
``SidecarClient(socket_path: str)``
    Construct a client pointing at the given UDS path.

``SidecarClient.request_signature(tool, arguments, subject_token, audience) -> dict``
    Request a signed assertion.  Raises ``MCPIdentityError`` on failure.

``SidecarClient._build_request(tool, arguments, subject_token, audience) -> dict``
    Build the request dict without sending it.  Exposed for unit testing.
"""

from __future__ import annotations

import json
import socket
from typing import Any

from mcp_identity_shim.assertion import (
    args_sha256,
    new_nonce,
    now_rfc3339,
)
from mcp_identity_shim.errors import MCPIdentityError, MCPIdentitySignatureError


class SidecarClient:
    """
    Thin agent-side client for the sidecar signing daemon.

    This object holds NO cryptographic key material.  It computes only
    public information (args hash, nonce, timestamp) and delegates all
    signing to the sidecar process over a Unix domain socket.

    Parameters
    ----------
    socket_path:
        Filesystem path of the sidecar's Unix domain socket.
    timeout_seconds:
        Per-connection timeout in seconds.  Default 5 s.
    """

    def __init__(self, socket_path: str, timeout_seconds: float = 5.0) -> None:
        self._socket_path = socket_path
        self._timeout_seconds = timeout_seconds
        # No key material stored — intentional.

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def request_signature(
        self,
        tool: str,
        arguments: dict[str, Any] | None,
        subject_token: str = "",
        audience: str = "mcp://default/v1",
    ) -> dict[str, Any]:
        """
        Request a signed assertion from the sidecar.

        Computes ``args_sha256``, ``nonce``, and ``ts`` locally using the
        canonical assertion helpers, sends a ``sign`` request to the sidecar
        over the Unix domain socket, and returns the signed assertion dict.

        Parameters
        ----------
        tool:
            MCP tool name (e.g. ``"enterprise_db_query"``).
        arguments:
            Raw tool arguments dict.  Will be hashed; NOT sent to the sidecar.
        subject_token:
            The end-user's identity token (e.g. OIDC ID token).
            Sent to the sidecar for RFC 8693 token exchange / caching.
        audience:
            Intended audience URI for the assertion (e.g. ``"mcp://server/v1"``).

        Returns
        -------
        dict
            The signed assertion dict (shape: v, jwt_svid, act_token, req, sig).
            Contains NO private key material.

        Raises
        ------
        MCPIdentitySignatureError
            If the sidecar returns an error response.
        MCPIdentityError
            On connection or protocol errors.
        """
        request = self._build_request(
            tool=tool,
            arguments=arguments,
            subject_token=subject_token,
            audience=audience,
        )
        response = self._send(request)

        if not response.get("ok"):
            error_msg = response.get("error", "unknown sidecar error")
            raise MCPIdentitySignatureError(f"Sidecar returned error: {error_msg}")

        assertion = response.get("assertion")
        if not isinstance(assertion, dict):
            raise MCPIdentityError("Sidecar response missing 'assertion' dict")

        return assertion

    def _build_request(
        self,
        tool: str,
        arguments: dict[str, Any] | None,
        subject_token: str = "",
        audience: str = "mcp://default/v1",
    ) -> dict[str, Any]:
        """
        Build the sign-request payload without sending it.

        Exposed for unit tests to verify request construction without
        needing a live sidecar.
        """
        return {
            "op": "sign",
            "tool": tool,
            "args_sha256": args_sha256(arguments),
            "nonce": new_nonce(),
            "ts": now_rfc3339(),
            "subject_token": subject_token,
            "audience": audience,
        }

    # ------------------------------------------------------------------
    # Internal transport
    # ------------------------------------------------------------------

    def _send(self, request: dict[str, Any]) -> dict[str, Any]:
        """
        Send a JSON request to the sidecar and return the parsed response.

        Opens a fresh connection for each call (simple and correct; the
        sidecar handles each connection in its own thread).

        Raises
        ------
        MCPIdentityError
            On connection failures, timeouts, or JSON parse errors.
        """
        try:
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            sock.settimeout(self._timeout_seconds)
            try:
                sock.connect(self._socket_path)
                payload = (json.dumps(request) + "\n").encode("utf-8")
                sock.sendall(payload)

                # Read the response (newline-delimited JSON)
                buf = b""
                while b"\n" not in buf:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    buf += chunk

                line = buf.split(b"\n", 1)[0].strip()
                if not line:
                    raise MCPIdentityError("Sidecar returned empty response")

                return json.loads(line)

            finally:
                sock.close()

        except MCPIdentityError:
            raise
        except json.JSONDecodeError as exc:
            raise MCPIdentityError(f"Sidecar returned invalid JSON: {exc}") from exc
        except OSError as exc:
            raise MCPIdentityError(
                f"Cannot connect to sidecar at {self._socket_path!r}: {exc}"
            ) from exc
        except Exception as exc:
            raise MCPIdentityError(f"Unexpected sidecar client error: {exc}") from exc
