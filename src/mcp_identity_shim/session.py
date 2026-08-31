"""
Developer-facing session wrapper for mcp-identity-shim.

This module provides:

  ``UserContext``
      Dataclass carrying the end-user's OIDC access token and user ID.
      Exposes ``is_expired()`` to detect stale tokens before they cause a
      tool call to fail mid-flight.

  ``IdentityClientSession``
      Subclass of :class:`mcp.client.session.ClientSession` that overrides
      :meth:`call_tool` to transparently:

      1. Check ``user_context.is_expired()`` — raise
         :class:`~mcp_identity_shim.errors.MCPIdentityTokenExpiredException`
         BEFORE any network activity if the token is stale.
      2. Request a signed assertion from the sidecar via
         :class:`~mcp_identity_shim.sidecar_client.SidecarClient`.
      3. Inject the signed assertion into the request's ``_meta`` under
         :data:`~mcp_identity_shim.assertion.META_KEY` via the SDK's
         existing keyword-only ``meta=`` parameter (no monkeypatching).

Usage
-----

::

    from mcp_identity_shim import IdentityClientSession, UserContext

    async with client_session_context(...) as (r, w):
        session = IdentityClientSession(
            r, w,
            sidecar_socket="/var/run/mcp-sidecar/sign.sock",
            user_context=UserContext(
                oidc_access_token=user_jwt,
                user_id="alice@example.com",
            ),
        )
        async with session:
            await session.initialize()
            result = await session.call_tool("enterprise_db_query", {"sql": "..."})

Security note
-------------
Credentials (private keys, raw user tokens) never enter this module.
The sidecar holds all key material; this session only holds the user's
OIDC token for freshness checking and forwards it to the sidecar for
RFC 8693 token exchange.  The LLM/orchestration code is unchanged.
"""

from __future__ import annotations

import dataclasses
from datetime import datetime, timezone
from typing import Any

from mcp.client.session import ClientSession
from mcp.types import CallToolResult

from mcp_identity_shim.assertion import META_KEY, to_meta
from mcp_identity_shim.errors import MCPIdentityTokenExpiredException
from mcp_identity_shim.sidecar_client import SidecarClient


# ---------------------------------------------------------------------------
# UserContext
# ---------------------------------------------------------------------------


@dataclasses.dataclass
class UserContext:
    """
    Carries the end-user's identity for the current task.

    Parameters
    ----------
    oidc_access_token:
        The user's OIDC access/ID token.  This is passed to the sidecar for
        RFC 8693 token exchange and is checked for expiry before each tool
        call.  It is NEVER sent to the MCP server or put into LLM context.
    user_id:
        Human-readable identifier for the user (e.g. email, sub claim).
        Used for logging and audit purposes only.
    """

    oidc_access_token: str
    user_id: str

    def is_expired(self) -> bool:
        """
        Return True if the OIDC access token has expired.

        Uses the ``exp`` claim from the JWT payload (without signature
        verification — the sidecar does full validation).  Returns False
        if the token is not a parseable JWT (plain API keys, etc.).

        A grace window of 0 seconds is used: a token is considered expired
        the moment its ``exp`` is in the past.
        """
        try:
            import jwt as pyjwt
            # Decode WITHOUT verification — we only want the exp claim.
            decoded = pyjwt.decode(
                self.oidc_access_token,
                options={
                    "verify_signature": False,
                    "verify_exp": False,  # manual check below
                    "verify_aud": False,
                },
            )
            exp = decoded.get("exp")
            if exp is None:
                return False  # No exp claim → treat as non-expiring
            now_ts = datetime.now(tz=timezone.utc).timestamp()
            return now_ts >= exp
        except Exception:
            # Not a parseable JWT (API key, opaque token, etc.) → not expired
            return False


# ---------------------------------------------------------------------------
# IdentityClientSession
# ---------------------------------------------------------------------------


class IdentityClientSession(ClientSession):
    """
    MCP ``ClientSession`` subclass that injects signed identity assertions
    into every ``tools/call`` request.

    The LLM/orchestration layer creates and uses this exactly like a plain
    ``ClientSession`` — identity is appended transparently after the LLM
    generates the tool call, entirely outside the LLM's context window.

    Parameters
    ----------
    read_stream, write_stream:
        Passed through to ``ClientSession.__init__`` as-is.
    sidecar_socket:
        Filesystem path of the sidecar signing daemon's Unix domain socket.
    user_context:
        End-user identity (token + user_id).  Checked for expiry before
        each tool call.
    sidecar_timeout_seconds:
        Per-connection timeout for the sidecar socket (default 5 s).
    audience:
        Audience URI forwarded to the sidecar for JWT-SVID / act_token
        minting.  Defaults to ``"mcp://default/v1"``.
    **kwargs:
        Any remaining keyword arguments are forwarded to ``ClientSession``.
    """

    def __init__(
        self,
        read_stream: Any,
        write_stream: Any,
        *,
        sidecar_socket: str,
        user_context: UserContext,
        sidecar_timeout_seconds: float = 5.0,
        audience: str = "mcp://default/v1",
        # Pass-through kwargs to ClientSession
        read_timeout_seconds: Any = None,
        sampling_callback: Any = None,
        elicitation_callback: Any = None,
        list_roots_callback: Any = None,
        logging_callback: Any = None,
        message_handler: Any = None,
        client_info: Any = None,
        sampling_capabilities: Any = None,
        experimental_task_handlers: Any = None,
    ) -> None:
        super().__init__(
            read_stream,
            write_stream,
            read_timeout_seconds,
            sampling_callback,
            elicitation_callback,
            list_roots_callback,
            logging_callback,
            message_handler,
            client_info,
            sampling_capabilities=sampling_capabilities,
            experimental_task_handlers=experimental_task_handlers,
        )
        self._sidecar_client = SidecarClient(
            socket_path=sidecar_socket,
            timeout_seconds=sidecar_timeout_seconds,
        )
        self._user_context = user_context
        self._audience = audience
        # Hook point for testing: if set, used instead of super().call_tool
        self._call_tool_upstream: Any = None

    # ------------------------------------------------------------------
    # Overridden call_tool
    # ------------------------------------------------------------------

    async def call_tool(
        self,
        name: str,
        arguments: dict[str, Any] | None = None,
        read_timeout_seconds: Any = None,
        progress_callback: Any = None,
        *,
        meta: dict[str, Any] | None = None,
    ) -> CallToolResult:
        """
        Override of :meth:`ClientSession.call_tool`.

        Injects a cryptographically-signed attribution assertion into
        ``_meta`` before delegating to the parent's implementation.

        Raises
        ------
        MCPIdentityTokenExpiredException
            If the user's OIDC token has expired.  Raised BEFORE any
            sidecar or MCP server contact.
        MCPIdentityError
            If the sidecar cannot be reached or returns an error.
        """
        # Step 1: Check token freshness — raise immediately if stale
        if self._user_context.is_expired():
            raise MCPIdentityTokenExpiredException(
                f"User token for '{self._user_context.user_id}' has expired. "
                "Obtain a fresh OIDC token and retry."
            )

        # Step 2: Get a signed assertion from the sidecar
        assertion = self._request_signature(
            tool=name,
            arguments=arguments,
            subject_token=self._user_context.oidc_access_token,
            audience=self._audience,
        )

        # Step 3: Merge the assertion into _meta
        # to_meta returns {META_KEY: assertion_dict}
        identity_meta = to_meta(assertion)
        if meta is not None:
            merged_meta = {**meta, **identity_meta}
        else:
            merged_meta = identity_meta

        # Step 4: Delegate to parent (or test hook)
        if self._call_tool_upstream is not None:
            return await self._call_tool_upstream(
                name,
                arguments,
                read_timeout_seconds=read_timeout_seconds,
                progress_callback=progress_callback,
                meta=merged_meta,
            )
        return await super().call_tool(
            name,
            arguments,
            read_timeout_seconds,
            progress_callback,
            meta=merged_meta,
        )

    # ------------------------------------------------------------------
    # Internal helper — overridable for testing
    # ------------------------------------------------------------------

    def _request_signature(
        self,
        tool: str,
        arguments: dict[str, Any] | None,
        subject_token: str,
        audience: str,
    ) -> dict[str, Any]:
        """
        Request a signed assertion from the sidecar.

        This method is intentionally kept as a plain (non-async) wrapper
        around the synchronous :class:`SidecarClient` call so that tests
        can override it without needing async machinery.
        """
        return self._sidecar_client.request_signature(
            tool=tool,
            arguments=arguments,
            subject_token=subject_token,
            audience=audience,
        )
