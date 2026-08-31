"""
Exception hierarchy for mcp-identity-shim.

All custom exceptions derive from MCPIdentityError so callers can catch
the whole family with a single except clause when desired.
"""

from __future__ import annotations


class MCPIdentityError(Exception):
    """Base class for all mcp-identity-shim errors."""


class MCPIdentityTokenExpiredException(MCPIdentityError):
    """
    Raised when a delegated-user (act_token) expires mid-loop.

    The agent runtime should catch this, re-run the RFC 8693 token-exchange
    to obtain a fresh act_token, then retry the pending tool call.
    """


class MCPIdentitySignatureError(MCPIdentityError):
    """
    Raised when a signature operation fails (e.g. key not available,
    serialisation error before signing, or invalid key material).
    """


class MCPIdentityVerificationError(MCPIdentityError):
    """
    Raised when verification of an assertion fails.

    This covers: bad signature, JWT-SVID validation failure, args_sha256
    mismatch, replay/freshness window violation, or missing required fields.
    """
