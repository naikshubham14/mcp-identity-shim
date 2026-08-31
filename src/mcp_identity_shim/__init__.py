"""
mcp-identity-shim — tamper-evident attribution layer for MCP tool calls.

Public surface exported from the top-level package.
"""

from __future__ import annotations

__version__ = "0.1.0a1"

# Errors
from mcp_identity_shim.errors import (
    MCPIdentityError,
    MCPIdentityTokenExpiredException,
    MCPIdentitySignatureError,
    MCPIdentityVerificationError,
)

# Assertion primitives
from mcp_identity_shim.assertion import (
    META_KEY,
    VERSION,
    canonical_bytes,
    args_sha256,
    new_nonce,
    now_rfc3339,
    parse_ts,
    is_fresh,
    build_req,
    build_unsigned_assertion,
    signing_payload,
    to_meta,
)

# Developer-facing session wrapper (the primary DX entry point)
from mcp_identity_shim.session import IdentityClientSession, UserContext

__all__ = [
    "__version__",
    # errors
    "MCPIdentityError",
    "MCPIdentityTokenExpiredException",
    "MCPIdentitySignatureError",
    "MCPIdentityVerificationError",
    # assertion
    "META_KEY",
    "VERSION",
    "canonical_bytes",
    "args_sha256",
    "new_nonce",
    "now_rfc3339",
    "parse_ts",
    "is_fresh",
    "build_req",
    "build_unsigned_assertion",
    "signing_payload",
    "to_meta",
    # session (primary DX)
    "IdentityClientSession",
    "UserContext",
]
