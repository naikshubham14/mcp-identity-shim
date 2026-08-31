"""
Shared assertion primitives for mcp-identity-shim.

This module is PURE stdlib (json, hashlib, uuid, datetime).
No cryptography import — signing lives in signing.py.

All public helpers are importable in isolation; downstream modules
(signing, verifier, session, sidecar) bind directly to these symbols.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone
from typing import Any


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

META_KEY: str = "dev.mcpshim/identity"
"""Reverse-DNS _meta key; never use mcp/* or modelcontextprotocol/* prefixes."""

VERSION: str = "1"
"""Assertion schema version (v field)."""


# ---------------------------------------------------------------------------
# Canonical serialisation
# ---------------------------------------------------------------------------

def canonical_bytes(obj: Any) -> bytes:
    """
    Deterministic JSON encoding used for hashing and signing.

    Rules (pinned contract — never change):
      • sort_keys=True
      • separators=(",", ":")   (no whitespace)
      • ensure_ascii=False
      • UTF-8 encoded bytes
    """
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


# ---------------------------------------------------------------------------
# args_sha256
# ---------------------------------------------------------------------------

def args_sha256(arguments: dict[str, Any] | None) -> str:
    """
    Compute the SHA-256 hex digest of the canonical encoding of *arguments*.

    Passing None or {} both hash the canonical empty-object bytes ``{}``.
    Returns a lowercase hex string.
    """
    payload = arguments if arguments is not None else {}
    return hashlib.sha256(canonical_bytes(payload)).hexdigest()


# ---------------------------------------------------------------------------
# Nonce / timestamp helpers
# ---------------------------------------------------------------------------

def new_nonce() -> str:
    """Return a random UUID4 string (hyphenated, lower-case)."""
    return str(uuid.uuid4())


def now_rfc3339(dt: datetime | None = None) -> str:
    """
    Return an RFC 3339 UTC timestamp string ending with 'Z'.

    Parameters
    ----------
    dt:
        Optional datetime to format.  Must be timezone-aware (UTC) if
        supplied.  If None the current wall-clock UTC time is used.
        Pass an explicit datetime in tests to avoid coupling to the clock.

    Returns
    -------
    str
        Example: ``"2025-06-20T14:30:00.123456Z"``
    """
    if dt is None:
        dt = datetime.now(tz=timezone.utc)
    # Normalise any +00:00 suffix to 'Z' for consistency
    ts = dt.astimezone(timezone.utc).isoformat()
    if ts.endswith("+00:00"):
        ts = ts[:-6] + "Z"
    return ts


def parse_ts(ts: str) -> datetime:
    """
    Parse an RFC 3339 timestamp string into a timezone-aware datetime (UTC).

    Accepts 'Z' or '+00:00' suffix.
    """
    # Normalise the 'Z' suffix so fromisoformat can parse it (Python 3.11+
    # supports 'Z' directly, but we keep a belt-and-suspenders replacement
    # for clarity).
    normalised = ts.replace("Z", "+00:00")
    return datetime.fromisoformat(normalised)


def is_fresh(
    ts: str,
    now: datetime,
    skew_seconds: int = 120,
    max_age_seconds: int = 900,
) -> bool:
    """
    Return True if *ts* falls within the acceptable freshness window.

    A timestamp is fresh when:
      • It is not more than *max_age_seconds* in the past (replay prevention).
      • It is not more than *skew_seconds* in the future (clock-skew tolerance).

    Parameters
    ----------
    ts:
        RFC 3339 timestamp string from the assertion's ``req.ts`` field.
    now:
        The reference "current" time (timezone-aware UTC).  Pass an explicit
        value in tests; the verifier should pass its own clock.
    skew_seconds:
        How far in the future (seconds) the ts may be before we reject it.
        Default 120 s.
    max_age_seconds:
        How far in the past (seconds) the ts may be before we reject it.
        Default 900 s (15 min).
    """
    claimed = parse_ts(ts)
    delta = (now - claimed).total_seconds()
    # delta > 0 means the claim is in the past
    # delta < 0 means the claim is in the future
    return -skew_seconds <= delta <= max_age_seconds


# ---------------------------------------------------------------------------
# Assertion builders
# ---------------------------------------------------------------------------

def build_req(
    tool: str,
    arguments: dict[str, Any] | None,
    nonce: str | None = None,
    ts: str | None = None,
) -> dict[str, Any]:
    """
    Build the ``req`` block of an assertion.

    Parameters
    ----------
    tool:       MCP tool name (e.g. ``"enterprise_db_query"``).
    arguments:  Raw tool arguments dict (will be hashed; not stored).
    nonce:      Optional explicit nonce; defaults to a fresh uuid4.
    ts:         Optional explicit RFC 3339 timestamp; defaults to now.
    """
    return {
        "tool": tool,
        "args_sha256": args_sha256(arguments),
        "nonce": nonce if nonce is not None else new_nonce(),
        "ts": ts if ts is not None else now_rfc3339(),
    }


def build_unsigned_assertion(
    jwt_svid: str,
    act_token: str,
    req: dict[str, Any],
) -> dict[str, Any]:
    """
    Build the assertion dict WITHOUT a ``sig`` key.

    The signer will compute canonical_bytes of this dict, sign it, then
    attach the base64-encoded signature as the ``"sig"`` key.
    """
    return {
        "v": VERSION,
        "jwt_svid": jwt_svid,
        "act_token": act_token,
        "req": req,
    }


def signing_payload(assertion_dict: dict[str, Any]) -> bytes:
    """
    Return the canonical bytes that are signed / verified.

    The ``"sig"`` key is stripped before serialisation so this function
    works identically whether the assertion already has a sig or not.
    This is the single source of truth used by both signing.py and verifier.py.
    """
    payload = {k: v for k, v in assertion_dict.items() if k != "sig"}
    return canonical_bytes(payload)


# ---------------------------------------------------------------------------
# Injection helper
# ---------------------------------------------------------------------------

def to_meta(assertion_dict: dict[str, Any]) -> dict[str, Any]:
    """
    Wrap *assertion_dict* in a ``_meta``-compatible envelope.

    Returns ``{ META_KEY: assertion_dict }`` ready for injection as the
    ``meta=`` keyword argument to MCP SDK ``call_tool``.
    """
    return {META_KEY: assertion_dict}
