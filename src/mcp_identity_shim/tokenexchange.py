"""
Token exchange interfaces and stub implementations (RFC 8693).

Overview
--------
RFC 8693 — OAuth 2.0 Token Exchange — defines how a service can exchange
one security token for another, optionally adding delegation/impersonation
claims.  We use it to produce an ``act_token`` that represents:

    "Agent X (SPIFFE ID) is acting on behalf of User Alice."

The ``act_token`` carries:
  - ``sub``  = the end-user principal (Alice)
  - ``act``  = { ``sub``: SPIFFE-ID-of-agent }  — the actor doing the work

For multi-hop sub-agent delegation, the act claim nests further:
  - ``act``  = { ``sub``: sub-agent-Y, ``act``: { ``sub``: agent-X } }

RFC 8693 §4 IMPORTANT RULE:
  "The most recently added (outermost) actor is the only one that is
   considered authoritative; prior entries are informational only."
  Verifiers and policy engines MUST use ``act.sub`` (outermost) as the
  authoritative acting principal.  Deeper ``act.act`` entries are kept for
  audit trail purposes but must not be used for access-control decisions.

Freshness model
---------------
``act_token`` is minted **per-task** (one STS round-trip per user session /
long-running task), then reused across multiple tool calls within that task.
Per-call freshness comes from the sidecar signature (which covers req.ts +
req.nonce), not from re-running token exchange for every call.  This
resolves the latency-vs-freshness trade-off documented in the PRD.

Real STS integration (TODO)
---------------------------
In production ``TokenExchangeClient.exchange`` makes a synchronous HTTP POST
to an OAuth 2.0 Token Endpoint implementing RFC 8693:

    POST /token
    grant_type=urn:ietf:params:oauth:grant-type:token-exchange
    subject_token=<user-jwt>
    subject_token_type=urn:ietf:params:oauth:token-type:jwt
    actor_token=<SPIFFE-JWT-SVID>
    actor_token_type=urn:ietf:params:oauth:token-type:jwt
    audience=<target-service>

The STS validates both tokens, checks trust policy, and returns a new JWT
with the appropriate sub/act structure.  A round-trip takes ~1–10 ms on
a LAN; it is negligible compared to LLM inference latency.

TODO: implement RealStsClient using httpx/requests once a real STS endpoint
is available in the deployment environment.

Public classes
--------------
TokenExchangeClient  – Abstract interface (ABC).
StubStsClient        – In-process stub that locally mints act_tokens for
                       testing and development without a real STS server.
"""

from __future__ import annotations

import abc
from datetime import datetime, timezone
from typing import Any, Callable

import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)


# ---------------------------------------------------------------------------
# Abstract interface
# ---------------------------------------------------------------------------


class TokenExchangeClient(abc.ABC):
    """
    Abstract interface for an RFC 8693 token-exchange client.

    Concrete implementations:
      - ``StubStsClient``: locally mints act_tokens for testing/local dev.
      - RealStsClient: TODO — HTTP POST to a real STS endpoint.
    """

    @abc.abstractmethod
    def exchange(
        self,
        subject_token: str,
        actor_svid: str,
        audience: str,
        user_sub: str,
    ) -> str:
        """
        Exchange tokens to produce an ``act_token`` (RFC 8693).

        Parameters
        ----------
        subject_token:
            The user's identity token (e.g. OIDC ID token or JWT).
            In a real STS this is validated server-side; the stub does not
            validate it (trusts the caller to pass a legitimate token).
        actor_svid:
            The SPIFFE ID (string) of the acting agent workload.
            In a real STS this would be corroborated by an actor_token JWT.
        audience:
            Intended audience URI for the resulting act_token.
        user_sub:
            The ``sub`` claim identifying the end-user principal being
            delegated for (e.g. ``"user:alice@example.com"``).

        Returns
        -------
        str
            A signed JWT act_token with sub=user_sub, act.sub=actor_svid,
            plus iat and exp claims.
        """


# ---------------------------------------------------------------------------
# Stub implementation
# ---------------------------------------------------------------------------


class StubStsClient(TokenExchangeClient):
    """
    In-process stub RFC 8693 token-exchange client for testing and local dev.

    Locally mints act_tokens signed with an ephemeral Ed25519 key.
    No network call is made; no real STS server is required.

    RFC 8693 semantics implemented:
      - ``sub``  = end-user principal (``user_sub`` parameter)
      - ``act``  = { ``sub``: acting agent's SPIFFE ID }
      - Multi-hop nesting via ``extend_act_chain``
      - Correct RFC 8693 §4 outermost-actor-is-authoritative semantics

    IMPORTANT: This stub does NOT validate subject_token or verify that
    actor_svid is a legitimate SPIFFE workload.  It is purely for local
    development and tests.  A real STS performs these validations.

    TODO: replace with RealStsClient backed by a proper STS endpoint in
    production.  A real STS round-trip takes ~1–10 ms on a LAN.

    Parameters
    ----------
    ttl_seconds:
        Lifetime of minted act_tokens in seconds.
        Default 3600 (1 hour) — per-task token reused across multiple calls.
    clock:
        Optional callable returning the current UTC datetime (timezone-aware).
        Inject a fixed clock in tests for deterministic timestamps.
    """

    def __init__(
        self,
        ttl_seconds: int = 3600,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._ttl_seconds = ttl_seconds
        self._clock = clock if clock is not None else lambda: datetime.now(tz=timezone.utc)

        # Ephemeral key for signing act_tokens.
        # In production the STS has its own key material, not this stub's key.
        self._private_key: Ed25519PrivateKey = Ed25519PrivateKey.generate()
        self._private_pem: bytes = self._private_key.private_bytes(
            Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()
        )
        self._public_pem_bytes: bytes = self._private_key.public_key().public_bytes(
            Encoding.PEM, PublicFormat.SubjectPublicKeyInfo
        )

    # ------------------------------------------------------------------
    # TokenExchangeClient interface
    # ------------------------------------------------------------------

    def exchange(
        self,
        subject_token: str,
        actor_svid: str,
        audience: str,
        user_sub: str,
    ) -> str:
        """
        Locally mint an RFC 8693 act_token.

        The stub ignores ``subject_token`` (no validation — real STS would
        verify it against the IdP).  It builds the sub/act structure and
        signs the JWT with its ephemeral Ed25519 key.

        Returns
        -------
        str
            Signed JWT act_token.
        """
        now = self._clock()
        iat = int(now.timestamp())
        exp = iat + self._ttl_seconds

        payload: dict[str, Any] = {
            "sub": user_sub,
            "act": {"sub": actor_svid},
            "aud": audience,
            "iat": iat,
            "exp": exp,
        }
        return jwt.encode(payload, self._private_pem, algorithm="EdDSA")

    # ------------------------------------------------------------------
    # Multi-hop nesting helper
    # ------------------------------------------------------------------

    def extend_act_chain(
        self,
        prior_act_token: str,
        new_actor_svid: str,
        audience: str,
    ) -> str:
        """
        Extend an existing act_token with a new outer actor (sub-agent hop).

        RFC 8693 §4 multi-hop semantics:
          Given a prior token  { sub: Alice, act: { sub: agent-X } },
          extending with sub-agent-Y produces:
          { sub: Alice, act: { sub: sub-agent-Y, act: { sub: agent-X } } }

        The outermost ``act.sub`` is the authoritative acting principal
        (sub-agent-Y); prior actors are preserved for audit but are
        informational only per RFC 8693 §4.

        Parameters
        ----------
        prior_act_token:
            Previously issued act_token (may itself be multi-hop).
            Decoded without signature verification (the stub trusts the
            caller; a real STS would re-verify the prior token's signature).
        new_actor_svid:
            SPIFFE ID of the new outermost actor (the sub-agent).
        audience:
            Audience for the new token.

        Returns
        -------
        str
            New signed JWT act_token with one more nesting level.
        """
        # Decode prior token without verifying signature/exp to extract claims.
        # In a real STS, prior_act_token would be fully validated first.
        prior_claims: dict[str, Any] = jwt.decode(
            prior_act_token,
            options={"verify_signature": False, "verify_exp": False, "verify_aud": False},
            algorithms=["EdDSA"],
        )

        # Extract the existing act chain to nest inside the new actor
        prior_act: dict[str, Any] = prior_claims.get("act", {})
        user_sub: str = prior_claims["sub"]

        now = self._clock()
        iat = int(now.timestamp())
        exp = iat + self._ttl_seconds

        # Build new act claim: new_actor wraps the prior act chain
        new_act: dict[str, Any] = {"sub": new_actor_svid}
        if prior_act:
            new_act["act"] = prior_act

        payload: dict[str, Any] = {
            "sub": user_sub,
            "act": new_act,
            "aud": audience,
            "iat": iat,
            "exp": exp,
        }
        return jwt.encode(payload, self._private_pem, algorithm="EdDSA")

    # ------------------------------------------------------------------
    # Convenience helpers (not part of the TokenExchangeClient interface)
    # ------------------------------------------------------------------

    def public_key_pem(self) -> bytes:
        """
        Return the PEM-encoded public key for this stub's signing key.

        Use this in tests to verify act_tokens without holding the private key.
        """
        return self._public_pem_bytes
