"""
Reference verifier for mcp-identity-shim.

The ``Verifier`` class holds a set of trusted public keys (keyed by kid) and
can validate signed assertion dicts produced by ``sign_assertion``.

``verify_assertion`` is the main entry point, mirroring the contract:

    verify_assertion(assertion, *, verifier, expected_tool, expected_arguments,
                     now, skew_seconds, max_age_seconds, raise_on_failure) -> VerificationResult

Verification order (fail-fast):
  1. Required-field presence check  (v, jwt_svid, act_token, req, sig;
                                     req sub-fields: tool, args_sha256, nonce, ts)
  2. Freshness window               (is_fresh from assertion.py)
  3. expected_tool match            (if provided)
  4. args_sha256 match              (if expected_arguments provided)
  5. Signature verification         (public-key crypto over signing_payload)

Step 5 is last because a missing or malformed sig short-circuits at step 1,
while a valid sig on a stale/mismatched assertion is still rejected cleanly.

Alpha limitations (documented TODOs, not silent assumptions):
  - JWT-SVID validation against a real SPIFFE trust bundle is a TODO.
  - act_token JWT validation is a TODO.
  - Nonce replay tracking (in-memory or Redis) is a TODO.
  These TODOs are noted inline; the structure is wired to accept them.
"""

from __future__ import annotations

import base64
import dataclasses
from datetime import datetime, timezone
from typing import Any, Callable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ec import ECDSA, EllipticCurvePublicKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from mcp_identity_shim.assertion import (
    args_sha256 as compute_args_sha256,
    is_fresh,
    signing_payload,
)
from mcp_identity_shim.errors import MCPIdentityVerificationError


# ---------------------------------------------------------------------------
# VerificationResult
# ---------------------------------------------------------------------------


@dataclasses.dataclass
class VerificationResult:
    """
    Structured result of an assertion verification attempt.

    ``ok`` is True when every check passed.  ``reason`` is a short
    human-readable description (e.g. ``"OK"``, ``"stale timestamp"``,
    ``"args_sha256 mismatch"``, ``"invalid signature"``).

    Truth-value follows ``ok`` so callers can write ``if result: ...``.
    """

    ok: bool
    reason: str

    def __bool__(self) -> bool:
        return self.ok


# ---------------------------------------------------------------------------
# Key resolver type alias
# ---------------------------------------------------------------------------

# A KeyResolver maps a kid string to the raw PEM bytes of the public key, or
# None if the kid is unknown.  Callers can inject a dynamic resolver (e.g.
# fetching from a remote JWKS endpoint) for production use.
KeyResolver = Callable[[str], bytes | None]

# Required assertion top-level fields
_REQUIRED_TOP_FIELDS = ("v", "jwt_svid", "act_token", "req", "sig")
# Required sub-fields in req
_REQUIRED_REQ_FIELDS = ("tool", "args_sha256", "nonce", "ts")


# ---------------------------------------------------------------------------
# Verifier
# ---------------------------------------------------------------------------


class Verifier:
    """
    Holds trusted public keys and verifies signed assertions.

    Construction is via factory class methods rather than a bare __init__,
    so the API stays stable as we add key-source options.
    """

    def __init__(self, resolver: KeyResolver) -> None:
        self._resolver = resolver

    # ------------------------------------------------------------------
    # Factory constructors
    # ------------------------------------------------------------------

    @classmethod
    def from_public_key_pem(cls, kid: str, pem: bytes) -> "Verifier":
        """
        Build a Verifier that trusts a single public key identified by *kid*.

        Parameters
        ----------
        kid:
            Key identifier string (matches the ``kid`` property of the Signer
            used to produce the assertion).
        pem:
            PEM-encoded public key bytes (SubjectPublicKeyInfo format).
        """
        key_map = {kid: pem}
        return cls.from_public_key_pem_map(key_map)

    @classmethod
    def from_public_key_pem_map(cls, key_map: dict[str, bytes]) -> "Verifier":
        """
        Build a Verifier that trusts any key in *key_map*.

        Parameters
        ----------
        key_map:
            Mapping from kid (str) to PEM-encoded public key bytes.
        """
        # Take a defensive copy so the dict can't be mutated by the caller
        frozen = dict(key_map)

        def resolver(kid: str) -> bytes | None:
            return frozen.get(kid)

        return cls(resolver)

    @classmethod
    def from_resolver(cls, resolver: KeyResolver) -> "Verifier":
        """
        Build a Verifier backed by a dynamic key-resolver callback.

        The resolver is called with the ``kid`` extracted from the assertion
        envelope and must return the PEM bytes of the trusted public key, or
        ``None`` if the kid is unknown.

        This factory is the hook for SPIFFE trust-bundle resolution (TODO).
        """
        return cls(resolver)

    # ------------------------------------------------------------------
    # Core verification
    # ------------------------------------------------------------------

    def verify(
        self,
        assertion: dict[str, Any],
        *,
        expected_tool: str | None = None,
        expected_arguments: dict[str, Any] | None = None,
        now: datetime,
        skew_seconds: int = 120,
        max_age_seconds: int = 900,
    ) -> VerificationResult:
        """
        Verify a signed assertion dict.

        Returns a ``VerificationResult``.  Does NOT raise on verification
        failure by default — callers who prefer exceptions should check
        ``result.ok`` or use the module-level ``verify_assertion`` with
        ``raise_on_failure=True``.

        Parameters
        ----------
        assertion:
            The signed assertion dict (with a ``"sig"`` key).
        expected_tool:
            If provided, ``req.tool`` must match exactly.
        expected_arguments:
            If provided, ``args_sha256(expected_arguments)`` must equal
            ``assertion["req"]["args_sha256"]``.  This is the core
            replay/lift-resistance check.
        now:
            Reference clock (UTC-aware datetime).  Always pass explicitly
            so tests are deterministic.
        skew_seconds:
            Maximum allowed future clock skew (default 120 s).
        max_age_seconds:
            Maximum allowed age of the assertion (default 900 s / 15 min).
        """
        # ------------------------------------------------------------------
        # Step 1: Required-field presence
        # ------------------------------------------------------------------
        for field in _REQUIRED_TOP_FIELDS:
            if field not in assertion:
                return VerificationResult(ok=False, reason=f"missing required field: {field!r}")

        req = assertion.get("req")
        if not isinstance(req, dict):
            return VerificationResult(ok=False, reason="req must be a dict")

        for field in _REQUIRED_REQ_FIELDS:
            if field not in req:
                return VerificationResult(ok=False, reason=f"missing required req field: {field!r}")

        # ------------------------------------------------------------------
        # Step 2: Freshness window
        # ------------------------------------------------------------------
        ts = req["ts"]
        try:
            fresh = is_fresh(ts, now=now, skew_seconds=skew_seconds, max_age_seconds=max_age_seconds)
        except Exception as exc:
            return VerificationResult(ok=False, reason=f"invalid timestamp: {exc}")

        if not fresh:
            return VerificationResult(
                ok=False,
                reason=f"assertion not fresh: ts={ts!r} is outside the acceptance window",
            )

        # ------------------------------------------------------------------
        # Step 3: Tool name match (optional)
        # ------------------------------------------------------------------
        if expected_tool is not None and req.get("tool") != expected_tool:
            return VerificationResult(
                ok=False,
                reason=(
                    f"tool mismatch: assertion has {req.get('tool')!r}, "
                    f"expected {expected_tool!r}"
                ),
            )

        # ------------------------------------------------------------------
        # Step 4: args_sha256 match (optional but strongly recommended)
        # ------------------------------------------------------------------
        if expected_arguments is not None:
            computed = compute_args_sha256(expected_arguments)
            claimed = req.get("args_sha256", "")
            if computed != claimed:
                return VerificationResult(
                    ok=False,
                    reason=(
                        f"args_sha256 mismatch: computed {computed!r} "
                        f"but assertion claims {claimed!r}"
                    ),
                )

        # ------------------------------------------------------------------
        # Step 5: Signature verification
        # ------------------------------------------------------------------
        # Determine which public key to use.
        # The kid is carried in the assertion envelope by the sidecar; for the
        # alpha we look it up using the signer's kid.  In a real SPIFFE
        # deployment the kid would come from the JWT-SVID header or a
        # separate kid field added by the sidecar.
        #
        # Alpha strategy: try all registered keys (since the assertion format
        # doesn't yet embed a kid).  A single-key verifier is the common case.
        # TODO: add explicit kid field to the assertion envelope (sidecar agent).
        sig_b64 = assertion.get("sig", "")
        try:
            raw_sig = base64.b64decode(sig_b64)
        except Exception as exc:
            return VerificationResult(ok=False, reason=f"sig is not valid base64: {exc}")

        payload = signing_payload(assertion)

        # The resolver is keyed by kid, but the current assertion format (alpha)
        # doesn't embed kid in the JSON body.  We probe the resolver with the
        # kid(s) it was constructed with.  The from_public_key_pem_map
        # constructor stores keys by kid, so we try them all.
        verified = self._try_all_keys(raw_sig, payload)
        if not verified:
            return VerificationResult(ok=False, reason="invalid signature")

        # ------------------------------------------------------------------
        # TODO (alpha): JWT-SVID validation against SPIFFE trust bundle
        # ------------------------------------------------------------------
        # jwt_svid = assertion.get("jwt_svid")
        # validate_jwt_svid(jwt_svid, trust_bundle=...) -- not yet implemented

        # ------------------------------------------------------------------
        # TODO (alpha): act_token JWT validation
        # ------------------------------------------------------------------
        # act_token = assertion.get("act_token")
        # validate_act_token(act_token, ...) -- not yet implemented

        # ------------------------------------------------------------------
        # TODO (alpha): nonce replay tracking
        # ------------------------------------------------------------------
        # record_and_check_nonce(req["nonce"]) -- not yet implemented

        return VerificationResult(ok=True, reason="OK")

    def _try_all_keys(self, raw_sig: bytes, payload: bytes) -> bool:
        """
        Attempt verification against every key known to the resolver.

        For the alpha, the resolver is backed by a fixed key_map and we probe
        every kid.  In production, the kid would be embedded in the assertion
        envelope so we'd look up exactly one key.
        """
        # The internal resolver closure captures the frozen key_map.  To
        # iterate the map we need access to it.  We expose it via a "list all
        # kids" helper injected at construction time.
        if hasattr(self, "_key_map"):
            for pem in self._key_map.values():
                if _verify_sig(raw_sig, payload, pem):
                    return True
            return False

        # Fallback: if constructed via from_resolver, we can't enumerate keys.
        # The caller must ensure the resolver returns a valid key for "default".
        pem = self._resolver("default")
        if pem is not None:
            return _verify_sig(raw_sig, payload, pem)
        return False


def _verify_sig(raw_sig: bytes, payload: bytes, public_key_pem: bytes) -> bool:
    """
    Attempt to verify *raw_sig* over *payload* using the key in *public_key_pem*.

    Returns True if the signature is valid, False otherwise.
    Supports Ed25519 and ECDSA P-256.
    """
    try:
        pub = serialization.load_pem_public_key(public_key_pem)
    except Exception:
        return False

    try:
        if isinstance(pub, Ed25519PublicKey):
            pub.verify(raw_sig, payload)
            return True
        elif isinstance(pub, EllipticCurvePublicKey):
            pub.verify(raw_sig, payload, ECDSA(hashes.SHA256()))
            return True
        else:
            # Unknown key type — can't verify
            return False
    except InvalidSignature:
        return False
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Verifier with key-map awareness — override factory to store the map
# ---------------------------------------------------------------------------
# We need the key-map accessible for iteration in _try_all_keys.
# Rather than a separate class, we attach it as an attribute after
# construction in the factory methods.

_OrigVerifier_from_public_key_pem_map = Verifier.from_public_key_pem_map.__func__  # type: ignore[attr-defined]


@classmethod  # type: ignore[misc]
def _patched_from_public_key_pem_map(cls, key_map: dict[str, bytes]) -> "Verifier":
    frozen = dict(key_map)

    def resolver(kid: str) -> bytes | None:
        return frozen.get(kid)

    v = cls(resolver)
    v._key_map = frozen  # type: ignore[attr-defined]
    return v


Verifier.from_public_key_pem_map = _patched_from_public_key_pem_map  # type: ignore[method-assign]


# ---------------------------------------------------------------------------
# Module-level convenience function
# ---------------------------------------------------------------------------


def verify_assertion(
    assertion: dict[str, Any],
    *,
    verifier: Verifier,
    expected_tool: str | None = None,
    expected_arguments: dict[str, Any] | None = None,
    now: datetime | None = None,
    skew_seconds: int = 120,
    max_age_seconds: int = 900,
    raise_on_failure: bool = False,
) -> VerificationResult:
    """
    Verify a signed assertion dict using the given *verifier*.

    This is the primary public API.  It wraps ``Verifier.verify`` and adds
    an optional ``raise_on_failure`` convenience parameter.

    Parameters
    ----------
    assertion:
        The signed assertion dict (with a ``"sig"`` key).
    verifier:
        A configured ``Verifier`` instance.
    expected_tool:
        If provided, ``req.tool`` must match exactly.
    expected_arguments:
        If provided, ``args_sha256(expected_arguments)`` is compared to
        ``assertion["req"]["args_sha256"]`` to catch replay/lift attacks.
    now:
        Reference UTC clock.  Defaults to ``datetime.now(timezone.utc)`` if
        not supplied; always pass explicitly in tests.
    skew_seconds:
        Clock-skew tolerance window (default 120 s).
    max_age_seconds:
        Maximum assertion age (default 900 s).
    raise_on_failure:
        If True, raises ``MCPIdentityVerificationError`` on any failure
        instead of returning a result with ``ok=False``.

    Returns
    -------
    VerificationResult

    Raises
    ------
    MCPIdentityVerificationError
        Only when ``raise_on_failure=True`` and verification fails.
    """
    if now is None:
        now = datetime.now(tz=timezone.utc)

    result = verifier.verify(
        assertion,
        expected_tool=expected_tool,
        expected_arguments=expected_arguments,
        now=now,
        skew_seconds=skew_seconds,
        max_age_seconds=max_age_seconds,
    )

    if not result.ok and raise_on_failure:
        raise MCPIdentityVerificationError(result.reason)

    return result
