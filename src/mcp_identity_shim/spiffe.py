"""
SPIFFE identity source interfaces and stub implementations.

Architecture note (IMPORTANT):
  In production, the sidecar process (not the agent process) is the SPIFFE workload.
  The sidecar registers with SPIRE, which hands it:
    - X.509-SVID: certificate + private key (used to sign per-call assertions)
    - JWT-SVID:   a JWT signed *by the SPIRE server itself*

  Two key facts about real JWT-SVIDs from SPIRE:
    1. They are SIGNED BY THE SPIRE SERVER — the workload never holds that private key.
       This means a JWT-SVID is un-forgeable by the workload (strong machine identity).
    2. The SPIFFE Workload API does NOT allow adding custom claims to a JWT-SVID.
       Therefore, the per-call args_sha256/nonce/ts CANNOT go inside the JWT-SVID.
       This is precisely WHY a second sidecar signature (over the full assertion) is
       needed — that signature uses the X.509-SVID key, which SPIRE does hand to the
       workload (sidecar).

  TODO (real implementation):
    - Use py-spiffe (https://github.com/spiffe/py-spiffe) to connect to the
      SPIFFE Workload API via gRPC on the well-known socket path.
    - Call WorkloadApiClient.fetch_jwt_svid(audience=[...]) for JWT-SVIDs.
    - Call WorkloadApiClient.fetch_x509_context() for the X.509 private key.
    - Handle SVID rotation via the streaming Watch APIs.

Public classes
--------------
SvidSource   – Abstract interface (ABC) that both real and stub implementations satisfy.
StubSvidSource – In-process stub that mints JWTs using an ephemeral Ed25519 key.
                 Useful for unit tests, local dev, and CI without a live SPIRE server.
"""

from __future__ import annotations

import abc
from datetime import datetime, timezone
from typing import Callable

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


class SvidSource(abc.ABC):
    """
    Abstract interface for a SPIFFE SVID source.

    A concrete implementation is either:
      - StubSvidSource: ephemeral in-process key, for testing/local dev.
      - A real implementation backed by the SPIFFE Workload API via py-spiffe
        (TODO: implement once SPIRE integration is ready).

    All implementations MUST be importable in isolation (no network calls at
    import time or at construction time for the stub).
    """

    @abc.abstractmethod
    def get_jwt_svid(self, audience: str) -> str:
        """
        Return a signed JWT-SVID for the given audience.

        The token MUST carry:
          - sub = spiffe_id()    (the workload's SPIFFE ID)
          - aud = audience
          - iat = issued-at (Unix epoch seconds)
          - exp = expiry (iat + ttl_seconds)

        In production this is fetched from SPIRE (signed by the SPIRE server).
        In the stub this is signed by the stub's own Ed25519 key.

        Parameters
        ----------
        audience:
            The intended audience URI (e.g. "mcp://server/v1").
        """

    @abc.abstractmethod
    def get_x509_signing_key(self) -> Ed25519PrivateKey:
        """
        Return the private key used to sign per-call assertions.

        In production this is the X.509-SVID private key obtained from the
        SPIFFE Workload API (SPIRE hands it to the workload process).
        The agent process MUST NOT have access to this key — only the sidecar
        (which is the registered SPIFFE workload) holds it.

        Returns
        -------
        Ed25519PrivateKey
            The raw private key object from the `cryptography` library.
        """

    @abc.abstractmethod
    def spiffe_id(self) -> str:
        """
        Return the SPIFFE ID of this workload.

        Example: ``"spiffe://example.org/ns/default/sa/my-agent"``
        """


# ---------------------------------------------------------------------------
# Stub implementation
# ---------------------------------------------------------------------------


class StubSvidSource(SvidSource):
    """
    In-process stub SVID source for testing and local development.

    This implementation generates an ephemeral Ed25519 key pair at construction
    time and uses it to self-sign JWT-SVIDs.  This is suitable for:
      - Unit tests (no SPIRE server required)
      - Local developer workflows
      - CI pipelines without infrastructure

    IMPORTANT — production differences:
      - In production, JWT-SVIDs are SIGNED BY THE SPIRE SERVER (not the
        workload). The workload never holds the JWT-signing key.  The SPIFFE
        Workload API (py-spiffe) is the correct integration point.
      - Real SPIRE JWT-SVIDs cannot carry custom claims; this stub adds no
        custom claims for the same reason (request-binding lives in the
        separate sidecar signature).
      - X.509-SVID key rotation is handled automatically by SPIRE's Watch API;
        the stub uses a static key for the lifetime of the instance.

    TODO: replace with py-spiffe WorkloadApiClient in production.

    Parameters
    ----------
    spiffe_id:
        The SPIFFE ID string for this workload.
        Defaults to ``"spiffe://stub.local/agent"``.
    ttl_seconds:
        Lifetime of minted JWT-SVIDs in seconds.  Default 300 (5 minutes).
    clock:
        Optional callable returning the current UTC datetime (timezone-aware).
        Defaults to ``datetime.now(tz=timezone.utc)``.
        Inject a fixed clock in tests for deterministic timestamps.
    """

    def __init__(
        self,
        spiffe_id: str = "spiffe://stub.local/agent",
        ttl_seconds: int = 300,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._spiffe_id = spiffe_id
        self._ttl_seconds = ttl_seconds
        self._clock = clock if clock is not None else lambda: datetime.now(tz=timezone.utc)

        # Generate an ephemeral Ed25519 key pair.
        # In production the key comes from the SPIFFE Workload API (SPIRE).
        self._private_key: Ed25519PrivateKey = Ed25519PrivateKey.generate()

        # Pre-serialise for JWT signing (pyjwt accepts PEM bytes for EdDSA)
        self._private_pem: bytes = self._private_key.private_bytes(
            Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()
        )
        self._public_pem: bytes = self._private_key.public_key().public_bytes(
            Encoding.PEM, PublicFormat.SubjectPublicKeyInfo
        )

    # ------------------------------------------------------------------
    # SvidSource interface
    # ------------------------------------------------------------------

    def get_jwt_svid(self, audience: str) -> str:
        """
        Mint a self-signed JWT-SVID for the given audience.

        The token carries sub, aud, iat, and exp.  It is signed with the
        stub's Ed25519 key (EdDSA algorithm).

        In production this would be a network call to the SPIRE Workload API
        (SPIFFE JWT-SVID issued and signed by the SPIRE server itself — the
        workload never holds the JWT-signing key).
        """
        now = self._clock()
        iat = int(now.timestamp())
        exp = iat + self._ttl_seconds

        payload: dict = {
            "sub": self._spiffe_id,
            "aud": audience,
            "iat": iat,
            "exp": exp,
        }
        return jwt.encode(payload, self._private_pem, algorithm="EdDSA")

    def get_x509_signing_key(self) -> Ed25519PrivateKey:
        """
        Return the stub's ephemeral Ed25519 private key.

        This simulates the X.509-SVID private key that SPIRE hands to the
        workload (sidecar) process.  In production, access to this key is
        restricted to the sidecar process by OS-level UID separation.
        """
        return self._private_key

    def spiffe_id(self) -> str:
        """Return the SPIFFE ID of this stub workload."""
        return self._spiffe_id

    # ------------------------------------------------------------------
    # Convenience helpers (not part of the SvidSource interface)
    # ------------------------------------------------------------------

    def public_key_pem(self) -> bytes:
        """
        Return the PEM-encoded public key corresponding to the signing key.

        Useful in tests to verify JWT-SVIDs and assertion signatures without
        holding the private key.
        """
        return self._public_pem
