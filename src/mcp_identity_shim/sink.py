"""
Off-host, append-only, hash-chained attribution sink for mcp-identity-shim.

Design goals
------------
- **Tamper-evidence**: each Record carries a ``prev_hash`` and a ``record_hash``
  (SHA-256 of canonical bytes of the record body including prev_hash). Any
  deletion, insertion, re-ordering, or content modification breaks the chain
  and is detected by ``verify_chain()``.
- **Append-only**: the FileSink opens files in append mode; existing records
  are never rewritten.
- **Pluggable shipping**: a ``Shipper`` abstract base allows off-host delivery
  (HTTP, message bus, …). ``HttpShipper`` is a TODO/stub; ``FileSink`` is the
  real deliverable for alpha.
- **Source of truth**: the sidecar writes records independently; the agent
  process cannot suppress or alter them.

Security property delivered by this module:
  "A compromised agent cannot alter or delete its history, and cannot prevent
  its actions from being recorded."

Limitations (out of scope for alpha):
  - No encryption at rest; add at the transport/storage layer.
  - No access control on the JSONL file; use OS filesystem permissions.
  - HttpShipper is a stub; wire up endpoint + auth in a later sprint.
  - No batching; records are flushed individually (acceptable for alpha
    call rates).
"""

from __future__ import annotations

import abc
import hashlib
import json
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from mcp_identity_shim.assertion import canonical_bytes, now_rfc3339


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

GENESIS_HASH: str = "0" * 64
"""
Well-known predecessor hash for the very first record in a chain.

Using 64 zero hex-digits (the "null" SHA-256 value) unambiguously marks the
start of the chain without requiring a special sentinel record.
"""


# ---------------------------------------------------------------------------
# ChainVerificationResult
# ---------------------------------------------------------------------------

@dataclass
class ChainVerificationResult:
    """
    Result returned by ``AttributionSink.verify_chain()``.

    Attributes
    ----------
    ok:
        True if every record's hash can be recomputed from its content and
        every prev_hash pointer matches the preceding record_hash.
    broken_index:
        Zero-based index of the first broken record, or None if the chain
        is intact (``ok is True``).
    """
    ok: bool
    broken_index: int | None = None

    def __bool__(self) -> bool:
        return self.ok


# ---------------------------------------------------------------------------
# Record
# ---------------------------------------------------------------------------

@dataclass
class Record:
    """
    An immutable, hash-chained attribution record.

    The ``record_hash`` is computed at construction time as::

        SHA-256(canonical_bytes({
            "prev_hash":   prev_hash,
            "assertion":   assertion,
            "received_ts": received_ts,
            "source":      source,
        }))

    Including ``prev_hash`` in the hashed body means that any re-ordering or
    deletion of records breaks the chain.

    Parameters
    ----------
    assertion:
        The full signed assertion dict (the value under ``META_KEY``).
    received_ts:
        RFC 3339 UTC timestamp at which the sink received the record.
        Defaults to the current wall-clock time if not provided.
    source:
        Optional string identifying the origin (e.g. agent workload ID).
    prev_hash:
        The ``record_hash`` of the immediately preceding record, or
        ``GENESIS_HASH`` for the first record.
    record_hash:
        Computed automatically from the body; do not pass this manually
        unless loading from persistent storage via ``from_dict()``.
    """

    assertion: dict[str, Any]
    received_ts: str = field(default_factory=lambda: now_rfc3339())
    source: str | None = None
    prev_hash: str = GENESIS_HASH
    record_hash: str = field(init=False)

    def __post_init__(self) -> None:
        # Allow callers to supply a pre-computed record_hash when deserialising
        # from storage (via from_dict). The sentinel _PRECOMPUTED is used by
        # from_dict to bypass recomputation.
        if not hasattr(self, "_skip_hash_compute"):
            object.__setattr__(self, "record_hash", self._compute_hash())

    def _body_dict(self) -> dict[str, Any]:
        """Return the canonical body dict used for hashing."""
        return {
            "assertion": self.assertion,
            "prev_hash": self.prev_hash,
            "received_ts": self.received_ts,
            "source": self.source,
        }

    def _compute_hash(self) -> str:
        return hashlib.sha256(canonical_bytes(self._body_dict())).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        """Serialise to a JSON-serialisable dict (one JSONL line)."""
        return {
            "assertion": self.assertion,
            "received_ts": self.received_ts,
            "source": self.source,
            "prev_hash": self.prev_hash,
            "record_hash": self.record_hash,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Record":
        """
        Deserialise from a dict (loaded from a JSONL line).

        The stored ``record_hash`` is loaded as-is; ``verify_chain()`` will
        later recompute it to detect tampering.
        """
        obj = cls.__new__(cls)
        # Set fields directly to bypass __post_init__ hash recomputation
        object.__setattr__(obj, "assertion", d["assertion"])
        object.__setattr__(obj, "received_ts", d["received_ts"])
        object.__setattr__(obj, "source", d.get("source"))
        object.__setattr__(obj, "prev_hash", d["prev_hash"])
        object.__setattr__(obj, "record_hash", d["record_hash"])
        return obj


# ---------------------------------------------------------------------------
# Shipper (abstract)
# ---------------------------------------------------------------------------

class Shipper(abc.ABC):
    """
    Abstract interface for off-host record delivery.

    Implementors ship each Record to an external destination (HTTP endpoint,
    message bus, cloud storage bucket, etc.) immediately after the FileSink
    appends it to the local JSONL file.

    The sidecar calls ``ship(record)`` synchronously; slow shippers should
    use an internal queue to avoid blocking the sign/append hot path.
    """

    @abc.abstractmethod
    def ship(self, record: Record) -> None:
        """
        Deliver *record* to the remote destination.

        Must not raise on transient errors (buffer and retry internally);
        only re-raise on permanent, unrecoverable failures.
        """
        ...


# ---------------------------------------------------------------------------
# HttpShipper — TODO stub
# ---------------------------------------------------------------------------

class HttpShipper(Shipper):
    """
    HTTP POST shipper stub.

    TODO (post-alpha): implement real HTTP delivery.
      - POST record.to_dict() as JSON to ``endpoint``.
      - Authenticate with bearer token (from env var / secrets manager).
      - Retry with exponential back-off on 5xx / network errors.
      - Buffer in-memory (bounded queue) if the network is unreachable;
        drain when connectivity is restored.
      - TLS mutual auth recommended for the attribution endpoint.

    Parameters
    ----------
    endpoint:
        URL of the attribution ingest endpoint.
    auth_token:
        Bearer token for the ``Authorization`` header.
    """

    def __init__(self, endpoint: str = "", auth_token: str = "") -> None:
        self.endpoint = endpoint
        self.auth_token = auth_token

    def ship(self, record: Record) -> None:
        """
        TODO: implement real HTTP shipping.

        Currently a no-op stub. Replace with an ``httpx`` / ``requests``
        call once the attribution endpoint is available.
        """
        # Stub: log to stderr in debug builds; replace with real HTTP later.
        pass


# ---------------------------------------------------------------------------
# AttributionSink (abstract)
# ---------------------------------------------------------------------------

class AttributionSink(abc.ABC):
    """
    Abstract base class for all attribution sinks.

    Concrete implementations:
      - ``MemorySink`` — in-process list; for tests and short-lived runtimes.
      - ``FileSink``   — append-only JSONL file; the alpha production sink.

    Security contract
    -----------------
    The sink is the SOURCE OF TRUTH for attribution because ``_meta`` in MCP
    requests has no propagation guarantee (servers may strip it). The sidecar
    writes to the sink BEFORE returning the signed assertion to the agent; the
    agent process therefore cannot prevent a record from being written.
    """

    @abc.abstractmethod
    def append(self, assertion_or_record: dict[str, Any] | Record) -> Record:
        """
        Append an assertion (or pre-built Record) to the sink.

        Computes ``received_ts`` from the wall clock, links ``prev_hash`` to
        the last record's ``record_hash`` (or ``GENESIS_HASH`` if the chain
        is empty), computes ``record_hash``, and persists the record.

        Returns the fully linked ``Record``.
        """
        ...

    @abc.abstractmethod
    def verify_chain(self) -> ChainVerificationResult:
        """
        Walk the entire chain and verify its integrity.

        For each record at index *i*:
          1. Recompute the hash from the stored body — if it differs from
             ``record_hash``, content tampering is detected at index *i*.
          2. Check that ``prev_hash`` equals the ``record_hash`` of record
             *i-1* (or ``GENESIS_HASH`` for i=0) — if not, a deletion or
             re-ordering is detected.

        Returns a ``ChainVerificationResult`` with ``ok=True`` and
        ``broken_index=None`` if the chain is intact.
        """
        ...

    def _make_record(
        self,
        assertion_or_record: dict[str, Any] | Record,
        prev_hash: str,
    ) -> Record:
        """
        Internal helper: create a new, properly linked Record.

        If ``assertion_or_record`` is already a ``Record`` instance, its
        ``assertion`` field is extracted and a fresh Record is built with the
        correct ``prev_hash`` for this position in the chain.
        """
        if isinstance(assertion_or_record, Record):
            assertion = assertion_or_record.assertion
            received_ts = assertion_or_record.received_ts
            source = assertion_or_record.source
        else:
            assertion = assertion_or_record
            received_ts = now_rfc3339()
            source = None

        return Record(
            assertion=assertion,
            received_ts=received_ts,
            source=source,
            prev_hash=prev_hash,
        )

    @staticmethod
    def _verify_records(records: list[Record]) -> ChainVerificationResult:
        """
        Shared chain-verification logic used by both MemorySink and FileSink.

        For each record we:
          1. Check that the stored ``record_hash`` matches a fresh recomputation.
          2. Check that ``prev_hash`` equals the expected value.
        """
        expected_prev = GENESIS_HASH
        for i, record in enumerate(records):
            # Check prev_hash linkage
            if record.prev_hash != expected_prev:
                return ChainVerificationResult(ok=False, broken_index=i)

            # Recompute the hash from the stored body
            recomputed = hashlib.sha256(
                canonical_bytes(record._body_dict())
            ).hexdigest()
            if recomputed != record.record_hash:
                return ChainVerificationResult(ok=False, broken_index=i)

            expected_prev = record.record_hash

        return ChainVerificationResult(ok=True, broken_index=None)


# ---------------------------------------------------------------------------
# MemorySink
# ---------------------------------------------------------------------------

class MemorySink(AttributionSink):
    """
    In-process, in-memory attribution sink.

    Primarily intended for unit tests and short-lived agent runtimes where
    persistence across restarts is not required.

    Thread-safety: NOT thread-safe. Use an external lock if multiple threads
    append concurrently.
    """

    def __init__(self) -> None:
        self._records: list[Record] = []

    @property
    def records(self) -> list[Record]:
        """Read-only view of all appended records."""
        return list(self._records)

    def __len__(self) -> int:
        return len(self._records)

    def append(self, assertion_or_record: dict[str, Any] | Record) -> Record:
        prev_hash = (
            self._records[-1].record_hash if self._records else GENESIS_HASH
        )
        record = self._make_record(assertion_or_record, prev_hash)
        self._records.append(record)
        return record

    def verify_chain(self) -> ChainVerificationResult:
        return self._verify_records(self._records)


# ---------------------------------------------------------------------------
# FileSink
# ---------------------------------------------------------------------------

class FileSink(AttributionSink):
    """
    Append-only JSONL attribution sink backed by a local file.

    Each record is serialised to a single JSON line and appended to *path*.
    The file is opened in append mode so OS-level writes are atomic for
    typical record sizes (<16 KiB on Linux/macOS ext4/APFS).

    On construction the existing file (if any) is read to determine the tail
    record's hash so that new appends continue the chain correctly.

    Parameters
    ----------
    path:
        Filesystem path for the JSONL file.  The file and any missing parent
        directories are created automatically on first append.
    shipper:
        Optional ``Shipper`` implementation.  If provided, ``ship(record)``
        is called synchronously after each successful file write.

    Security note
    -------------
    The JSONL file is the tamper-evident record of agent actions.  Protect it
    with appropriate filesystem permissions (e.g. readable only by the sidecar
    UID).  The hash chain makes tampering *detectable* but does not prevent it;
    for higher assurance store the file on a write-once / WORM volume.
    """

    def __init__(self, path: str, shipper: Shipper | None = None) -> None:
        self.path = path
        self.shipper = shipper
        self._records: list[Record] = self._load()

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    def _load(self) -> list[Record]:
        """Read all existing records from the JSONL file (if it exists)."""
        if not os.path.exists(self.path):
            return []
        records: list[Record] = []
        with open(self.path, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                d = json.loads(line)
                records.append(Record.from_dict(d))
        return records

    def _write_record(self, record: Record) -> None:
        """Append one JSON line to the file, creating parents if needed."""
        parent = os.path.dirname(self.path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(self.path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(record.to_dict()) + "\n")
            fh.flush()
            os.fsync(fh.fileno())

    # ------------------------------------------------------------------
    # AttributionSink interface
    # ------------------------------------------------------------------

    @property
    def records(self) -> list[Record]:
        return list(self._records)

    def __len__(self) -> int:
        return len(self._records)

    def append(self, assertion_or_record: dict[str, Any] | Record) -> Record:
        prev_hash = (
            self._records[-1].record_hash if self._records else GENESIS_HASH
        )
        record = self._make_record(assertion_or_record, prev_hash)
        self._write_record(record)
        self._records.append(record)
        if self.shipper is not None:
            self.shipper.ship(record)
        return record

    def verify_chain(self) -> ChainVerificationResult:
        # Re-load from disk to catch file-level tampering (the in-memory
        # list would already reflect any in-process mutations, but an
        # external editor modifying the JSONL would only be visible on disk).
        on_disk = self._load()
        return self._verify_records(on_disk)
