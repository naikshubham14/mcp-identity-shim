"""
TDD tests for mcp_identity_shim.sink.

Covers:
  - Record creation, hashing, prev_hash linkage
  - MemorySink: append, verify_chain (good, tampered, deleted)
  - FileSink: append, verify_chain, persistence, JSON-lines format
  - Shipper interface stub existence
  - Edge cases: empty chain, single record, many records

Run with:
  /Users/shubham.naik/toast/git-repos/personal_experiments/agent-identity/.venv/bin/python \
    -m pytest tests/test_sink.py -q
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import tempfile
from pathlib import Path
from typing import Any

import pytest

from mcp_identity_shim.assertion import (
    canonical_bytes,
    build_req,
    build_unsigned_assertion,
    now_rfc3339,
)
from mcp_identity_shim.sink import (
    GENESIS_HASH,
    AttributionSink,
    ChainVerificationResult,
    FileSink,
    MemorySink,
    Record,
    Shipper,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_assertion(tool: str = "test_tool", args: dict | None = None) -> dict[str, Any]:
    """Build a minimal (unsigned) assertion dict for sink tests."""
    args = args or {"query": "SELECT 1"}
    req = build_req(tool, args, nonce="fixed-nonce", ts="2025-06-20T14:30:00Z")
    a = build_unsigned_assertion(
        jwt_svid="eyJ.stub.jwt",
        act_token="act.stub.token",
        req=req,
    )
    a["sig"] = "ZmFrZXNpZw=="  # base64("fakesig")
    return a


# ---------------------------------------------------------------------------
# 1.  GENESIS_HASH constant
# ---------------------------------------------------------------------------

class TestGenesisHash:
    def test_is_string(self):
        assert isinstance(GENESIS_HASH, str)

    def test_is_64_hex_chars(self):
        assert len(GENESIS_HASH) == 64
        int(GENESIS_HASH, 16)  # raises if not valid hex

    def test_is_all_zeros(self):
        """Genesis (first record) has a well-known all-zero predecessor."""
        assert GENESIS_HASH == "0" * 64


# ---------------------------------------------------------------------------
# 2.  Record
# ---------------------------------------------------------------------------

class TestRecord:
    def _make_record(self, prev_hash: str = GENESIS_HASH) -> Record:
        return Record(
            assertion=_make_assertion(),
            received_ts="2025-06-20T15:00:00Z",
            source="test-agent",
            prev_hash=prev_hash,
        )

    def test_record_has_required_fields(self):
        r = self._make_record()
        assert hasattr(r, "assertion")
        assert hasattr(r, "received_ts")
        assert hasattr(r, "source")
        assert hasattr(r, "prev_hash")
        assert hasattr(r, "record_hash")

    def test_record_hash_is_64_hex(self):
        r = self._make_record()
        assert len(r.record_hash) == 64
        int(r.record_hash, 16)

    def test_record_hash_is_deterministic(self):
        """Two Records with identical inputs must produce the same hash."""
        r1 = self._make_record()
        r2 = self._make_record()
        assert r1.record_hash == r2.record_hash

    def test_record_hash_changes_with_prev_hash(self):
        r1 = self._make_record(prev_hash=GENESIS_HASH)
        r2 = self._make_record(prev_hash="a" * 64)
        assert r1.record_hash != r2.record_hash

    def test_record_hash_changes_with_assertion_content(self):
        r1 = Record(
            assertion=_make_assertion("tool_a"),
            received_ts="2025-06-20T15:00:00Z",
            prev_hash=GENESIS_HASH,
        )
        r2 = Record(
            assertion=_make_assertion("tool_b"),
            received_ts="2025-06-20T15:00:00Z",
            prev_hash=GENESIS_HASH,
        )
        assert r1.record_hash != r2.record_hash

    def test_record_hash_covers_prev_hash(self):
        """
        Manually recompute the hash and confirm prev_hash is included
        in the hashed content.
        """
        r = self._make_record(prev_hash=GENESIS_HASH)
        # The Record body used for hashing must include prev_hash
        # We'll verify by checking that a record with a different prev_hash
        # produces a different hash (already tested above), plus ensure
        # the hash is a SHA-256 of canonical bytes containing prev_hash.
        body = {
            "prev_hash": r.prev_hash,
            "assertion": r.assertion,
            "received_ts": r.received_ts,
            "source": r.source,
        }
        expected = hashlib.sha256(canonical_bytes(body)).hexdigest()
        assert r.record_hash == expected

    def test_source_optional(self):
        """source is optional; omitting it should still produce a valid Record."""
        r = Record(
            assertion=_make_assertion(),
            received_ts="2025-06-20T15:00:00Z",
            prev_hash=GENESIS_HASH,
        )
        assert r.record_hash  # non-empty

    def test_record_serialisable_to_json(self):
        """Record must be serialisable to JSON (required for FileSink)."""
        r = self._make_record()
        d = r.to_dict()
        # round-trip through canonical_bytes should not raise
        canonical_bytes(d)

    def test_record_from_dict_round_trip(self):
        """to_dict / from_dict must round-trip without loss."""
        r = self._make_record()
        d = r.to_dict()
        r2 = Record.from_dict(d)
        assert r2.assertion == r.assertion
        assert r2.received_ts == r.received_ts
        assert r2.source == r.source
        assert r2.prev_hash == r.prev_hash
        assert r2.record_hash == r.record_hash


# ---------------------------------------------------------------------------
# 3.  MemorySink — append and hash chain
# ---------------------------------------------------------------------------

class TestMemorySinkAppend:
    def test_append_returns_record(self):
        sink = MemorySink()
        r = sink.append(_make_assertion())
        assert isinstance(r, Record)

    def test_first_record_has_genesis_prev_hash(self):
        sink = MemorySink()
        r = sink.append(_make_assertion())
        assert r.prev_hash == GENESIS_HASH

    def test_second_record_prev_hash_is_first_record_hash(self):
        sink = MemorySink()
        r1 = sink.append(_make_assertion("tool_a"))
        r2 = sink.append(_make_assertion("tool_b"))
        assert r2.prev_hash == r1.record_hash

    def test_chain_links_correctly_for_many_records(self):
        sink = MemorySink()
        records = [sink.append(_make_assertion(f"tool_{i}")) for i in range(10)]
        for i in range(1, len(records)):
            assert records[i].prev_hash == records[i - 1].record_hash

    def test_append_accepts_dict_assertion(self):
        sink = MemorySink()
        a = _make_assertion()
        r = sink.append(a)
        assert r.assertion == a

    def test_append_accepts_record_object(self):
        """When a pre-built Record is passed, it should be re-appended correctly."""
        sink = MemorySink()
        rec = Record(
            assertion=_make_assertion(),
            received_ts=now_rfc3339(),
            prev_hash=GENESIS_HASH,
        )
        # Appending a record — sink must recompute and relink
        r = sink.append(rec)
        assert isinstance(r, Record)

    def test_records_property_returns_all(self):
        sink = MemorySink()
        for i in range(5):
            sink.append(_make_assertion(f"t{i}"))
        assert len(sink.records) == 5

    def test_len(self):
        sink = MemorySink()
        assert len(sink) == 0
        sink.append(_make_assertion())
        assert len(sink) == 1


# ---------------------------------------------------------------------------
# 4.  MemorySink — verify_chain
# ---------------------------------------------------------------------------

class TestMemorySinkVerifyChain:
    def test_empty_chain_is_valid(self):
        sink = MemorySink()
        result = sink.verify_chain()
        assert result.ok is True
        assert result.broken_index is None

    def test_single_record_chain_is_valid(self):
        sink = MemorySink()
        sink.append(_make_assertion())
        result = sink.verify_chain()
        assert result.ok is True

    def test_multi_record_chain_is_valid(self):
        sink = MemorySink()
        for i in range(5):
            sink.append(_make_assertion(f"tool_{i}"))
        result = sink.verify_chain()
        assert result.ok is True

    def test_tamper_middle_record_assertion_detected(self):
        """Modifying a stored record's assertion breaks the chain at that index."""
        sink = MemorySink()
        for i in range(5):
            sink.append(_make_assertion(f"tool_{i}"))

        # Directly mutate the record at index 2 (middle)
        tampered = sink.records[2]
        # Replace the assertion tool name to simulate tampering
        new_assertion = copy.deepcopy(tampered.assertion)
        new_assertion["req"]["tool"] = "TAMPERED"
        # Reconstruct with same hashes — chain should detect the body changed
        object.__setattr__(tampered, "assertion", new_assertion)

        result = sink.verify_chain()
        assert result.ok is False
        assert result.broken_index == 2

    def test_tamper_prev_hash_detected(self):
        """Changing a record's prev_hash breaks the chain."""
        sink = MemorySink()
        for i in range(3):
            sink.append(_make_assertion(f"tool_{i}"))

        tampered = sink.records[1]
        object.__setattr__(tampered, "prev_hash", "b" * 64)

        result = sink.verify_chain()
        assert result.ok is False
        assert result.broken_index is not None

    def test_delete_middle_record_detected(self):
        """Removing a record from the middle of the chain is detected."""
        sink = MemorySink()
        for i in range(5):
            sink.append(_make_assertion(f"tool_{i}"))

        # Delete record at index 2
        sink._records.pop(2)

        result = sink.verify_chain()
        assert result.ok is False

    def test_verify_returns_chain_verification_result(self):
        sink = MemorySink()
        result = sink.verify_chain()
        assert isinstance(result, ChainVerificationResult)

    def test_broken_index_is_none_on_valid_chain(self):
        sink = MemorySink()
        sink.append(_make_assertion())
        result = sink.verify_chain()
        assert result.broken_index is None

    def test_tamper_record_hash_itself_detected(self):
        """If someone alters the record_hash field, verify_chain must catch it."""
        sink = MemorySink()
        for i in range(3):
            sink.append(_make_assertion(f"tool_{i}"))

        r = sink.records[1]
        object.__setattr__(r, "record_hash", "c" * 64)

        result = sink.verify_chain()
        assert result.ok is False


# ---------------------------------------------------------------------------
# 5.  FileSink — persistence and chain verification
# ---------------------------------------------------------------------------

class TestFileSink:
    def _make_sink(self, tmp_path: Path) -> FileSink:
        return FileSink(str(tmp_path / "attribution.jsonl"))

    def test_append_creates_file(self, tmp_path):
        sink = self._make_sink(tmp_path)
        sink.append(_make_assertion())
        path = tmp_path / "attribution.jsonl"
        assert path.exists()

    def test_append_writes_jsonl(self, tmp_path):
        sink = self._make_sink(tmp_path)
        sink.append(_make_assertion("tool_a"))
        sink.append(_make_assertion("tool_b"))
        path = tmp_path / "attribution.jsonl"
        lines = path.read_text().strip().splitlines()
        assert len(lines) == 2
        for line in lines:
            json.loads(line)  # must be valid JSON

    def test_append_returns_record(self, tmp_path):
        sink = self._make_sink(tmp_path)
        r = sink.append(_make_assertion())
        assert isinstance(r, Record)

    def test_chain_links_correctly(self, tmp_path):
        sink = self._make_sink(tmp_path)
        r1 = sink.append(_make_assertion("tool_a"))
        r2 = sink.append(_make_assertion("tool_b"))
        assert r2.prev_hash == r1.record_hash

    def test_verify_chain_valid(self, tmp_path):
        sink = self._make_sink(tmp_path)
        for i in range(5):
            sink.append(_make_assertion(f"tool_{i}"))
        result = sink.verify_chain()
        assert result.ok is True

    def test_file_is_append_only_on_reload(self, tmp_path):
        """
        Close the sink, reopen it from the same file path; new appends must
        continue the chain from the last record in the file.
        """
        path = str(tmp_path / "attribution.jsonl")
        sink1 = FileSink(path)
        r1 = sink1.append(_make_assertion("tool_a"))
        r2 = sink1.append(_make_assertion("tool_b"))

        # Reopen (simulates process restart)
        sink2 = FileSink(path)
        r3 = sink2.append(_make_assertion("tool_c"))

        assert r3.prev_hash == r2.record_hash

    def test_verify_chain_after_reload(self, tmp_path):
        path = str(tmp_path / "attribution.jsonl")
        sink1 = FileSink(path)
        for i in range(3):
            sink1.append(_make_assertion(f"tool_{i}"))

        sink2 = FileSink(path)
        sink2.append(_make_assertion("tool_new"))
        result = sink2.verify_chain()
        assert result.ok is True

    def test_tamper_middle_line_detected(self, tmp_path):
        """
        Directly edit a line in the JSONL file to simulate a tampered record;
        verify_chain must detect it.
        """
        path = tmp_path / "attribution.jsonl"
        sink = FileSink(str(path))
        for i in range(4):
            sink.append(_make_assertion(f"tool_{i}"))

        # Read all lines, tamper line at index 1 (0-based)
        lines = path.read_text().splitlines()
        record_dict = json.loads(lines[1])
        record_dict["assertion"]["req"]["tool"] = "INJECTED"
        lines[1] = json.dumps(record_dict)
        path.write_text("\n".join(lines) + "\n")

        # Reload sink and verify
        sink2 = FileSink(str(path))
        result = sink2.verify_chain()
        assert result.ok is False

    def test_delete_line_detected(self, tmp_path):
        """Remove a line from the JSONL; verify_chain must detect a broken link."""
        path = tmp_path / "attribution.jsonl"
        sink = FileSink(str(path))
        for i in range(4):
            sink.append(_make_assertion(f"tool_{i}"))

        lines = path.read_text().splitlines()
        # Remove index 1
        del lines[1]
        path.write_text("\n".join(lines) + "\n")

        sink2 = FileSink(str(path))
        result = sink2.verify_chain()
        assert result.ok is False

    def test_each_line_contains_record_hash_and_prev_hash(self, tmp_path):
        sink = self._make_sink(tmp_path)
        sink.append(_make_assertion())
        path = tmp_path / "attribution.jsonl"
        line = json.loads(path.read_text().strip())
        assert "record_hash" in line
        assert "prev_hash" in line

    def test_first_record_prev_hash_is_genesis(self, tmp_path):
        sink = self._make_sink(tmp_path)
        sink.append(_make_assertion())
        path = tmp_path / "attribution.jsonl"
        line = json.loads(path.read_text().strip())
        assert line["prev_hash"] == GENESIS_HASH


# ---------------------------------------------------------------------------
# 6.  ChainVerificationResult
# ---------------------------------------------------------------------------

class TestChainVerificationResult:
    def test_ok_true_no_broken_index(self):
        r = ChainVerificationResult(ok=True, broken_index=None)
        assert r.ok is True
        assert r.broken_index is None

    def test_ok_false_has_broken_index(self):
        r = ChainVerificationResult(ok=False, broken_index=2)
        assert r.ok is False
        assert r.broken_index == 2

    def test_bool_coercion(self):
        assert bool(ChainVerificationResult(ok=True, broken_index=None)) is True
        assert bool(ChainVerificationResult(ok=False, broken_index=0)) is False


# ---------------------------------------------------------------------------
# 7.  AttributionSink abstract base — structural contract
# ---------------------------------------------------------------------------

class TestAttributionSinkInterface:
    def test_memory_sink_is_attribution_sink(self):
        assert isinstance(MemorySink(), AttributionSink)

    def test_file_sink_is_attribution_sink(self, tmp_path):
        sink = FileSink(str(tmp_path / "t.jsonl"))
        assert isinstance(sink, AttributionSink)

    def test_cannot_instantiate_abstract_base(self):
        with pytest.raises(TypeError):
            AttributionSink()  # type: ignore[abstract]


# ---------------------------------------------------------------------------
# 8.  Shipper interface stub
# ---------------------------------------------------------------------------

class TestShipperInterface:
    def test_shipper_class_exists(self):
        assert Shipper is not None

    def test_shipper_has_ship_method(self):
        assert hasattr(Shipper, "ship")

    def test_cannot_instantiate_abstract_shipper(self):
        with pytest.raises(TypeError):
            Shipper()  # type: ignore[abstract]

    def test_http_shipper_stub_importable(self):
        """HttpShipper must be importable even if it's only a stub/TODO."""
        from mcp_identity_shim.sink import HttpShipper
        assert HttpShipper is not None

    def test_http_shipper_is_shipper(self):
        from mcp_identity_shim.sink import HttpShipper
        assert issubclass(HttpShipper, Shipper)


# ---------------------------------------------------------------------------
# 9.  FileSink shipper integration (optional: no-op shipper by default)
# ---------------------------------------------------------------------------

class TestFileSinkWithShipper:
    def test_file_sink_accepts_shipper(self, tmp_path):
        """FileSink should accept a shipper kwarg; noop if None."""
        from mcp_identity_shim.sink import HttpShipper
        sink = FileSink(str(tmp_path / "t.jsonl"), shipper=None)
        r = sink.append(_make_assertion())
        assert isinstance(r, Record)

    def test_custom_shipper_called_on_append(self, tmp_path):
        """A custom shipper's ship() must be called each time a record is appended."""
        shipped: list[Record] = []

        class SpyShipper(Shipper):
            def ship(self, record: Record) -> None:
                shipped.append(record)

        sink = FileSink(str(tmp_path / "t.jsonl"), shipper=SpyShipper())
        sink.append(_make_assertion("tool_a"))
        sink.append(_make_assertion("tool_b"))
        assert len(shipped) == 2
        assert all(isinstance(r, Record) for r in shipped)
