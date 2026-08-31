# mcp-identity-shim

A tamper-evident attribution layer for MCP (Model Context Protocol) tool calls.

Every `tools/call` gets a cryptographically signed record of **which attested agent, acting
on whose behalf, did what** — signed *outside* the agent process, so a compromised agent
cannot forge it, rewrite it, or suppress it.

> **Security property:** a compromised agent cannot impersonate another principal, cannot
> alter or delete its history, and cannot prevent its actions from being recorded — though
> it can, by definition, perform actions it is already authorized to perform.
> **This is attribution, not enforcement.** The shim never denies a call.

Why this exists (and why in-process HMAC audit logs don't deliver this property): see
[POST.md](POST.md).

## How it works

```
┌─ Agent runtime (UNTRUSTED: prompt-injection blast radius) ─┐
│  Host app + LLM + MCP ClientSession                        │
│   └─ IdentityClientSession (subclass; overrides call_tool) │
│        • computes args-hash, nonce, ts                     │
│        • asks sidecar to sign  ──────UDS──────┐            │
│        • injects signed block into _meta                   │
└────────────────────────────────────────────────┼───────────┘
                                                 ▼
                        ┌─ Sidecar signer (TRUSTED; separate UID) ─┐
                        │  • IS the SPIFFE workload                │
                        │  • holds the signing key                 │
                        │  • fetches SPIRE-signed JWT-SVID         │
                        │  • RFC 8693 token exchange (per task)    │
                        │  • signs over the request body           │
                        │  • ships the record off-host FIRST       │
                        └──────────────┬───────────────────────────┘
                                       ▼ append-only, hash-chained
                                Off-host attribution sink
```

- **Machine identity**: SPIFFE JWT-SVID (signed by the SPIRE server — unforgeable by the workload).
- **Delegated user**: OAuth 2.0 Token Exchange (RFC 8693) `act_token` — "agent X acting for Alice",
  with standard `act` nesting for sub-agent chains.
- **Request binding**: the sidecar signature covers `(tool, args_sha256, nonce, ts)`, so a valid
  assertion cannot be lifted onto a different call or replayed.
- **Suppression resistance**: the sidecar appends to a hash-chained sink *before* returning the
  signature; the agent process holds no keys and cannot skip the record.
- The signed assertion also rides in the MCP request's `_meta` (key `dev.mcpshim/identity`) for
  server-side verification, but `_meta` has no propagation guarantee — the sink is the source of truth.

## Quickstart

```bash
python -m venv .venv && .venv/bin/pip install -e ".[dev]"

# End-to-end demo (no SPIRE or MCP server needed — stub backends, real crypto):
PYTHONPATH=src .venv/bin/python examples/secure_agent.py

# Test suite (includes negative property tests: tamper/lift/suppress/leak):
.venv/bin/python -m pytest -q
```

Wrapping an agent:

```python
from mcp_identity_shim import IdentityClientSession, UserContext

session = IdentityClientSession(
    read_stream, write_stream,
    sidecar_socket="/var/run/mcp-identity-shim/signer.sock",
    user_context=UserContext(oidc_access_token=user_jwt, user_id="alice@example.com"),
)
# use exactly like a normal ClientSession — identity is appended out of process
```

## Layout

| Path | What |
| --- | --- |
| `src/mcp_identity_shim/assertion.py` | Canonical JSON, args hashing, nonce/ts, assertion builders (pure stdlib) |
| `src/mcp_identity_shim/session.py` | `IdentityClientSession` + `UserContext` — the developer-facing wrapper |
| `src/mcp_identity_shim/sidecar.py` | Out-of-process signing daemon (UDS + peer-credential checks) |
| `src/mcp_identity_shim/sink.py` | Hash-chained append-only sink (`MemorySink`, `FileSink`) with chain verification |
| `src/mcp_identity_shim/verifier.py` | Reference server-side verifier |
| `src/mcp_identity_shim/spiffe.py`, `tokenexchange.py` | SVID / RFC 8693 interfaces + stub backends |
| `tests/test_properties.py` | The four security claims as executable negative tests |
| `PLAN.md`, `Product Requirement Document…md` | Design rationale and (self-critiqued) PRD |

## Status

Alpha (`0.1.0a1`). The kernel — sidecar signing, request binding, hash chain, verifier — works
end-to-end with ~300 passing tests, against **stub** SPIFFE/STS backends. Not yet implemented:
real SPIRE integration (py-spiffe), a real RFC 8693 STS client, verifier-side JWT-SVID/act_token
validation, nonce replay tracking, off-host HTTP shipping. This proves the design; it is not a
deployable product.

Feedback welcome — especially from people working on agent identity standards (IETF
AIMS/WIMSE/Transaction Tokens) or MCP security.
