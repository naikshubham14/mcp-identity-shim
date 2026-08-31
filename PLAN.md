# Plan: mcp-identity-shim — hardened architecture (alpha)

## Context

The original PRD (`Product Requirement Document (PRD)_ mcp-identity-shim.md`) proposes drop-in
middleware that gives MCP agent tool calls a cryptographic identity, framed as a "zero-trust
authorization control plane." A joint engineering/PM stress-test found the vision sound but the
*architecture* document weak: ~90% of its detail covers the easy client-side injection, while every
hard problem (server-side verification, policy, replay-resistance, key custody, revocation) lives on
the verification side and is glossed or contradictory.

Through the discussion the user made two scoping decisions that resolve most of the risk:

- **Primary value = auditable attribution**, not enforcement. The product produces a tamper-evident,
  cryptographically-bound record of *which agent, on whose behalf* made each tool call. It does **not**
  claim to deny calls. This is honest and defensible; the word "authorization" must leave the docs.
- **Build on existing standards** (SPIFFE JWT-SVID, OAuth 2.0 Token Exchange RFC 8693, MCP-auth),
  not a bespoke "dual-context JWT."

External research (MCP spec 2025-11-25, SPIFFE/SPIRE, RFC 8693, TraTs draft, MCP Python SDK) then
forced three design corrections, now baked into this plan. Outcome: a small, defensible kernel —
**a tamper-evident attribution layer for MCP tool calls**: per-call assertions, request-bound and
replay-resistant, signed *out-of-process* so a compromised agent can't forge or suppress them, built
on SPIFFE + RFC 8693, with credentials never entering the LLM context, shipped to an off-host
append-only store.

## Honest scope (what we claim / don't claim)

**Property we deliver:** *A compromised agent cannot impersonate another principal, cannot alter or
delete its history, and cannot prevent its actions from being recorded — though it can, by
definition, perform actions it is already authorized to perform.*

- IN: per-call identity assertion (machine + delegated user), request-binding, out-of-process signing,
  off-host tamper-evident sink, credential isolation from the LLM context, a reference verifier.
- OUT (state explicitly in docs): denying/enforcing tool calls, a policy engine, preventing an
  injected agent from invoking an authorized-but-malicious call (confused deputy), prompt filtering.

## Architecture (corrected by research)

Three processes, one trust boundary:

```
┌─ Agent runtime (UNTRUSTED: prompt-injection blast radius) ─┐
│  Host app + LLM + MCP ClientSession                        │
│   └─ IdentityClientSession (subclass; overrides call_tool) │
│        • computes args-hash, nonce, ts                      │
│        • asks sidecar to sign  ──────UDS──────┐             │
│        • injects signed block into _meta                   │
└────────────────────────────────────────────────┼──────────┘
                                                   ▼
                           ┌─ Sidecar signer (TRUSTED; separate UID) ─┐
                           │  • IS the SPIFFE workload                 │
                           │  • holds X.509-SVID private key (agent    │
                           │    process cannot read it)                │
                           │  • fetches JWT-SVID (SPIRE-signed)        │
                           │  • does RFC 8693 token-exchange (per task)│
                           │  • signs assertion over the request body  │
                           │  • independently ships record off-host    │
                           └──────────────┬────────────────────────────┘
                                          ▼ append-only, hash-chained
                                   Off-host attribution sink
```

Why the sidecar (the load-bearing correction): a SPIRE **JWT-SVID is signed by the SPIRE server and
the workload never holds that key** (good — un-forgeable machine identity), but the **Workload API
won't let the workload add custom claims**, so the request `args-hash` can't go inside the JWT-SVID.
Request-binding therefore needs a *second* signature, over a key the agent process can't extract.
SPIRE *does* hand the **X.509-SVID private key to the workload** — so we make the **sidecar the
workload**. The agent process holds no signing key; it can only *request* signatures over a UDS,
and the sidecar independently logs every request. That is what makes attribution non-repudiable.

## The per-call assertion (replay-resistant, request-bound)

Injected under a conformant `_meta` key (reverse-DNS prefix we control, e.g. `dev.mcpshim/identity`;
NOT `mcp_identity_v1` — `mcp`/`modelcontextprotocol` prefixes are reserved by the spec):

```jsonc
"_meta": {
  "dev.mcpshim/identity": {
    "v": "1",
    "jwt_svid": "<SPIRE-signed JWT-SVID: proves WHICH workload>",
    "act_token": "<RFC 8693 token, act-claim chain: agent acting-for Alice>",
    "req": { "tool": "enterprise_db_query", "args_sha256": "<hash>", "nonce": "<uuid>", "ts": "<rfc3339>" },
    "sig": "<sidecar signature over (jwt_svid ⊕ act_token ⊕ req) using X.509-SVID key>"
  }
}
```

- **Signature MUST cover `req` (tool + args hash + nonce + ts).** Without this the record is
  meaningless — anyone could reattach a valid block to a different action. This is the core
  correctness requirement, not a nice-to-have.
- **`act_token`** uses RFC 8693 `act`-claim nesting (`sub`=Alice, `act`={the SVID}) — multi-hop
  sub-agent chains nest further. Minted **per-task** (sync STS call ~1–10ms), reused across calls;
  per-call freshness comes from the sidecar `sig`, not re-exchange. This resolves the
  latency-vs-token-exchange contradiction in the PRD.

## Components to build (Python package `mcp_identity_shim`)

1. **`IdentityClientSession(ClientSession)`** — overrides `call_tool` to build `req`, call the sidecar,
   and pass the signed block via the SDK's existing keyword-only `meta=` param. No monkeypatching.
   Public API kept close to the PRD's `wrap_client(...)` for DX.
2. **Sidecar signer daemon** — UDS server with SO_PEERCRED checks; integrates py-spiffe Workload API
   client (X.509-SVID + JWT-SVID), an RFC 8693 token-exchange client, signing, and the sink shipper.
   Holds all secrets; the agent process holds none.
3. **Off-host sink + hash-chain** — each record carries `prev_hash` → tamper-evident; pluggable
   shipper (alpha: HTTP append endpoint / file with chain; design fits the future governance SaaS as
   the sensor beachhead). Sink is the source of truth, because `_meta` has **no propagation guarantee**
   and servers may strip it.
4. **Reference verifier library (server-side)** — validates JWT-SVID against the SPIFFE trust bundle,
   validates `act_token`, recomputes `args_sha256`, checks the sidecar `sig`, checks nonce/ts window.
   Proves the assertion is actually verifiable (without this the whole thing is theater).
5. **`MCPIdentityTokenExpiredException`** + clock-skew handling for the user-token-expired-mid-loop case.

## Doc/PRD corrections to fold in (sections to rewrite)

- Replace "authorization / zero-trust control plane" → "attribution / tamper-evident identity trail."
- **Stdio section:** delete the "buffer saturation / 8-byte ticket" rationale (a few-KB JWT does not
  saturate pipes; the ticket reintroduces exactly the out-of-process state we now own properly). For
  local stdio the server is a subprocess the host spawned (OS is the trust boundary); the sidecar is
  the answer for both signing and local verification.
- **Revocation:** stop presenting short TTL as revocation. Attribution doesn't need synchronous
  revocation; if a real kill-switch is wanted later it's a separate enforcement feature.
- **Key custody:** document the sidecar model; note TPM/HSM as an optional high-assurance profile
  (hardens key *extraction*, which is not the dominant threat — false attribution is).
- **Latency/metrics:** mark `<2ms`/`<1.5%`/`>99.99%` as aspirations; the realistic path includes a
  per-task STS round-trip and per-call sidecar sign.
- **Multi-hop:** build on RFC 8693 `act` nesting now (real RFC); track Transaction Tokens (still a
  draft, ~Dec 2026) as the convergence target.

## MVP slice (smallest demonstrable proof of the kernel)

End-to-end on one machine with SPIRE running locally:
`IdentityClientSession` → sidecar (real X.509-SVID + JWT-SVID from local SPIRE; per-task RFC 8693
exchange against a stub STS) → signed `_meta` on a real `tools/call` → reference verifier on a sample
MCP server confirms the assertion AND recomputes the args hash → record lands in a hash-chained sink.
Demonstrate the four properties: (a) credentials never in LLM context, (b) tamper a logged arg →
verifier rejects, (c) lift a block onto another call → verifier rejects, (d) kill the agent process →
sidecar's independently-shipped record still present.

## Verification

- Unit: assertion builder, hash/nonce/ts, sidecar UDS peer-cred rejection, verifier accept/reject paths.
- Integration: real local SPIRE Workload API issues SVIDs; verify JWT-SVID validates against the
  trust bundle; verify a tampered `args` and a replayed block are both rejected.
- Property/negative tests for the four MVP claims above (esp. forge-resistance and suppression-resistance).
- DX smoke test: the PRD's example flow runs with ≤ the promised wrapping ceremony.

## Open items to settle during build (tracked, not blocking the plan)

- Exact `_meta` key string + version scheme; verifier's nonce/replay window + ts skew tolerance.
- Sidecar signing key choice: X.509-SVID key (default) vs sidecar-managed key; rotation on SVID refresh.
- Sink wire format + auth to the off-host endpoint; batching vs per-call shipping.
- `act_token` granularity (per-task confirmed) and how sub-agent spawn extends the `act` chain.
