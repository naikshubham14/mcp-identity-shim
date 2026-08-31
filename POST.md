# Your AI agent's audit log is signed by the thing it's auditing

*Why in-process "tamper-evident" agent logs fail their own threat model, and a working fix: out-of-process, request-bound signatures for MCP tool calls.*

---

There's a wave of open-source tools right now offering "tamper-evident audit trails for AI agents": hash-chained records of every tool call, HMAC-signed, pitched at compliance teams worried about what their autonomous agents are doing. The pitch is right. The mechanism, in most of them, is broken in a way that matters.

**The key that signs the log lives in the same process as the agent being logged.**

## The threat model everyone claims and nobody meets

Why do you want a tamper-evident agent audit trail in the first place? Because you don't fully trust the agent. An LLM agent is one prompt injection away from doing something its operator never intended — that's the whole reason "what did the agent do, exactly, on whose behalf?" is a question security teams ask.

So the threat model is, explicitly: **the agent process may be compromised.**

Now look at the standard implementation. The agent runtime imports an audit library. The library holds an HMAC key (or worse, just computes unsalted hashes). Every tool call gets a hash-chained, "signed" record appended to a local file.

If the agent process is compromised — the one scenario the log exists for — the attacker is *inside the process that holds the signing key*. They can:

1. **Forge**: mint valid-looking records attributing actions to anyone.
2. **Rewrite**: recompute the entire hash chain after editing history. A hash chain without an external trust anchor is just a linked list with extra steps.
3. **Suppress**: not write the record at all.

The chain verifies perfectly afterward. That's not tamper *evidence*, it's tamper *decoration*. You've built a black box recorder that the pilot can edit mid-flight.

## What the property actually requires

The property you want is:

> *A compromised agent cannot impersonate another principal, cannot alter or delete its history, and cannot prevent its actions from being recorded.*

(Note what it doesn't say: it doesn't stop the agent from doing authorized-but-malicious things. Attribution is not enforcement. More on that honesty later.)

Working backward from the property, three things are forced:

- **The signing key must live outside the agent process.** Otherwise forging is trivial.
- **The signature must cover the specific request** — tool name, an argument hash, a nonce, a timestamp. Otherwise a valid signature can be lifted off one call and attached to another, and "signed" means nothing.
- **The record must leave the host through a path the agent doesn't control, before the agent gets its signature back.** Otherwise suppression is trivial.

None of the in-process loggers do any of these. So I built the version that does, for MCP (Model Context Protocol) tool calls: [mcp-identity-shim](https://github.com/naikshubham14/mcp-identity-shim).

## The architecture: three processes, one trust boundary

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

The agent process holds **zero key material**. It computes only public values (SHA-256 of the canonicalized arguments, a UUID nonce, an RFC 3339 timestamp) and asks a sidecar daemon — running under a separate UID, reachable only over a Unix domain socket with peer-credential checks — to sign. The sidecar writes the record to a hash-chained sink *before* returning the signature, so the agent never gets a signed assertion whose record it could still suppress.

Two identities get bound into every call:

- **Which machine/workload?** A SPIFFE JWT-SVID, signed by the SPIRE server. The workload never holds that signing key, so machine identity is unforgeable even by the sidecar.
- **On whose behalf?** An OAuth 2.0 Token Exchange (RFC 8693) `act_token`: `sub` = the human user, `act.sub` = the agent's SPIFFE ID. "Agent X acting for Alice," minted per task, with standard nesting for sub-agent chains.

## The subtle part: why a *second* signature exists

If SPIRE already gives you a server-signed JWT-SVID, why not put the request hash inside it and be done?

Because **the SPIFFE Workload API doesn't let a workload add custom claims to a JWT-SVID** — you get `sub` and `aud`, that's it. The per-request binding (`args_sha256`, `nonce`, `ts`) has nowhere to live in the SVID.

So request-binding requires a second signature over the full assertion — and that signing key must be one the agent process can't extract. SPIRE *does* deliver the X.509-SVID private key to the workload. The move that makes the whole design work: **make the sidecar the SPIFFE workload**, not the agent. The sidecar holds the X.509 key and signs; the agent is a keyless requester. That's the load-bearing correction, and it's why this can't be a pip-installable library that runs inside your agent — the process boundary *is* the security property.

The signed assertion rides along in the MCP request's `_meta` (under a spec-conformant reverse-DNS key), where a server-side verifier can recompute the args hash and check the signature. But `_meta` has no propagation guarantee in the MCP spec — servers may strip it — so the off-host sink, not `_meta`, is the source of truth.

```jsonc
"_meta": {
  "dev.mcpshim/identity": {
    "v": "1",
    "jwt_svid": "<SPIRE-signed: proves WHICH workload>",
    "act_token": "<RFC 8693: agent acting-for Alice>",
    "req": { "tool": "enterprise_db_query", "args_sha256": "…", "nonce": "…", "ts": "…" },
    "sig": "<sidecar signature over everything above>"
  }
}
```

## Proof, not vibes

The repo's property tests exercise the four claims directly:

- **Tamper**: change one byte of the arguments after signing → the verifier recomputes `args_sha256` and rejects.
- **Lift/replay**: take a valid assertion and attach it to a different tool call → signature covers `(tool, args_sha256, nonce, ts)` → reject. Stale timestamps outside the freshness window → reject.
- **Suppress**: kill the agent process after the tool call → the sidecar's independently-shipped record is still in the chain.
- **Leak**: grep everything the LLM ever sees — no key, SVID, or token appears. Credentials are attached after generation, out of process. A prompt-injected agent can't leak what was never in its context.

## What this explicitly does not do

This is attribution, not enforcement. The shim never denies a call. A prompt-injected agent invoking a tool it's *genuinely authorized* to call, with malicious arguments, sails through — faithfully attributed. There's no policy engine, no revocation kill-switch, no guardrails. Short token TTLs limit exposure windows; they are not revocation.

I think stating that plainly matters, because the failure mode of this product category is overclaiming. An unforgeable, unsuppressible record of *who did what on whose behalf* is what incident response and auditors actually need — provided it's actually unforgeable. Everything in the design serves that one property.

## Status and an ask

The kernel works end-to-end today — real Ed25519 signatures, real UDS sidecar, real hash chain, ~300 tests including the negative properties above — against **stub** SPIFFE and STS backends. Real SPIRE integration (py-spiffe), a real RFC 8693 STS client, verifier-side SVID validation, and nonce replay tracking are wired-but-TODO. It's an alpha proving the design, not a deployable product.

Which is fine, because the more interesting conversation is happening in standards: IETF work on agent identity (AIMS, WIMSE, Transaction Tokens) and the MCP spec community are converging on exactly this SPIFFE + token-exchange pattern right now. What I haven't seen anywhere is the request-bound, out-of-process signing piece — the part that makes agent audit logs mean something under the threat model they're sold against.

If you're working on agent identity, MCP security, or you ship one of the in-process audit loggers I just insulted: the code is at [https://github.com/naikshubham14/mcp-identity-shim], and I'd genuinely like to be told what I got wrong.
