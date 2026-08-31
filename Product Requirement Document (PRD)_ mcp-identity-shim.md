# **Product Requirement Document (PRD): mcp-identity-shim**

**Document Version:** 2.0.0
**Status:** Draft for Architecture Review
**Author:** Strategic Product Engineering Group
**Target Ecosystems:** Model Context Protocol (MCP), SPIFFE/SPIRE, OAuth 2.0 Token Exchange (RFC 8693), OIDC

> **What changed since v1.0.0 (read this first).** v1 framed the product as a "zero-trust
> authorization control plane." After an engineering + product stress-test and verification against
> the source specifications (MCP 2025-11-25, SPIFFE/SPIRE, RFC 8693, the Transaction Tokens draft, and
> the MCP Python SDK), the scope has been corrected to what the design can actually and honestly
> deliver: **auditable attribution**, not enforcement. The shim produces a tamper-evident,
> cryptographically-bound record of *which agent, acting on whose behalf,* made each tool call. It does
> **not** deny calls. Three architectural corrections (an out-of-process signer, request-bound
> signatures, and an off-host sink) and several deleted/over-stated claims from v1 are reflected
> throughout. Sections that materially changed are tagged **[Revised v2]**.

## **1. Executive Summary & Problem Statement**

The proliferation of autonomous AI agents using Anthropic's Model Context Protocol (MCP) has created a
new class of actor inside the enterprise. Agents execute tools, query databases, browse internal
repositories, and hit third-party APIs at machine speed. To existing firewalls, API gateways, and IAM
systems, these agents appear as largely untracked, highly privileged Non-Human Identities (NHIs).

Enterprises cannot reliably answer two foundational questions about agentic tool calls *after the
fact*: **Who was the agent?** (machine attestation) and **on whose behalf was it acting?**
(delegation). When an incident occurs — a data export, a destructive query, a credential exposure —
there is no tamper-evident record tying the specific tool call to a specific, attested workload and a
specific delegated user. Security teams block agent deployments because they cannot produce this
audit trail for compliance (SOC 2, ISO 27001, HIPAA) or forensics, and because prompt-injection can
trick an LLM into leaking raw credentials it has in its context.

The **mcp-identity-shim** addresses this with a deliberately narrow, defensible capability: it
produces a **tamper-evident attribution record for every MCP tool call**, binding an attested machine
identity (SPIFFE SVID) and a delegated user identity (via OAuth 2.0 Token Exchange) to the exact
request, signed *outside* the agent's process so a compromised agent cannot forge or suppress it — and
it keeps all credentials entirely out of the LLM's context window. It builds on existing standards
rather than inventing identity formats, and it does not require rewriting agent orchestration logic.

## **2. Goals & Non-Goals**

### **2.1 Goals**

* **Per-Call Attribution:** Produce a signed, request-bound assertion for each `tools/call` recording
  the attested machine identity and the delegated user identity.
* **Non-Repudiation Under Compromise:** Ensure that a compromised agent process **cannot impersonate
  another principal, cannot alter or delete its history, and cannot prevent its actions from being
  recorded.** Signing happens out-of-process; records ship to an off-host append-only store.
* **Credential Isolation from the LLM:** Keep all certificates, SVIDs, and tokens out of the LLM
  context window and text-generation runtime.
* **Standards-Based:** Build on SPIFFE JWT-SVIDs, OAuth 2.0 Token Exchange (RFC 8693) `act`-claim
  delegation, and the MCP `_meta` extension point. Track the IETF Transaction Tokens draft as the
  multi-hop convergence target.
* **Low-Friction Integration:** Wrap an MCP client session via a subclass that uses the SDK's existing
  `meta=` parameter — no monkeypatching of the protocol or SDK internals.

### **2.2 Non-Goals**

* Building a new identity provider, certificate authority, or identity registry.
* Modifying the JSON-RPC 2.0 / MCP protocol or the MCP OAuth 2.1 authorization spec.
* **Enforcement / authorization decisions.** The shim does **not** deny tool calls, run a policy
  engine, or act as a Policy Decision Point. *(Explicitly de-scoped from v1.)*
* **Preventing confused-deputy actions.** An injected agent can still invoke a tool it is genuinely
  authorized to call with malicious arguments; the shim faithfully *attributes* that call, it does not
  block it.
* Prompt filtering, guardrails, or semantic monitoring.
* Synchronous credential revocation / kill-switch. *(See §7; short TTLs are not a revocation
  mechanism.)*

## **3. Honest Scope: What We Claim and What We Don't** **[Revised v2]**

**Security property delivered:**

> *A compromised agent cannot impersonate another principal, cannot alter or delete its history, and
> cannot prevent its actions from being recorded — though it can, by definition, perform actions it is
> already authorized to perform.*

| In Scope | Out of Scope |
| :---- | :---- |
| Per-call identity assertion (machine + delegated user) | Denying or enforcing tool calls |
| Request-binding (signature covers tool + args) | A policy engine / Policy Decision Point |
| Out-of-process signing (forge-resistant) | Stopping authorized-but-malicious calls (confused deputy) |
| Off-host, append-only, tamper-evident sink | Prompt filtering / guardrails |
| Credential isolation from the LLM context | Synchronous revocation / kill-switch |
| A reference verifier library | Replacing MCP's OAuth 2.1 transport auth |

This honesty is the point. Attribution that is not enforced is still valuable — it is the audit and
forensic evidence enterprises need — *provided the record is un-forgeable and un-suppressible*. The
entire design is organized around making that one property true.

## **4. Target Personas & Use Cases** **[Revised v2]**

| Persona | Core Pain Point | Value Proposition of the Shim |
| :---- | :---- | :---- |
| **Platform / AI Infrastructure Engineer** *(the installer)* | Builds internal multi-agent platforms (LangGraph, CrewAI) but is blocked by Security because agent tool calls have no audited, attributable trail. Already operates (or can stand up) SPIFFE/SPIRE. | A drop-in client wrapper + sidecar that emits a tamper-evident attribution record per tool call, without rewriting orchestration logic. |
| **Security Engineering / Incident Response** *(the consumer)* | After an incident, cannot prove which attested agent, on whose behalf, executed a specific tool call; existing logs are host-local and forgeable. | A signed, request-bound, off-host record that survives host compromise and supports forensic attribution and compliance evidence. |
| **CISO** *(the sponsor, not the installer)* | Accountable for autonomous agents touching sensitive systems; needs auditability to approve deployments. | Demonstrable, standards-based attribution that satisfies auditors — explicitly *not* sold as prevention. |

> **Note:** v1 cast the CISO as deriving value from "every tool call being cryptographically signed
> and least-privilege scoped." Least-privilege scoping is enforcement and is out of scope. The CISO
> *sponsors*; the platform engineer *installs* (and must stand up SPIRE — see §7 prerequisites).

## **5. Functional Requirements Matrix** **[Revised v2]**

| Req ID | Feature Module | Description | Priority |
| :---- | :---- | :---- | :---- |
| **FR-01** | Workload Attestation | The sidecar connects to the local SPIFFE Workload API (Unix Domain Socket) to obtain an X.509-SVID (key delivered to the workload) and a JWT-SVID (signed by the SPIRE server; key never leaves the server). The **sidecar is the SPIFFE workload**, not the agent process. | P0 |
| **FR-02** | Out-of-Process Signing | A sidecar daemon, running under a separate UID, holds all key material. The agent process can *request* a signature over a request body via UDS but cannot read any key. The sidecar verifies the caller via peer credentials (SO_PEERCRED). | P0 |
| **FR-03** | Request-Bound Assertion | The shim computes `sha256` over the canonicalized tool name + arguments, plus a nonce and timestamp, and the sidecar signs over `(jwt_svid, act_token, req)`. The signature **must** cover the request body to prevent lifting/replay. | P0 |
| **FR-04** | Delegated-User Context | Using OAuth 2.0 Token Exchange (RFC 8693), the sidecar mints an actor token (`sub`=user, `act`=the SVID) representing "agent acting on behalf of user." Minted **per task** and reused across calls; per-call freshness comes from the request-bound signature, not re-exchange. | P1 |
| **FR-05** | JSON-RPC `_meta` Injection | The wrapper injects the assertion under a spec-conformant reverse-DNS `_meta` key (e.g. `dev.mcpshim/identity`) via the MCP SDK's existing keyword-only `meta=` parameter. (Reserved prefixes `mcp` / `modelcontextprotocol` are **not** used.) | P0 |
| **FR-06** | Off-Host Tamper-Evident Sink | The sidecar independently ships each record (hash-chained via `prev_hash`) to an off-host append-only store. This is the source of truth; `_meta` is best-effort because the MCP spec provides **no propagation guarantee**. | P0 |
| **FR-07** | Reference Verifier | A server-side library validates the JWT-SVID against the SPIFFE trust bundle, validates the `act_token`, recomputes `args_sha256`, verifies the sidecar signature, and checks the nonce/timestamp window. | P0 |
| **FR-08** | Async SVID Caching | The sidecar maintains a live Workload API connection, caches short-lived SVIDs, and refreshes them ahead of expiry without blocking the agent loop. | P1 |
| **FR-09** | Mid-Loop Token Expiry Handling | If the delegated user token has expired during a long agent loop, the shim raises `MCPIdentityTokenExpiredException` to the host orchestrator (with clock-skew tolerance), allowing refresh or halt. | P1 |

## **6. High-Level Architecture & Technical Flow** **[Revised v2]**

Three processes, one trust boundary. The agent runtime is treated as the prompt-injection blast
radius and holds **no key material**.

```
┌─ Agent runtime (UNTRUSTED) ───────────────────────────────┐
│  Host app + LLM + MCP ClientSession                        │
│   └─ IdentityClientSession (subclass; overrides call_tool) │
│        • computes args-hash, nonce, ts                      │
│        • requests signature from sidecar ─────UDS──────┐    │
│        • injects signed block into _meta                    │
└─────────────────────────────────────────────────────┼─────┘
                                                        ▼
                    ┌─ Sidecar signer (TRUSTED; separate UID) ─┐
                    │  • IS the SPIFFE workload                 │
                    │  • holds X.509-SVID private key           │
                    │  • fetches SPIRE-signed JWT-SVID          │
                    │  • RFC 8693 token-exchange (per task)     │
                    │  • signs assertion over the request body   │
                    │  • independently ships record off-host     │
                    └──────────────┬─────────────────────────────┘
                                   ▼ append-only, hash-chained
                            Off-host attribution sink
```

**Why the sidecar is load-bearing (verified against the SPIFFE spec):** A SPIRE **JWT-SVID is signed
by the SPIRE server and the workload never holds that signing key** — excellent for un-forgeable
machine identity. But the **Workload API does not let the workload add custom claims** (only
`audience` and `spiffe_id`), so the per-request `args-hash` *cannot* be embedded in the JWT-SVID.
Request-binding therefore requires a *second* signature, over a key the agent process cannot extract.
SPIRE *does* deliver the **X.509-SVID private key to the workload** — so we make the **sidecar the
workload**, and the agent process becomes a key-less requester. This is precisely what makes the
attribution non-repudiable.

**Per-call sequence:**

1. The LLM finalizes a `tools/call`. The shim computes `args_sha256`, a `nonce`, and a `ts`.
2. The shim sends `(tool, args_sha256, nonce, ts)` to the sidecar over UDS. The sidecar verifies the
   caller via peer credentials.
3. The sidecar attaches the cached JWT-SVID and the per-task `act_token`, and signs over the whole
   request body with the X.509-SVID key.
4. The sidecar returns the assertion to the shim **and independently ships the hash-chained record to
   the off-host sink** (so suppression by a compromised agent is detectable).
5. The shim injects the assertion into `_meta` and sends the call. Credentials are appended *after*
   the LLM finished generating, never entering its context.

```jsonc
// Intercepted MCP JSON-RPC 2.0 payload
{
  "jsonrpc": "2.0",
  "method": "tools/call",
  "params": {
    "name": "enterprise_db_query",
    "arguments": { "query": "SELECT * FROM Q3_revenue LIMIT 10;" },
    "_meta": {
      "dev.mcpshim/identity": {
        "v": "1",
        "jwt_svid": "<SPIRE-signed JWT-SVID: proves WHICH workload>",
        "act_token": "<RFC 8693 token; act-claim: agent acting-for user>",
        "req": {
          "tool": "enterprise_db_query",
          "args_sha256": "<hash of canonicalized arguments>",
          "nonce": "<uuid>",
          "ts": "<rfc3339>"
        },
        "sig": "<sidecar signature over (jwt_svid ⊕ act_token ⊕ req)>"
      }
    }
  },
  "id": 1042
}
```

## **7. Detailed Technical Flow & Edge Cases** **[Revised v2]**

| Edge Case / Scenario | Technical Risk | Architectural Mitigation |
| :---- | :---- | :---- |
| **Credential leakage via prompt injection** | An attacker instructs the agent to emit its auth payload into tool arguments. | The shim operates in the **post-generation orchestration layer** and the agent process holds no key material. Credentials are fetched, bound, and appended by out-of-process native code *after* the LLM finalizes generation. The LLM has zero lexical awareness of keys. **(Scope note:** this prevents credential *leakage*; it does not prevent an injected agent from invoking an authorized tool with malicious arguments — that call is *attributed*, not blocked.) |
| **Assertion lifting / replay** | A valid `_meta` block is reattached to a *different* tool call to mis-attribute or replay it. | The sidecar signature **covers the request body** (`tool`, `args_sha256`, `nonce`, `ts`). The verifier recomputes the args hash and rejects any mismatch; the nonce + timestamp window defeats replay. *(This was unaddressed in v1.)* |
| **Forged / suppressed audit record under host compromise** | A compromised agent fabricates a record ("user X did it") or deletes evidence of its own actions. | Signing happens in the **sidecar** (separate UID; agent cannot read the key), so the agent cannot impersonate another principal. The sidecar **independently** ships each record to an **off-host, append-only, hash-chained** sink, so fabrication and suppression are both detectable. |
| **Delegated user token expires mid-loop** | A long multi-step agent loop continues after the user's OIDC token expires. | The shim evaluates token validity each iteration (with clock-skew tolerance) and raises `MCPIdentityTokenExpiredException` to the orchestrator to trigger refresh or halt. |
| **`_meta` stripped by server or intermediary** | The MCP spec provides **no guarantee** that `_meta` is preserved or propagated; a server may silently drop it. | `_meta` is treated as best-effort transport. The **off-host sink shipped by the sidecar is the source of truth** for attribution. The reference verifier can also run server-side where `_meta` is honored. |
| **Local stdio transport** | v1 claimed bulky JWTs would "saturate stdin/stdout buffers" and proposed an 8-byte ticket validated against a local cache. | **Corrected:** a few-KB JWT does not saturate pipes, and the ticket scheme reintroduced exactly the out-of-process state we now own deliberately. For local stdio the server is a subprocess the host spawned — the OS is the trust boundary — so the same sidecar handles both signing and (optionally) local verification. The ticket-reference scheme is **removed.** |
| **Cold-start / handshake latency at swarm scale** | Many sub-agents spinning up trigger concurrent auth handshakes. | The sidecar pre-fetches SVIDs at boot and serves cached SVIDs and the per-task `act_token` from memory; per-call cost is one local UDS round-trip plus a signature, not a network handshake. *(See latency note in §9 — published microsecond targets from v1 are treated as aspirations, not requirements.)* |

**Deployment prerequisite (stated plainly):** the shim requires SPIFFE/SPIRE in the environment
(workload registration entries, trust bundle distribution) and the sidecar running alongside the
agent. The near-term audience is therefore teams already running, or willing to run, SPIRE. "Single
line of code" describes the *wrapper*, not the *deployment*.

## **8. Security & Compliance Architecture** **[Revised v2]**

* **Out-of-process key custody (default):** The sidecar holds the X.509-SVID private key; the agent
  process holds none. **TPM/HSM/enclave** is an optional high-assurance profile — note that it hardens
  key *extraction*, which is not the dominant threat here (the dominant threat is *false attribution*,
  which the sidecar + off-host sink already address).
* **Cryptographic signing:** ECDSA P-256 or Ed25519 for sidecar assertion signatures (low footprint,
  strong non-repudiation). JWT-SVID signing is performed by the SPIRE server.
* **Request-binding:** Signature covers `(jwt_svid, act_token, tool, args_sha256, nonce, ts)`. This is
  the core correctness property, not an enhancement.
* **Short-lived credentials (not a revocation mechanism):** SPIRE JWT-SVID TTLs default to minutes and
  are configurable; the shim caps delegated-user token validity tightly. **Short TTLs limit exposure
  windows; they are explicitly *not* synchronous revocation.** A real kill-switch would be a separate
  enforcement feature outside this PRD.
* **Tamper-evident audit trail:** Records are hash-chained (`prev_hash`) and shipped off-host to an
  append-only store; deletion or back-dating is detectable.
* **Data minimization:** Records contain identity fingerprints, the *hash* of arguments (not raw
  arguments), tool names, timestamps, nonces, and signature status — preserving forensic value while
  meeting GDPR/CCPA minimization. Raw argument payloads are never written to the trail.
* **Standards posture:** Built on RFC 8693 `act`-claim delegation (a published RFC, supporting
  multi-hop chains via nesting) and SPIFFE JWT-SVID. The IETF **Transaction Tokens** draft (in WG last
  call, ~Dec 2026) is the convergence target for end-to-end multi-hop context propagation; we adopt it
  when stable. Complements — does not replace — MCP's OAuth 2.1 transport-level authorization.

## **9. Developer Experience & API Specifications** **[Revised v2]**

The wrapper is a `ClientSession` subclass that uses the MCP Python SDK's existing keyword-only `meta=`
parameter on `call_tool` — no monkeypatching, stable surface area. The sidecar address is the one
required piece of configuration.

```python
# Python SDK integration blueprint
from mcp.client.session import ClientSession
from mcp_identity_shim import IdentityClientSession, UserContext

# 1. Point at the local sidecar signer (which is the SPIFFE workload).
#    The agent process never touches SPIRE sockets or keys directly.
SIDECAR = "unix:///var/run/mcp-identity-shim/signer.sock"

# 2. Capture the delegated user context from the application gateway.
current_user = UserContext(
    oidc_access_token="eyJhbGciOiJSUzI1Ni...",
    user_id="user_948201",
)

async def initialize_secure_agent_session(channel):
    # 3. Wrap the standard session. call_tool is overridden to build the
    #    request body, get an out-of-process signature, and inject _meta.
    async with IdentityClientSession(
        channel,
        sidecar_socket=SIDECAR,
        user_context=current_user,
    ) as session:
        # Orchestration logic is unchanged; identity is appended under the hood.
        response = await session.call_tool(
            "enterprise_db_query",
            arguments={"query": "SELECT * FROM corporate_ledger;"},
        )
        return response
```

> v1's `MCPIdentityWrapper(spiffe_socket_path=...)` pointed the agent process directly at the SPIRE
> socket. That is removed: the agent process must not hold keys, so it talks only to the **sidecar**,
> which owns the SPIFFE Workload API connection.

## **10. Metrics & Future Extensibility** **[Revised v2]**

**Honest performance characterization (targets, not guarantees):**

* The realistic per-call path is: local UDS round-trip to the sidecar + one signature over the request
  body. The per-task path additionally includes one synchronous RFC 8693 token-exchange round-trip to
  an STS (typ. low single-digit ms internally) — amortized across all calls in that task.
* v1's `<2ms` / `<1.5% overhead` / `>99.99%` figures are retained as **aspirational targets** to
  validate empirically, not as committed requirements. The `<2ms` figure only holds on a pure cache
  hit with no token exchange and no synchronous verification.

**Alpha success metrics:**

* Attribution completeness: % of tool calls with a verifiable, request-bound record reaching the sink.
* Forge/suppression resistance: negative-test pass rate (tampered args rejected, lifted blocks
  rejected, killed-agent records still present off-host).
* Integration friction: lines/steps to wrap an existing session; sidecar provisioning steps.

**Future commercialization path:** The OSS shim is the **sensor / data-collection beachhead** — this
fits attribution far better than it fit v1's enforcement framing. A commercial SaaS tier consumes the
off-host attribution stream to provide cross-cluster topology maps of agent interactions, anomaly
detection over historical tool-execution profiles, and (as a distinct, later enforcement product)
administrative controls. Enforcement and revocation are deliberately positioned as *separate* future
products, not implied by this attribution layer.
