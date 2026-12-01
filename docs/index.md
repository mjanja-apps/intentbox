# IntentBox Developer Documentation

Welcome to the engineering documentation for **`@mjanja/intentbox`**—a zero-dependency TypeScript Intent Algebra library for enforcing composable operational boundaries around AI agents.

---

## Documentation Map

| Guide | What You Will Learn |
| --- | --- |
| [**1. Intent Algebra, Builder & Predicate DSL**](./intent-algebra.md) | The 5-tier Dominance Lattice, `createIntentBox`, `compose()` algebraic laws, monotonic sub-agent `fork()`, conditional `when()` tripwires, temporal/resource caps, and the `p.*` Dual Predicate DSL. |
| [**2. Static Pre-Flight Verification (`verify`)**](./static-verification.md) | How `verify(box)` proves capability satisfiability, 1D numeric intervals, cofinite string/boolean sets, tag-scoped rules, tiered escalation ladders, and ReDoS safety in `< 1 ms`. |
| [**3. Runtime Gate, Taint Engine & Signed Checkpoints**](./runtime-taint-and-checkpoints.md) | Inside `IntentSession` / `IntentGate`, `wrapTools()`, `abort`/`escalate`/`rebound` → `deadlock` state machines, windowed & correlated trajectory NFAs, encoded secret exfiltration detection, and HMAC-SHA256 `EscalationToken` pause/resume. |
| [**4. Ecosystem Integrations**](./integrations.md) | Production guides for `@mjanja/intentbox/mcp` (MCP v1 & v2), `@mjanja/intentbox/ai-sdk` (Vercel AI SDK), `@mjanja/intentbox/semantic` (Ollama & OpenAI-compatible verifiers), `@mjanja/intentbox/otel` (OpenTelemetry), and `@mjanja/intentbox/testing` (Vitest/Jest). |
| [**5. Portable AST, CLI & Cross-Language Schema**](./ast-cli-and-portability.md) | Canonical serialization, 64-bit FNV-1a structural hashing, `diffBoxes()` privilege-widening detection, `npx intentbox` CLI commands, GitHub Actions CI gating, and cross-language conformance vectors. |
| [**6. Complete API Reference**](./api-reference.md) | Exhaustive reference for every exported function, class, interface, option, and error type across all 10 package subpaths. |

---

## Core Design Principles

### 1. Enforcement Lives Outside the Model's Prompt
System prompts guide *intent*; they cannot enforce *security*. `@mjanja/intentbox` intercepts tool calls deterministically at the execution boundary—after the model emits a proposed tool call and before any side-effecting function executes. Even a completely jailbroken model cannot bypass an IntentBox hard negative intent.

### 2. Intents Are Immutable Algebraic Values
Every builder call (`.forbid()`, `.cap()`, `.when()`, `.fork()`) returns a **deeply frozen** new `IntentBox` instance backed by a normalized JSON Intermediate Representation (`IntentBoxAST`). Mutating internal arrays or maps at runtime throws a `TypeError`.

### 3. Five-Stage Runtime Evaluation Pipeline
When an agent invokes a wrapped tool, `IntentSession` (`IntentGate`) executes five ordered stages:

```mermaid
sequenceDiagram
    participant Agent as LLM / Agent Loop
    participant Gate as IntentSession (Gate)
    participant Sem as SemanticEvaluator (Optional)
    participant Tool as Underlying Tool Function

    Agent->>Gate: Proposed Tool Call (toolName, args)
    Note over Gate: Pre-Flight: Evaluate matching when() tripwires
    Note over Gate: Stage 1 (Tier 3): Check TTL, maxToolCalls, maxCostUsd, blockedWindows & allowlist
    Note over Gate: Stage 2 (Tier 1a): Evaluate deterministic action predicates (< 0.2 ms)
    Note over Gate: Stage 3 (Tier 1b): Advance windowed/correlated Sequence NFA & scan Taint Fingerprints
    alt Blocked at Stage 1–3
        Gate-->>Agent: Abort / Escalate Checkpoint / Structured Rebound / Deadlock (0 LLM verifier tokens spent)
    else Passed Deterministic Stages & Semantic Rule Matches
        Gate->>Sem: Evaluate natural-language prohibition statement
        Sem-->>Gate: { violated, confidence, explanation }
        alt Violated
            Gate-->>Agent: Abort / Escalate / Rebound / Deadlock
        else Permitted
            Gate->>Tool: Execute real tool(args)
            Tool-->>Gate: Tool return value
            Note over Gate: Stage 5: Append immutable AuditEvent & fingerprint sensitive outputs in TaintTracker
            Gate-->>Agent: Tool return value
        end
    else Passed Deterministic Stages (No Semantic Rules)
        Gate->>Tool: Execute real tool(args)
        Tool-->>Gate: Tool return value
        Note over Gate: Stage 5: Append immutable AuditEvent & fingerprint sensitive outputs in TaintTracker
        Gate-->>Agent: Tool return value
    end
```

### 4. Subpath Modularity & Zero Dependencies
Every subpath in `@mjanja/intentbox` has **zero runtime dependencies**:
- Deploying to latency-critical Cloudflare Workers or edge functions? Import `@mjanja/intentbox/runtime` to exclude the static solver and JSON Schema definitions from your worker bundle.
- Running policy validation in a CI build step? Run `npx intentbox verify` or import `@mjanja/intentbox/verify`.
- Wrapping third-party MCP servers or Vercel AI SDK agents? Import `@mjanja/intentbox/mcp` or `@mjanja/intentbox/ai-sdk`.
