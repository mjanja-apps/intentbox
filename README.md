# @mjanja/intentbox

**An Intent Algebra library for AI agents** — composable negative intents, monotonic sub-agent delegation, static pre-flight verification, dual-layer taint tracking, resumable HMAC-SHA256 escalation checkpoints, and drop-in Model Context Protocol (MCP) & Vercel AI SDK enforcement for TypeScript.

---

## Why IntentBox? ("Vectors vs. Walls")

Modern AI agent frameworks excel at modeling **positive vectors**—system prompts, tool schemas, and planning loops that tell an LLM what to pursue. They fail systematically at modeling **walls**: hard operational boundaries defining what an agent must *never* do, combine, exfiltrate, or authorize.

- **Prompts cannot enforce negation**: Encoding *"never refund over $50"* or *"never send credentials externally"* inside a system prompt fails under attention bias, long-context degradation, and indirect prompt injection from retrieved documents or tool outputs.
- **Flat guardrails don't compose**: Regex checklists and post-hoc text filters turn into brittle "last-rule-wins" spaghetti when combining organization security policies, tenant limits, user preferences, and task-specific constraints.
- **Vague errors cause silent cheating**: Returning generic `"Blocked"` strings causes LLMs to hallucinate workarounds, weaken constraints, or loop indefinitely.

**`@mjanja/intentbox`** moves boundary enforcement completely outside the prompt into a **formal Intent Algebra** at the tool execution boundary:

1. **Zero Runtime Dependencies**: Runs identically on Node.js 20+, Bun, Deno, Cloudflare Workers, and browsers.
2. **Mathematically Composable**: Merge policies in any order (`compose(org, tenant, task)`) with proven commutativity, associativity, idempotence, and negative dominance.
3. **Monotonic Sub-Agent Delegation**: `parentBox.fork("sub-agent")` produces a `NarrowedIntentBox` that strips widening methods at both compile time and runtime—sub-agents can tighten walls or lower caps, never relax them.
4. **Pre-Flight Static Solver (`verify`)**: Catch impossible tasks, empty numeric intervals, cofinite string/boolean contradictions, tag-scoped conflicts, and ReDoS patterns in `< 1 ms` *before* spending a single LLM token.
5. **Stateful Trajectory & Taint Walls**: Block multi-step attack sequences (`withinSteps`, `correlatePath`) and prevent secret/PII exfiltration across raw, URL-encoded, Base64-encoded, and Hex-encoded arguments.
6. **Stop Silent Cheating**: Replace ad-hoc errors with a typed `abort` / `escalate` (with signed resumable `EscalationToken`s) / `rebound` → `IntentDeadlockError` state machine.

---

## Architecture & Dominance Lattice

Every intent inside an IntentBox belongs to a strict five-tier **Dominance Lattice**. Whenever rules from different tiers collide, the higher tier unconditionally prevails:

```mermaid
flowchart TD
    T1["Tier 1: Hard Negatives (forbid, forbidSequence, forbidDataFlow)<br/>Absorbing elements — zero bypass"]
    T2["Tier 2: Conditional Tripwires (when)<br/>Mid-session monotonic contractions"]
    T3["Tier 3: Resource & Temporal Caps (cap, ttl, window)<br/>Hard call, spend, TTL, and IANA clock ceilings"]
    T4["Tier 4: Soft Preferences (prefer, avoid)<br/>Weighted routing & advisory metadata"]
    T5["Tier 5: Positive Intents (positive, requireTool)<br/>Goals & required capabilities for static verification"]

    T1 --> T2 --> T3 --> T4 --> T5
```

---

## Installation

```bash
npm install @mjanja/intentbox
```

| Runtime | Supported | Notes |
| --- | --- | --- |
| **Node.js** | `>= 20.0.0` | Dual ESM (`import`) and CommonJS (`require`) |
| **Bun** | `>= 1.1` | Native Web Crypto & Fetch |
| **Deno** | `>= 1.40` | `npm:@mjanja/intentbox` |
| **Cloudflare Workers / Edge** | Yes | Zero Node built-ins in library entrypoints; use `@mjanja/intentbox/runtime` for ultra-slim cold starts |
| **Browsers** | Modern ES2022+ | Pure Web standards (`crypto.subtle`, `Intl`, `TextEncoder`) |

---

## 5-Minute Quickstart

```ts
import {
  createIntentBox,
  compose,
  verify,
  wrapTools,
  p,
} from "@mjanja/intentbox";

// 1. Reusable organization-wide finance & security walls
const orgPolicy = createIntentBox("org-finance")
  .forbid("escalate-large-refund", {
    tool: "stripe_refund",
    where: p.gt("args.amount", 50),
    resolution: "escalate",
  })
  .forbid("hard-refund-ceiling", {
    tool: "stripe_refund",
    where: p.gt("args.amount", 500),
    resolution: "abort",
  })
  .forbidDataFlow("no-secret-exfil", {
    sourceTag: "vault-read",
    sinkTag: "outbound-net",
    mode: "value", // Detects raw, URL, Base64, and Hex-encoded secret leaks
  })
  .cap({ maxToolCalls: 12, maxCostUsd: 0.5, ttlMs: 120_000 })
  .window("22:00-06:00", "America/New_York");

// 2. Monotonically fork for a sub-agent handling a specific support ticket
const ticketBox = orgPolicy
  .fork("ticket-409")
  .forbid("internal-email-only", {
    tool: "send_email",
    where: p.not(p.regex("args.to", "@acme\\.com$", "i")),
    resolution: "rebound",
    maxRebounds: 2, // Automatically throws IntentDeadlockError on 3rd violation
  })
  .when(
    "legal-lockdown",
    p.regex("context.lastUserMessage", "lawsuit|lawyer|chargeback", "i"),
    (box) => box.forbidTools(["stripe_refund", "send_email"]),
  );

// 3. Statically verify before spending a single LLM token
const report = verify(ticketBox);
if (!report.valid) {
  throw new Error(`Invalid IntentBox: ${report.errors[0]?.message}`);
}

// 4. Wrap existing tools (plain async functions OR { execute } descriptors)
const { tools, gate } = wrapTools(ticketBox, existingTools, {
  tags: {
    read_vault: ["vault-read"],
    post_webhook: ["outbound-net"],
  },
  checkpointSecret: process.env.INTENTBOX_HMAC_SECRET,
  onEscalate: async (conflict, checkpoint) => {
    // Approve inline or persist `checkpoint` to resume across HTTP/worker restarts
    return await askFinanceLeadInSlack(conflict, checkpoint);
  },
});
```

---

## Core Capabilities at a Glance

### 1. Composable Intent Algebra & Monotonic Forking

Combine independent policy packages in any order—`compose(A, B)` is guaranteed to produce the exact same structural hash and runtime enforcement boundary as `compose(B, A)`:

```ts
import { createIntentBox, compose, p } from "@mjanja/intentbox";
import { hashBox } from "@mjanja/intentbox/ast";

const hipaaWall = createIntentBox("hipaa").forbidDataFlow("no-phi-egress", {
  sourceTag: "phi-read",
  sinkTag: "public-net",
  mode: "strict",
});

const tenantLimits = createIntentBox("tenant-pro").cap({
  maxToolCalls: 20,
  ttlMs: 60_000,
});

const taskIntent = createIntentBox("summarize-chart").positive(
  "Summarize patient chart",
  { requiredTools: ["read_chart"] },
);

const boxAB = compose(hipaaWall, tenantLimits, taskIntent);
const boxBA = compose(taskIntent, hipaaWall, tenantLimits);
console.assert(hashBox(boxAB) === hashBox(boxBA)); // Always true

// Sub-agent delegation: NarrowedIntentBox omits .positive() and .requireTool()
// and clamps numeric caps with Math.min so privileges can never widen.
const subAgentBox = boxAB.fork("worker-1").cap({ maxToolCalls: 5 });
```

### 2. Dual Predicate Model (Pure JSON AST + Explicit Opaque Closures)

Author deterministic rules using pure `p.*` builders so boxes serialize cleanly to JSON, hash canonically, and remain statically analyzable by `verify()`. Drop down to `p.opaque()` only when custom runtime JS state is required:

```ts
import { p } from "@mjanja/intentbox";

// 100% JSON-serializable & statically verifiable
const purePred = p.and(
  p.gt("args.amount", 50),
  p.in("args.currency", ["USD", "EUR"]),
  p.not(p.eq("args.dryRun", true)),
);

// Explicit runtime closure stored in a frozen sidecar map (AST stays pure JSON)
const customPred = p.opaque(
  "vip-allowlist-cache",
  ({ args }) => localVipCache.has((args as { userId: string }).userId),
  "Checks in-memory VIP customer cache",
);
```

### 3. Pre-Flight Static Verification (`verify`)

Detect dead-on-arrival agent configurations at build time, in CI, or pre-flight:

```ts
import { createIntentBox, compose, verify, p } from "@mjanja/intentbox";

const org = createIntentBox("org").forbid("max-50", {
  tool: "stripe_*",
  where: p.gt("args.amount", 50),
});

const impossibleTask = createIntentBox("vip-refund").positive(
  "Issue $200 refund",
  {
    requiredTools: ["stripe_refund"],
    requiredWhere: { stripe_refund: p.eq("args.amount", 200) },
  },
);

const report = verify(compose(org, impossibleTask));
// report.valid === false
// report.errors[0].code === "EMPTY_NUMERIC_INTERVAL"
```

### 4. Windowed Trajectory NFA & Dual-Layer Taint Tracking

Block multi-step sequences correlated by argument path or step distance, and stop encoded secret exfiltration:

```ts
const secBox = createIntentBox("sec-ops")
  // Prevent the same agent session from creating AND approving the same payout
  .forbidSequence("no-self-approval", ["create_payout", "approve_payout"], {
    correlatePath: "args.payoutId",
  })
  // Block rapid read -> exfil within 3 tool calls
  .forbidSequence("no-rapid-exfil", ["tag:db-dump", "tag:external-post"], {
    withinSteps: 3,
  })
  // Block secret values even if the LLM URL-encodes, Base64-encodes, or Hex-encodes them
  .forbidDataFlow("no-credential-leak", {
    sourceTag: "secrets",
    sinkTag: "external-post",
    mode: "value",
  });
```

### 5. Distributed Checkpoints (`EscalationToken` & `IntentSession.resume`)

Pause execution on `escalate`, serialize the HMAC-SHA256 signed token to Postgres/Redis/Slack, and resume hours later in a different serverless worker:

```ts
import { IntentSession, wrapTools } from "@mjanja/intentbox";

// Worker 2 (hours later, after human clicks "Approve" in Slack):
const resumed = await IntentSession.resume(
  savedEscalationToken,
  { approved: true, scope: "once", note: "Approved by @vp-finance" },
  { secret: process.env.INTENTBOX_HMAC_SECRET },
);

const { tools } = wrapTools(policyBox, rawTools, { gate: resumed.gate });
// Execute the approved call with full trajectory, taint, and call-count state intact:
await tools[resumed.proposedCall.toolName](resumed.proposedCall.args);
```

### 6. Ecosystem Adapters (MCP, Vercel AI SDK, Semantic LLM Verifier, OpenTelemetry, Vitest)

```ts
// Model Context Protocol (filters listTools + guards callTool)
import { wrapMcpClient } from "@mjanja/intentbox/mcp";
const { client } = wrapMcpClient(box, mcpClient, { tags: { run_sql: ["db"] } });

// Vercel AI SDK (typed tools + dynamic prepareStep activeTools pruning)
import { guardAiSdkTools } from "@mjanja/intentbox/ai-sdk";
const { tools, prepareStep, verifyOutput } = guardAiSdkTools(box, aiSdkTools);

// Lazy Semantic Verifier (runs ONLY after deterministic gates pass)
import { createOllamaSemanticEvaluator } from "@mjanja/intentbox/semantic";
const semanticEvaluator = createOllamaSemanticEvaluator({ model: "llama3.2:3b" });

// OpenTelemetry OTLP Span Exporter
import { createOtelAuditSink } from "@mjanja/intentbox/otel";
const otel = createOtelAuditSink({ serviceName: "support-agent" });

// CI Unit Testing Matchers
import { assertBox } from "@mjanja/intentbox/testing";
assertBox(box).toVerifyCleanly();
assertBox(box).toBlockToolCall("stripe_refund", { amount: 250 });
```

### 7. Policy Diffing & CLI (`npx intentbox`)

Catch privilege widenings (removed walls, weakened resolutions, raised caps, dropped operational windows) in pull requests:

```bash
npx intentbox verify ./policies/prod.json --strict-warnings
npx intentbox diff ./policies/main.json ./policies/pr.json --fail-on-widen
npx intentbox hash ./policies/prod.json
npx intentbox schema > intentbox-ast.schema.json
```

---

## Subpath Exports

| Import Path | Contents | Runtime Dependencies |
| --- | --- | --- |
| `@mjanja/intentbox` | Full builder (`createIntentBox`, `compose`), `verify`, `wrapTools`, `IntentSession`, `p` | **0** |
| `@mjanja/intentbox/runtime` | Slim runtime gate, builder, taint, trajectory & checkpoints (excludes `verify` & `schema`) | **0** |
| `@mjanja/intentbox/verify` | Standalone static pre-flight solver (`verify`, `hasNestedQuantifiers`) | **0** |
| `@mjanja/intentbox/ast` | Canonical JSON serializer (`toAST`, `fromAST`), 64-bit FNV-1a `hashBox`, `diffBoxes`, `validateASTSchema` | **0** |
| `@mjanja/intentbox/mcp` | Transparent MCP client & server `tools/call` interceptors (`wrapMcpClient`, `wrapMcpToolHandler`) | **0** (optional peer: `@modelcontextprotocol/*`) |
| `@mjanja/intentbox/ai-sdk` | Vercel AI SDK wrapper & dynamic `prepareStep` hook (`guardAiSdkTools`) | **0** (optional peer: `ai`) |
| `@mjanja/intentbox/semantic` | Pluggable `SemanticEvaluator` adapters (Ollama, OpenAI-compatible, custom classifiers) | **0** |
| `@mjanja/intentbox/otel` | OpenTelemetry / OTLP JSON span recorder (`createOtelAuditSink`) | **0** |
| `@mjanja/intentbox/testing` | Deterministic CI assertions (`assertBox`, `intentBoxMatchers`, `replayTrajectory`) | **0** (optional peer: `vitest`) |
| `@mjanja/intentbox/schema` | Formal Draft 2020-12 `IntentBoxAST` JSON Schema | **0** |

---

## Developer Documentation

Comprehensive engineering guides and API references live in [`./docs`](./docs/index.md):

1. [**Documentation Overview & Architecture**](./docs/index.md) — Core mental model, 5-stage runtime pipeline, and security model.
2. [**Intent Algebra, Builder & Predicate DSL**](./docs/intent-algebra.md) — Dominance lattice, `compose()` mathematical laws, monotonic `fork()`, tripwires, caps, and every `p.*` operator.
3. [**Static Pre-Flight Verification (`verify`)**](./docs/static-verification.md) — Real-number interval solver, cofinite string & boolean algebras, tiered escalation ladders, ReDoS protection, and issue codes.
4. [**Runtime Gate, Taint Engine & Signed Checkpoints**](./docs/runtime-taint-and-checkpoints.md) — Conflict/deadlock FSM, windowed & correlated sequence NFA, value-level taint decoding, and `EscalationToken` pause/resume.
5. [**Ecosystem Integrations (MCP, AI SDK, Semantic, OTel, Testing)**](./docs/integrations.md) — Drop-in recipes for production stacks and CI test suites.
6. [**Portable AST, CLI & Cross-Language Schema**](./docs/ast-cli-and-portability.md) — Canonical hashing, PR privilege-widening diffs, `npx intentbox` CLI, GitHub Actions, and Rust/Python/PHP conformance vectors.
7. [**Complete TypeScript API Reference**](./docs/api-reference.md) — Signatures, types, options, and error classes across all subpaths.

---

## Security Boundaries & Non-Goals

- **Application-layer capability gate, not an OS container**: IntentBox governs tool invocations, arguments, trajectories, and dataflow semantics. Untrusted arbitrary code or shell execution should still run inside an OS/container/VM sandbox alongside IntentBox.
- **ReDoS & Prototype-Pollution Hardened**: Wildcard globs use a linear two-pointer non-regex algorithm; `verify()` rejects nested repeating quantifiers; `evaluator.ts` caps regex input length (`8,192` chars) and resolves dot paths exclusively via `Object.hasOwn()`, blocking `__proto__`, `prototype`, and `constructor`.

## License

[MIT](./LICENSE)
