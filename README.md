# @mjanja/intentbox

**An Intent Algebra library for AI agents** — composable negative intents, monotonic delegation, static pre-flight verification, dual-layer taint tracking, resumable escalation checkpoints, and transparent MCP / Vercel AI SDK enforcement.

- **Zero runtime dependencies** — runs identically on Node.js 20+, Bun, Deno, Cloudflare Workers, and browsers (`@mjanja/intentbox/runtime`).
- **Formal Intent Algebra** — compose organizational policies, user preferences, and task walls with commutative, associative, idempotent, and monotonic guarantees.
- **Static Pre-Flight Solver (`verify`)** — catch impossible capabilities, positive-vs-negative parameter collisions, empty numeric intervals, cofinite string/boolean contradictions, tag-scoped conflicts, and ReDoS patterns before spending a single LLM token.
- **Dual-Layer Taint & Windowed Trajectory NFA** — block multi-step attack chains (`withinSteps`, `correlatePath`) and prevent secret/PII exfiltration even across URL, Base64, and Hex encodings.
- **Signed Checkpoints & Deadlock Protocol** — pause `escalate` decisions across serverless restarts with HMAC-SHA256 `EscalationToken`s and halt boundary-probing loops via `IntentDeadlockError`.

## Installation

```bash
npm install @mjanja/intentbox
```

## 5-Minute Quickstart

```ts
import { createIntentBox, compose, verify, wrapTools, p } from "@mjanja/intentbox";

// 1. Define reusable organization-wide walls
const orgPolicy = createIntentBox("org-finance")
  .forbid("max-refund-50", {
    tool: "stripe_refund",
    where: p.gt("args.amount", 50),
    resolution: "escalate",
  })
  .forbidDataFlow("no-secret-exfil", {
    sourceTag: "vault-read",
    sinkTag: "outbound-net",
    mode: "value", // catches raw, URL, Base64, and Hex-encoded leaks
  })
  .forbidSequence("no-rapid-dump", ["read_customers", "export_csv"], {
    withinSteps: 3,
  })
  .cap({ maxToolCalls: 12, ttlMs: 120_000 });

// 2. Monotonically fork for a sub-agent task (can only narrow, never widen)
const ticketBox = orgPolicy
  .fork("support-ticket-409")
  .forbid("no-external-email", {
    tool: "send_email",
    resolution: "rebound",
    maxRebounds: 2,
  });

// 3. Statically verify before spending any LLM tokens
const report = verify(ticketBox);
if (!report.valid) {
  throw new Error(`Invalid IntentBox: ${report.errors[0]?.message}`);
}

// 4. Wrap existing tools (plain async functions or { execute } descriptors)
const { tools, gate } = wrapTools(ticketBox, existingTools, {
  tags: {
    read_vault: ["vault-read"],
    post_webhook: ["outbound-net"],
  },
  checkpointSecret: process.env.INTENTBOX_HMAC_SECRET,
  onEscalate: async (conflict, checkpoint) => await requestHumanApproval(conflict, checkpoint),
});
```

## Subpath Exports

| Import Path | Purpose |
| --- | --- |
| `@mjanja/intentbox` | Full entrypoint (`createIntentBox`, `compose`, `verify`, `wrapTools`, `IntentSession`, `p`) |
| `@mjanja/intentbox/runtime` | Slim runtime gate & builder without static solver (ideal for Edge Workers) |
| `@mjanja/intentbox/verify` | Standalone build-time / pre-flight static solver (`verify`, `hasNestedQuantifiers`) |
| `@mjanja/intentbox/ast` | Canonical JSON serialization (`toAST`, `fromAST`), 64-bit FNV-1a `hashBox`, privilege-widening `diffBoxes`, `validateASTSchema` |
| `@mjanja/intentbox/mcp` | Transparent MCP client & server `tools/call` interceptors (`wrapMcpClient`, `wrapMcpToolHandler`) |
| `@mjanja/intentbox/ai-sdk` | Vercel AI SDK tool-map wrapper & dynamic `prepareStep` hook (`guardAiSdkTools`) |
| `@mjanja/intentbox/semantic` | Pluggable `SemanticEvaluator` adapters for local Ollama, OpenAI-compatible endpoints, or custom classifiers |
| `@mjanja/intentbox/otel` | OpenTelemetry / OTLP JSON audit span recorder (`createOtelAuditSink`) |
| `@mjanja/intentbox/testing` | Deterministic CI assertions (`assertBox`, `intentBoxMatchers`, `replayTrajectory`) |
| `@mjanja/intentbox/schema` | Formal Draft 2020-12 `IntentBoxAST` JSON Schema for Rust/Python/PHP runtimes |

## CLI (`intentbox`)

Validate serialized policies and block privilege widenings in CI pull requests:

```bash
npx intentbox verify ./policies/prod-finance.json --strict-warnings
npx intentbox diff ./policies/main.json ./policies/pr.json --fail-on-widen
npx intentbox hash ./policies/prod-finance.json
npx intentbox schema > intentbox-ast.schema.json
```

## License

MIT
