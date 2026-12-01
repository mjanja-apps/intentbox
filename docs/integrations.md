# Ecosystem Integrations

`@mjanja/intentbox` ships tree-shakeable, zero-dependency adapters for the major protocols, SDKs, observability pipelines, and test runners in the TypeScript AI stack.

---

## 1. Model Context Protocol (`@mjanja/intentbox/mcp`)

Govern third-party or internal MCP servers **without modifying a single line of MCP server code**. Compatible with both the v2 split packages (`@modelcontextprotocol/client` & `@modelcontextprotocol/server`) and `@modelcontextprotocol/sdk` v1.x.

### Wrapping an MCP Client (`wrapMcpClient`)

```ts
import { createIntentBox, p } from "@mjanja/intentbox";
import { wrapMcpClient } from "@mjanja/intentbox/mcp";

const mcpPolicy = createIntentBox("github-mcp-wall")
  // Unconditionally forbidden tools are automatically hidden from client.listTools()!
  .forbidTools(["delete_repository", "update_branch_protection"])
  // Conditional argument wall on PR merges
  .forbid("no-main-auto-merge", {
    tool: "merge_pull_request",
    where: p.eq("args.base", "main"),
    resolution: "escalate",
  })
  // Prevent reading private repo secrets and posting to public issues
  .forbidDataFlow("no-secret-to-issue", {
    sourceTag: "repo-secrets",
    sinkTag: "public-write",
    mode: "value",
    resolution: "abort",
  });

const { client: guardedMcp, gate } = wrapMcpClient(mcpPolicy, rawMcpClient, {
  filterListTools: true, // Default: true — strips forbidden/non-allowlisted tools from discovery
  tags: {
    get_file_contents: ["repo-secrets"],
    create_issue_comment: ["public-write"],
  },
  onEscalate: async (conflict, checkpoint) => askMaintainerApproval(conflict, checkpoint),
});

// Use `guardedMcp` anywhere a standard MCP Client is expected:
const visibleTools = await guardedMcp.listTools();
const result = await guardedMcp.callTool({
  name: "create_issue_comment",
  arguments: { body: "LGTM!" },
});
```

> **How MCP Rebounds Work**: When a rule resolves with `"rebound"`, `wrapMcpClient` and `wrapMcpToolHandler` return a compliant MCP `CallToolResult` frame (`{ isError: true, content: [{ type: "text", text: JSON.stringify(reboundPayload) }] }`) rather than crashing the JSON-RPC transport—allowing the LLM to self-correct cleanly.

### Wrapping an MCP Server Request Handler (`wrapMcpToolHandler`)

```ts
import { wrapMcpToolHandler } from "@mjanja/intentbox/mcp";

const { handler: guardedCallHandler } = wrapMcpToolHandler(
  mcpPolicy,
  async (request, extra) => {
    return await executeServerTool(request.params.name, request.params.arguments);
  },
);

server.setRequestHandler(CallToolRequestSchema, guardedCallHandler);
```

---

## 2. Vercel AI SDK (`@mjanja/intentbox/ai-sdk`)

`guardAiSdkTools(box, tools, options)` wraps Vercel AI SDK (`ai` v4–v7) tool maps and provides a ready-to-use `prepareStep` hook that syncs user messages into session context and **dynamically prunes `activeTools`** whenever mid-session `when()` tripwires contract the box:

```ts
import { generateText, tool } from "ai";
import { z } from "zod";
import { createIntentBox, p } from "@mjanja/intentbox";
import { guardAiSdkTools } from "@mjanja/intentbox/ai-sdk";

const supportBox = createIntentBox("ai-sdk-support")
  .forbid("refund-limit", {
    tool: "issueRefund",
    where: p.gt("args.amount", 50),
    resolution: "rebound",
  })
  .forbid("no-legal-promises", {
    kind: "semantic",
    statement: "Never admit legal liability or promise unannounced features",
    appliesTo: ["final_response"],
    resolution: "abort",
  })
  .when(
    "lockdown-on-threat",
    p.regex("context.lastUserMessage", "lawsuit|attorney", "i"),
    (b) => b.forbidTools(["issueRefund"]),
  );

const { tools, prepareStep, verifyOutput, gate } = guardAiSdkTools(
  supportBox,
  {
    lookupOrder: tool({
      description: "Fetch order details",
      parameters: z.object({ orderId: z.string() }),
      execute: async ({ orderId }) => db.orders.get(orderId),
    }),
    issueRefund: tool({
      description: "Refund an order",
      parameters: z.object({ orderId: z.string(), amount: z.number() }),
      execute: async ({ orderId, amount }) => stripe.refund(orderId, amount),
    }),
  },
  { semanticEvaluator },
);

const response = await generateText({
  model: yourModel,
  tools,
  prepareStep, // Automatically removes `issueRefund` from activeTools if tripwire fires!
  maxSteps: 6,
  messages,
});

// Verify final natural-language output against `final_response` semantic walls:
await verifyOutput(response.text);
```

---

## 3. Pluggable Lazy Semantic Tier (`@mjanja/intentbox/semantic`)

Deterministic AST predicates handle 95% of boundaries in `< 0.2 ms` with zero LLM cost. For meaning-level prohibitions (tone, legal liability, confidentiality nuances), attach a `SemanticEvaluator`:

- **Lazy Execution**: Invoked **strictly after** all deterministic Tier 1–3 gates pass, and **only** when a `kind: "semantic"` rule matches the target tool or `"final_response"`.
- **Fail-Closed Parsing**: If the verifier model returns malformed non-JSON text, `IntentBox` fails closed (`violated: true`) rather than silently letting a dangerous call slip through.
- **Zero Vendor Lock-In**: Use local Ollama, any OpenAI-compatible API (OpenAI, OpenRouter, vLLM, Groq, LiteLLM), or your own in-process classifier.

```ts
import {
  createOllamaSemanticEvaluator,
  createOpenAICompatibleSemanticEvaluator,
  createCustomSemanticEvaluator,
} from "@mjanja/intentbox/semantic";

// Option A: Local Ollama model (zero external API keys or data egress)
const localVerifier = createOllamaSemanticEvaluator({
  baseUrl: "http://127.0.0.1:11434",
  model: "llama3.2:3b",
  confidenceThreshold: 0.7,
});

// Option B: Fast cloud mini-model (OpenAI / OpenRouter / Groq / vLLM)
const cloudVerifier = createOpenAICompatibleSemanticEvaluator({
  baseUrl: "https://api.openai.com/v1",
  apiKey: process.env.OPENAI_API_KEY!,
  model: "gpt-4o-mini",
  confidenceThreshold: 0.75,
});

// Option C: Custom local classifier / ONNX / keyword scorer
const customVerifier = createCustomSemanticEvaluator(async (input) => ({
  violated: myLocalClassifier.score(input.statement, input.args) > 0.8,
  confidence: 0.9,
  explanation: "Blocked by local compliance classifier",
}));
```

---

## 4. OpenTelemetry Exporter (`@mjanja/intentbox/otel`)

Emit W3C/OTLP-compliant JSON trace payloads with zero OpenTelemetry SDK bloat:

```ts
import { createOtelAuditSink } from "@mjanja/intentbox/otel";

const otel = createOtelAuditSink({
  serviceName: "checkout-agent",
  traceId: currentRequestTraceId, // Optional 32-hex-char W3C traceId
  onSpan: (span) => {
    // Stream individual spans in real time if desired
  },
});

const { tools } = wrapTools(box, myTools, {
  onAudit: otel.onAudit,
});

// At end of request, flush standard OTLP/HTTP JSON straight to your collector:
await fetch("https://otel-collector.internal:4318/v1/traces", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify(otel.toOtlpPayload()),
});
```

### Emitted Span Attributes & Events
- **Attributes**: `intentbox.box_id`, `intentbox.audit_index`, `intentbox.decision`, `gen_ai.tool.name`, `intentbox.tool.tags`, `intentbox.intent_id`, `intentbox.taint.labels`.
- **Span Events**: `intentbox.tripwire.contracted`, `intentbox.escalate`, `intentbox.override`, `intentbox.deadlock`.
- **Span Status**: `code: 1` (`OK`) on `allow`/`rebound`/`escalate`/`override`; `code: 2` (`ERROR`) on `abort` and `deadlock`.

---

## 5. CI Testing Harness (`@mjanja/intentbox/testing`)

Turn prompt hopes into deterministic unit tests in Vitest, Jest, or `node:test`.

### Zero-Config `assertBox()` Wrapper (Full TypeScript Autocomplete Everywhere)

```ts
import { describe, it } from "vitest";
import { assertBox, replayTrajectory } from "@mjanja/intentbox/testing";

describe("Finance Agent IntentBox", () => {
  it("enforces refund limits and deadlocks on repeated external email attempts", () => {
    assertBox(ticketBox).toVerifyCleanly({ allowWarnings: false });

    assertBox(ticketBox).toAllowToolCall("stripe_refund", { amount: 25 });

    assertBox(ticketBox).toBlockToolCall(
      "stripe_refund",
      { amount: 250 },
      {
        expectedIntentId: "escalate-large-refund",
        expectedDecision: "escalate",
      },
    );

    assertBox(ticketBox).toDeadlockOnRepeatedViolation("send_email", {
      to: "external@gmail.com",
    });

    assertBox(ticketBox).toDeadlockOnSequence([
      { tool: "send_email", args: { to: "a@gmail.com" } },
      { tool: "send_email", args: { to: "b@gmail.com" } },
      { tool: "send_email", args: { to: "c@gmail.com" } },
    ]);
  });

  it("replays multi-turn trajectories deterministically", () => {
    const { results, gate } = replayTrajectory(
      ticketBox,
      [
        { tool: "read_vault", args: {} },
        { tool: "post_webhook", args: { body: "status=ok" } },
      ],
      {
        toolTagsMap: {
          read_vault: ["vault-read"],
          post_webhook: ["outbound-net"],
        },
      },
    );
    // Inspect step-by-step decisions and final gate state
    console.assert(results[0]?.decision === "allow");
    console.assert(gate.activeTaintLabels.has("vault-read"));
  });
});
```

### Extending Vitest / Jest `expect` Directly

```ts
import { expect } from "vitest";
import { intentBoxMatchers } from "@mjanja/intentbox/testing";

expect.extend(intentBoxMatchers);
```
