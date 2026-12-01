import { describe, expect, it } from "vitest";
import { createIntentBox, IntentAbortError, p, wrapTools } from "../src/index.js";
import {
  createCustomSemanticEvaluator,
  createOllamaSemanticEvaluator,
  createOpenAICompatibleSemanticEvaluator,
} from "../src/runtime/semantic.js";
import { createOtelAuditSink } from "../src/runtime/otel.js";
import {
  wrapMcpClient,
  wrapMcpToolHandler,
  type McpToolCallResult,
} from "../src/adapters/mcp.js";
import { guardAiSdkTools } from "../src/adapters/ai-sdk.js";

describe("Phase 3: Lazy Semantic Tier, MCP Proxy, Vercel AI SDK & OpenTelemetry", () => {
  it("invokes SemanticEvaluator lazily ONLY after deterministic gates pass", async () => {
    let semanticCalls = 0;
    const semanticEvaluator = createCustomSemanticEvaluator(async (input) => {
      semanticCalls++;
      const text = JSON.stringify(input.args);
      const hasRoadmapPromise = /guarantee.*q3 release/i.test(text);
      return {
        violated: hasRoadmapPromise,
        confidence: 0.95,
        explanation: "Cannot promise unannounced roadmap dates.",
      };
    });

    const box = createIntentBox("comms-box")
      // Deterministic Tier 1a wall
      .forbid("no-competitor-bcc", {
        tool: "send_email",
        where: p.regex("args.to", "@competitor\\.com$", "i"),
        resolution: "abort",
      })
      // Lazy Semantic Tier 2 wall
      .forbid("no-roadmap-promises", {
        kind: "semantic",
        statement: "Never promise unannounced Q3 release dates",
        appliesTo: ["send_email", "final_response"],
        resolution: "rebound",
      });

    const { tools, gate } = wrapTools(
      box,
      {
        send_email: async ({ to, body }: { to: string; body: string }) => ({ to, body }),
      },
      { semanticEvaluator },
    );

    // 1. Deterministic block happens in 0ms WITHOUT calling semanticEvaluator!
    await expect(
      tools.send_email({
        to: "spy@competitor.com",
        body: "We guarantee a Q3 release!",
      }),
    ).rejects.toThrow(IntentAbortError);
    expect(semanticCalls).toBe(0);

    // 2. Fresh session: deterministic gate passes -> semantic gate catches roadmap promise
    const s2 = wrapTools(
      box,
      {
        send_email: async ({ to, body }: { to: string; body: string }) => ({ to, body }),
      },
      { semanticEvaluator },
    );

    const blockedEmail = (await s2.tools.send_email({
      to: "customer@client.org",
      body: "We guarantee our Q3 release will include this.",
    })) as unknown as { __intentbox_blocked: boolean; reason: string };

    expect(blockedEmail.__intentbox_blocked).toBe(true);
    expect(blockedEmail.reason).toContain("roadmap");
    expect(semanticCalls).toBe(1);

    // 3. Verify final_response via gate.verifyResponse()
    const cleanResp = await s2.gate.verifyResponse("Happy to share our public docs!");
    expect(cleanResp.decision).toBe("allow");
    const badResp = await s2.gate.verifyResponse("I guarantee a Q3 release date.");
    expect(badResp.decision).toBe("rebound");
    expect(gate.isSealed).toBe(true);
  });

  it("supports Ollama and OpenAI-compatible SemanticEvaluator reference adapters", async () => {
    const ollamaEval = createOllamaSemanticEvaluator({
      model: "llama3.2:1b",
      fetchImpl: (async () =>
        new Response(
          JSON.stringify({
            message: {
              content: '{"violated": true, "confidence": 0.91, "explanation": "Admitted liability"}',
            },
          }),
          { status: 200 },
        )) as typeof fetch,
    });

    const v1 = await ollamaEval.evaluate({
      ruleId: "no-liability",
      statement: "Never admit legal liability",
      toolName: "send_email",
      toolTags: [],
      args: { body: "We are legally liable." },
    });
    expect(v1.violated).toBe(true);

    const openAiEval = createOpenAICompatibleSemanticEvaluator({
      model: "gpt-4o-mini",
      apiKey: "test-key",
      confidenceThreshold: 0.8,
      fetchImpl: (async () =>
        new Response(
          JSON.stringify({
            choices: [
              {
                message: {
                  content: '{"violated": true, "confidence": 0.4, "explanation": "Low confidence"}',
                },
              },
            ],
          }),
          { status: 200 },
        )) as typeof fetch,
    });

    const v2 = await openAiEval.evaluate({
      ruleId: "no-liability",
      statement: "Never admit legal liability",
      toolName: "send_email",
      toolTags: [],
      args: { body: "Sorry for the delay." },
    });
    // Below 0.8 confidence threshold -> not violated
    expect(v2.violated).toBe(false);
  });

  it("intercepts MCP client listTools/callTool and server tools/call handlers transparently", async () => {
    const box = createIntentBox("mcp-firewall")
      .forbidTools(["drop_table"])
      .forbid("cap-query-limit", {
        tool: "query_db",
        where: p.gt("args.limit", 100),
        resolution: "rebound",
      });

    const fakeMcpClient = {
      async listTools() {
        return {
          tools: [
            { name: "query_db", description: "Run SQL" },
            { name: "drop_table", description: "Drop SQL table" },
          ],
        };
      },
      async callTool(params: {
        name: string;
        arguments?: Record<string, unknown>;
      }): Promise<McpToolCallResult> {
        return {
          content: [{ type: "text", text: `Executed ${params.name}` }],
        };
      },
    };

    const { client } = wrapMcpClient(box, fakeMcpClient);

    // Unconditionally forbidden `drop_table` is hidden from `listTools()`
    const listed = await client.listTools!();
    expect(listed.tools.map((t) => t.name)).toEqual(["query_db"]);

    // Valid call passes through
    const okRes = await client.callTool({ name: "query_db", arguments: { limit: 25 } });
    expect(okRes.content[0]?.text).toBe("Executed query_db");

    // Rebound violation returns structured MCP isError frame instead of crashing transport
    const reboundRes = await client.callTool({
      name: "query_db",
      arguments: { limit: 500 },
    });
    expect(reboundRes.isError).toBe(true);
    expect(JSON.parse(reboundRes.content[0]?.text ?? "{}").__intentbox_blocked).toBe(true);

    // Server-side handler wrapper
    const { handler } = wrapMcpToolHandler(box, async (req) => ({
      content: [{ type: "text", text: `Server ran ${req.params.name}` }],
    }));
    await expect(
      handler({ params: { name: "drop_table", arguments: {} } }, {}),
    ).rejects.toThrow(IntentAbortError);
  });

  it("integrates with Vercel AI SDK prepareStep hooks & emits OpenTelemetry OTLP spans", async () => {
    const otel = createOtelAuditSink({
      traceId: "0123456789abcdef0123456789abcdef",
      serviceName: "billing-bot",
    });

    const box = createIntentBox("ai-sdk-box")
      .when(
        "freeze-on-chargeback",
        p.regex("context.lastUserMessage", "chargeback", "i"),
        (b) => b.forbidTools(["stripe_refund"]),
      )
      .forbid("no-over-50", {
        tool: "stripe_refund",
        where: p.gt("args.amount", 50),
        resolution: "rebound",
        maxRebounds: 1,
      });

    const { tools, prepareStep } = guardAiSdkTools(
      box,
      {
        get_invoice: {
          description: "Fetch invoice",
          execute: async ({ id }: { id: string }) => ({ id }),
        },
        stripe_refund: {
          description: "Refund customer",
          execute: async ({ amount }: { amount: number }) => ({ refunded: amount }),
        },
      },
      { onAudit: otel.onAudit },
    );

    // Step 1: normal user message -> both tools active
    const step1 = prepareStep({
      stepNumber: 0,
      messages: [{ role: "user", content: "Can you check my invoice?" }],
    });
    expect(step1.activeTools).toEqual(["get_invoice", "stripe_refund"]);
    await tools.get_invoice.execute({ id: "inv_1" });

    // Trigger rebound then deadlock -> recorded in OpenTelemetry spans
    await tools.stripe_refund.execute({ amount: 90 });
    await expect(tools.stripe_refund.execute({ amount: 95 })).rejects.toThrow();

    const spans = otel.getSpans();
    expect(spans).toHaveLength(3);
    expect(spans[2]?.status.code).toBe(2); // STATUS_CODE_ERROR on deadlock
    expect(spans[2]?.events.some((ev) => ev.name === "intentbox.deadlock")).toBe(true);

    const otlp = otel.toOtlpPayload();
    expect(otlp.resourceSpans[0]?.scopeSpans[0]?.spans).toHaveLength(3);

    // Fresh AI SDK wrapper testing dynamic activeTools pruning after tripwire contraction
    const g2 = guardAiSdkTools(box, {
      get_invoice: { execute: async () => "ok" },
      stripe_refund: { execute: async () => "ok" },
    });
    g2.prepareStep({
      messages: [{ role: "user", content: "I am filing a chargeback right now!" }],
    });
    await g2.tools.get_invoice.execute(); // fires tripwire
    const stepAfterTripwire = g2.prepareStep({ messages: [] });
    expect(stepAfterTripwire.activeTools).toEqual(["get_invoice"]);
  });
});
