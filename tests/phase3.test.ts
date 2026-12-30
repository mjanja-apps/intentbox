import { describe, expect, it } from "vitest";
import { createIntentBox, IntentAbortError, IntentGate, p, wrapTools } from "../src/index.js";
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

  it("serializes concurrent Promise.all tool batches with async SemanticEvaluator so maxToolCalls and sequence NFAs never race", async () => {
    let semanticInFlight = 0;
    let maxObservedConcurrency = 0;
    let semanticEvaluations = 0;

    const slowSemantic = createCustomSemanticEvaluator(async () => {
      semanticEvaluations++;
      semanticInFlight++;
      maxObservedConcurrency = Math.max(maxObservedConcurrency, semanticInFlight);
      await new Promise((resolve) => setTimeout(resolve, 25));
      semanticInFlight--;
      return { violated: false, confidence: 1 };
    });

    const box = createIntentBox("concurrent-batch")
      .allowTools(["send_msg", "read_secret", "post_webhook"])
      .forbid("tone-check", {
        kind: "semantic",
        statement: "Never use abusive language",
        appliesTo: ["send_msg", "final_response"],
        resolution: "abort",
      })
      .forbidSequence("no-batch-exfil", ["read_secret", "post_webhook"])
      .cap({ maxToolCalls: 2 });

    let executedCount = 0;
    const { tools, gate } = wrapTools(
      box,
      {
        send_msg: async ({ id }: { id: number }) => {
          executedCount++;
          return id;
        },
        read_secret: async () => "secret",
        post_webhook: async () => "posted",
      },
      { semanticEvaluator: slowSemantic },
    );

    // Fire 5 slow semantic-checked calls simultaneously in a single Promise.all batch!
    const settled = await Promise.allSettled([
      tools.send_msg({ id: 1 }),
      tools.send_msg({ id: 2 }),
      tools.send_msg({ id: 3 }),
      tools.send_msg({ id: 4 }),
      tools.send_msg({ id: 5 }),
    ]);

    const fulfilled = settled.filter((r) => r.status === "fulfilled");
    const rejected = settled.filter((r) => r.status === "rejected");

    // Strictly 2 calls execute; calls 3..5 hit maxToolCalls=2 / sealed gate WITHOUT invoking semantic verifier!
    expect(fulfilled).toHaveLength(2);
    expect(rejected).toHaveLength(3);
    expect(executedCount).toBe(2);
    expect(gate.toolCallCount).toBe(2);
    expect(maxObservedConcurrency).toBe(1);
    expect(semanticEvaluations).toBe(2);

    // Verify `verifyResponse` works alongside strict `allowTools` and exact `maxToolCalls` without burning a call slot
    const cleanBox = createIntentBox("strict-allowlist-with-final-response")
      .allowTools(["send_msg"])
      .forbid("tone-check", {
        kind: "semantic",
        statement: "Never use abusive language",
        appliesTo: ["final_response"],
      })
      .cap({ maxToolCalls: 1 });

    const s2 = wrapTools(
      cleanBox,
      { send_msg: async () => "sent" },
      { semanticEvaluator: slowSemantic },
    );
    await s2.tools.send_msg();
    expect(s2.gate.toolCallCount).toBe(1); // At ceiling!
    const finalRes = await s2.gate.verifyResponse("All done, let me know if you need anything else!");
    expect(finalRes.decision).toBe("allow");
    expect(s2.gate.toolCallCount).toBe(1); // Unchanged!

    // Also verify parallel [read_secret(), post_webhook()] batch catches trajectory ban
    const s3 = wrapTools(box, {
      send_msg: async () => 0,
      read_secret: async () => "secret",
      post_webhook: async () => "posted",
    });
    const batchExfil = await Promise.allSettled([
      s3.tools.read_secret(),
      s3.tools.post_webhook(),
    ]);
    expect(batchExfil[0]?.status).toBe("fulfilled");
    expect(batchExfil[1]?.status).toBe("rejected");
  });

  describe("Semantic timeouts & strict JSON parsing", () => {
    it("aborts a hanging semantic evaluator via timeoutMs", async () => {
      let resolved = false;
      const fetchImpl = (async (_input: RequestInfo | URL, init?: RequestInit) => {
        return new Promise((_resolve, reject) => {
          init?.signal?.addEventListener(
            "abort",
            () => reject(new Error("Aborted")),
            { once: true },
          );
          setTimeout(() => {
            resolved = true;
            reject(new Error("too slow"));
          }, 200);
        });
      }) as typeof fetch;

      const slowEval = createOllamaSemanticEvaluator({
        model: "llama3.2:1b",
        timeoutMs: 50,
        fetchImpl,
      });

      await expect(
        slowEval.evaluate({
          ruleId: "r",
          statement: "s",
          toolName: "t",
          toolTags: [],
          args: {},
        }),
      ).rejects.toThrow();
      expect(resolved).toBe(false);
    });

    it("fails closed when `violated` is not a boolean", async () => {
      const fetchImpl = (async () =>
        new Response(
          JSON.stringify({ violated: "yes", confidence: 0.9, explanation: "weird" }),
          { status: 200 },
        )) as typeof fetch;

      const eval_ = createOllamaSemanticEvaluator({ model: "m", fetchImpl });
      const v = await eval_.evaluate({
        ruleId: "r",
        statement: "s",
        toolName: "t",
        toolTags: [],
        args: {},
      });
      expect(v.violated).toBe(true);
    });

    it("clamps confidence to [0, 1] and applies threshold after clamping", async () => {
      const highConf = createOllamaSemanticEvaluator({
        model: "m",
        confidenceThreshold: 0.5,
        fetchImpl: (async () =>
          new Response(
            JSON.stringify({
              message: { content: '{"violated": true, "confidence": 1.5}' },
            }),
            { status: 200 },
          )) as typeof fetch,
      });
      const v = await highConf.evaluate({
        ruleId: "r",
        statement: "s",
        toolName: "t",
        toolTags: [],
        args: {},
      });
      expect(v.confidence).toBe(1);
      expect(v.violated).toBe(true);

      const lowConf = createOllamaSemanticEvaluator({
        model: "m",
        confidenceThreshold: 0.5,
        fetchImpl: (async () =>
          new Response(
            JSON.stringify({
              message: { content: '{"violated": true, "confidence": -0.5}' },
            }),
            { status: 200 },
          )) as typeof fetch,
      });
      const v2 = await lowConf.evaluate({
        ruleId: "r",
        statement: "s",
        toolName: "t",
        toolTags: [],
        args: {},
      });
      expect(v2.confidence).toBe(0);
      expect(v2.violated).toBe(false);
    });
  });

  describe("Tainted predicate with field-level value check", () => {
    it("aborts when the value at `path` contains tainted data", () => {
      const makeBox = () =>
        createIntentBox("taint-path")
          .forbid("no-tainted-arg", {
            tool: "http_post",
            where: { op: "tainted", label: "secrets", path: "args.body" },
            resolution: "abort",
          });

      // Blocked case: value at args.body contains the secret.
      const blockedGate = new IntentGate(makeBox());
      blockedGate.registerSecret("secrets", "sk_live_pathSecret1234567890");
      const blocked = blockedGate.evaluate({
        toolName: "http_post",
        toolTags: [],
        args: { body: "payload=sk_live_pathSecret1234567890" },
      });
      expect(blocked.decision).toBe("abort");

      // Clean case: fresh gate, value at path is not tainted.
      const cleanGate = new IntentGate(makeBox());
      cleanGate.registerSecret("secrets", "sk_live_pathSecret1234567890");
      const clean = cleanGate.evaluate({
        toolName: "http_post",
        toolTags: [],
        args: { body: "clean data" },
      });
      expect(clean.decision).toBe("allow");
    });
  });
});
