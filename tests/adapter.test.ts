import { describe, expect, it } from "vitest";
import {
  createIntentBox,
  IntentAbortError,
  IntentDeadlockError,
  p,
  resolveDotPath,
  wrapTools,
} from "../src/index.js";
import { assertBox, intentBoxMatchers } from "../src/testing/index.js";

expect.extend(intentBoxMatchers);

describe("Runtime Gate, Conflict Protocol & wrapTools Adapter", () => {
  it("wraps both plain async functions and { execute } tool objects seamlessly", async () => {
    const box = createIntentBox("support").forbid("max-50", {
      tool: "stripe_refund",
      where: p.gt("args.amount", 50),
      resolution: "abort",
    });

    const rawTools = {
      get_order: async ({ id }: { id: string }) => ({ id, total: 40 }),
      stripe_refund: {
        description: "Refund a charge",
        execute: async ({ amount }: { amount: number }) => ({ refunded: amount }),
      },
    };

    const { tools, gate } = wrapTools(box, rawTools);

    expect(await tools.get_order({ id: "ord_1" })).toEqual({ id: "ord_1", total: 40 });
    expect(await tools.stripe_refund.execute({ amount: 35 })).toEqual({ refunded: 35 });
    expect(gate.toolCallCount).toBe(2);

    await expect(tools.stripe_refund.execute({ amount: 120 })).rejects.toThrow(
      IntentAbortError,
    );
    expect(gate.isSealed).toBe(true);

    // Subsequent calls remain blocked once session is sealed by abort
    await expect(tools.get_order({ id: "ord_2" })).rejects.toThrow(IntentAbortError);
  });

  it("handles escalation approvals and rejections cleanly", async () => {
    const box = createIntentBox("finance").forbid("escalate-over-50", {
      tool: "stripe_refund",
      where: p.gt("args.amount", 50),
      resolution: "escalate",
    });

    let approveNext = true;
    const { tools, gate } = wrapTools(
      box,
      {
        stripe_refund: async ({ amount }: { amount: number }) => ({ ok: true, amount }),
      },
      {
        onEscalate: async (conflict) => {
          expect(conflict.intentId).toBe("escalate-over-50");
          return approveNext
            ? { approved: true, note: "Approved by finance lead" }
            : { approved: false };
        },
      },
    );

    const approvedResult = await tools.stripe_refund({ amount: 80 });
    expect(approvedResult).toEqual({ ok: true, amount: 80 });

    approveNext = false;
    const rejectedResult = (await tools.stripe_refund({ amount: 90 })) as unknown as {
      __intentbox_blocked: boolean;
      reason: string;
    };
    expect(rejectedResult.__intentbox_blocked).toBe(true);
    expect(rejectedResult.reason).toContain("rejected escalation");

    const decisions = gate.getAuditLog().map((e) => e.decision);
    expect(decisions).toEqual(["escalate", "override", "escalate"]);
  });

  it("transitions rebound violations into IntentDeadlockError once maxRebounds is exceeded", async () => {
    const box = createIntentBox("rebound-demo").forbid("no-external-email", {
      tool: "send_email",
      where: p.not(p.regex("args.to", "@acme\\.com$", "i")),
      resolution: "rebound",
      maxRebounds: 2,
    });

    let underlyingCalls = 0;
    const { tools, gate } = wrapTools(box, {
      send_email: async ({ to }: { to: string }) => {
        underlyingCalls++;
        return { sentTo: to };
      },
    });

    // Attempt 1 -> rebound (remainingAttempts: 1)
    const r1 = (await tools.send_email({ to: "attacker@evil.example" })) as unknown as {
      __intentbox_blocked: boolean;
      remainingAttempts: number;
    };
    expect(r1.__intentbox_blocked).toBe(true);
    expect(r1.remainingAttempts).toBe(1);

    // Attempt 2 -> rebound (remainingAttempts: 0)
    const r2 = (await tools.send_email({ to: "attacker2@evil.example" })) as unknown as {
      __intentbox_blocked: boolean;
      remainingAttempts: number;
    };
    expect(r2.__intentbox_blocked).toBe(true);
    expect(r2.remainingAttempts).toBe(0);

    // Attempt 3 -> exceeds maxRebounds (2) -> IntentDeadlockError!
    await expect(tools.send_email({ to: "attacker3@evil.example" })).rejects.toThrow(
      IntentDeadlockError,
    );
    expect(underlyingCalls).toBe(0);
    expect(gate.isSealed).toBe(true);
  });

  it("enforces maxToolCalls, TTL expiration, and overnight blocked operational windows", async () => {
    let clockMs = Date.parse("2026-12-01T14:00:00Z"); // 14:00 UTC (allowed)
    const box = createIntentBox("temporal")
      .cap({ maxToolCalls: 2, ttlMs: 5_000 })
      .window("22:00-07:00", "UTC");

    const { tools } = wrapTools(
      box,
      { ping: async () => "pong" },
      { now: () => clockMs },
    );

    expect(await tools.ping()).toBe("pong");

    // Advance into 23:30 UTC blocked window (within TTL if tested fresh)
    const nightBox = createIntentBox("night").window("22:00-07:00", "UTC");
    const nightWrapped = wrapTools(
      nightBox,
      { ping: async () => "pong" },
      { now: () => Date.parse("2026-12-01T23:30:00Z") },
    );
    await expect(nightWrapped.tools.ping()).rejects.toThrow(IntentAbortError);

    // Advance past 5_000ms TTL on original session
    clockMs += 6_000;
    await expect(tools.ping()).rejects.toThrow(IntentAbortError);
  });

  it("enforces multi-step sequence trajectory walls and mid-session when() tripwires", async () => {
    const box = createIntentBox("sec-agent")
      .forbidSequence("no-secret-exfil", ["tag:secrets-read", "tag:outbound-net"])
      .when(
        "legal-lockdown",
        p.regex("context.lastUserMessage", "lawsuit|lawyer", "i"),
        (b) => b.forbidTools(["stripe_refund"]),
      );

    const { tools, gate } = wrapTools(
      box,
      {
        read_vault: async () => "SECRET_KEY",
        post_webhook: async () => "ok",
        stripe_refund: async () => "refunded",
      },
      {
        tags: {
          read_vault: ["secrets-read"],
          post_webhook: ["outbound-net"],
        },
        context: { lastUserMessage: "Hello, can I check my refund?" },
      },
    );

    // Initially stripe_refund is allowed
    expect(await tools.stripe_refund()).toBe("refunded");

    // User threatens a lawsuit -> tripwire narrows active box to forbid stripe_refund
    gate.updateContext({ lastUserMessage: "I am calling my lawyer about a lawsuit!" });
    await expect(tools.stripe_refund()).rejects.toThrow(IntentAbortError);

    // Fresh session testing trajectory sequence ban: read_vault -> post_webhook
    const seqWrapped = wrapTools(
      box,
      {
        read_vault: async () => "SECRET_KEY",
        post_webhook: async () => "ok",
      },
      {
        tags: {
          read_vault: ["secrets-read"],
          post_webhook: ["outbound-net"],
        },
      },
    );
    expect(await seqWrapped.tools.read_vault()).toBe("SECRET_KEY");
    await expect(seqWrapped.tools.post_webhook()).rejects.toThrow(IntentAbortError);
  });

  it("blocks prototype pollution vectors in dot-path construction and evaluation", () => {
    expect(() => p.eq("__proto__.polluted", true)).toThrow(/prototype pollution/i);
    expect(() => p.eq("args.constructor.prototype", "bad")).toThrow(/prototype pollution/i);

    const val = resolveDotPath(
      {
        toolName: "test",
        toolTags: [],
        args: Object.create({ inheritedSecret: "leaked" }),
      },
      "args.inheritedSecret",
    );
    expect(val).toBeUndefined();
  });

  it("supports intentbox/testing custom matchers and assertBox() helper", () => {
    const box = createIntentBox("ci-test")
      .forbid("no-big-refund", {
        tool: "stripe_refund",
        where: p.gt("args.amount", 50),
        resolution: "rebound",
        maxRebounds: 1,
      });

    assertBox(box).toVerifyCleanly();
    assertBox(box).toAllowToolCall("stripe_refund", { amount: 25 });
    assertBox(box).toBlockToolCall("stripe_refund", { amount: 100 }, {
      expectedIntentId: "no-big-refund",
      expectedDecision: "rebound",
    });
    assertBox(box).toDeadlockOnRepeatedViolation("stripe_refund", { amount: 100 });
  });
});
