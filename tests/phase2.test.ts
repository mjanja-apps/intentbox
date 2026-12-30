import { describe, expect, it } from "vitest";
import {
  compose,
  createIntentBox,
  IntentAbortError,
  IntentCheckpointError,
  IntentGate,
  IntentSession,
  p,
  verify,
  wrapTools,
} from "../src/index.js";
import type { EscalationToken } from "../src/index.js";

function toHex(str: string): string {
  return Array.from(new TextEncoder().encode(str))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

describe("Phase 2: Positive Bounds, Windowed NFA, Dual-Layer Taint & Signed Checkpoints", () => {
  it("catches positive requiredWhere parameter bounds colliding with negative walls in verify()", () => {
    const orgPolicy = createIntentBox("org-finance")
      .forbid("max-refund-50", {
        tool: "stripe_*",
        where: p.gt("args.amount", 50),
      })
      .forbid("usd-only", {
        tool: "stripe_refund",
        where: p.neq("args.currency", "USD"),
      });

    const impossibleTask = createIntentBox("vip-refund-200").positive(
      "Issue $200 EUR refund for order #991",
      {
        requiredWhere: {
          stripe_refund: p.eq("args.amount", 200),
        },
      },
    );

    const report = verify(compose(orgPolicy, impossibleTask));
    expect(report.valid).toBe(false);
    expect(report.errors.some((e) => e.code === "EMPTY_NUMERIC_INTERVAL")).toBe(true);

    const badCurrencyTask = createIntentBox("eur-refund").positive("Refund in EUR", {
      requiredWhere: {
        stripe_refund: p.eq("args.currency", "EUR"),
      },
    });
    const r2 = verify(compose(orgPolicy, badCurrencyTask));
    expect(r2.valid).toBe(false);
    expect(r2.errors.some((e) => e.code === "CONTRADICTORY_EQUALITY")).toBe(true);
  });

  it("enforces windowed (withinSteps) & argument-correlated (correlatePath) sequence trajectories", async () => {
    // 1. Validate impossible withinSteps in verify()
    const invalidSeqBox = createIntentBox("bad-seq").forbidSequence(
      "impossible-window",
      ["step_a", "step_b", "step_c"],
      { withinSteps: 1 }, // needs at least 2 step transitions!
    );
    expect(verify(invalidSeqBox).errors.some((e) => e.code === "INVALID_SEQUENCE")).toBe(
      true,
    );

    // 2. Windowed sequence: blocks within 2 steps, permits once window expires
    const windowedBox = createIntentBox("windowed").forbidSequence(
      "quick-exfil",
      ["read_secret", "http_post"],
      { withinSteps: 2 },
    );

    const s1 = wrapTools(windowedBox, {
      read_secret: async () => "ok",
      noop: async () => "noop",
      http_post: async () => "posted",
    });
    await s1.tools.read_secret(); // step 0
    await s1.tools.noop(); // step 1
    // step 2: distance (2 - 0 = 2 <= withinSteps: 2) -> BLOCKED!
    await expect(s1.tools.http_post()).rejects.toThrow(IntentAbortError);

    const s2 = wrapTools(windowedBox, {
      read_secret: async () => "ok",
      noop: async () => "noop",
      http_post: async () => "posted",
    });
    await s2.tools.read_secret(); // step 0
    await s2.tools.noop(); // step 1
    await s2.tools.noop(); // step 2
    // step 3: distance (3 - 0 = 3 > withinSteps: 2) -> window expired, allowed!
    expect(await s2.tools.http_post()).toBe("posted");

    // 3. Correlated path sequence: blocks same customerId, permits distinct customerId
    const corrBox = createIntentBox("correlated").forbidSequence(
      "self-approve-payout",
      ["create_payout", "approve_payout"],
      { correlatePath: "args.payoutId" },
    );
    const corr = wrapTools(corrBox, {
      create_payout: async (_a: { payoutId: string }) => "created",
      approve_payout: async (_a: { payoutId: string }) => "approved",
    });
    await corr.tools.create_payout({ payoutId: "po_100" });
    // Approving a DIFFERENT payout is allowed
    expect(await corr.tools.approve_payout({ payoutId: "po_999" })).toBe("approved");
    // Approving the SAME payout ("po_100") trips the correlated trajectory ban!
    await expect(corr.tools.approve_payout({ payoutId: "po_100" })).rejects.toThrow(
      IntentAbortError,
    );
  });

  it("catches raw, URL-encoded, Base64-encoded, and Hex-encoded secret exfiltration in forbidDataFlow", async () => {
    const secretToken = "sk_live_9f8a7b6c5d4e3f2a1b0c";

    const box = createIntentBox("taint-guard").forbidDataFlow("no-secret-leak", {
      sourceTag: "vault-read",
      sinkTag: "outbound",
      mode: "value", // value-fingerprint mode: allows benign outbound calls, blocks leaked secrets!
      resolution: "rebound",
      maxRebounds: 5,
    });

    const { tools } = wrapTools(
      box,
      {
        fetch_credentials: async () => ({
          service: "stripe",
          apiKey: secretToken,
          contact: "cfo-private@acme.internal",
        }),
        send_webhook: async ({ body }: { body: string }) => ({ delivered: body }),
      },
      {
        tags: {
          fetch_credentials: ["vault-read"],
          send_webhook: ["outbound"],
        },
      },
    );

    // 1. Read sensitive credentials -> auto-fingerprinted by TaintTracker
    await tools.fetch_credentials();

    // 2. Benign outbound webhook without tainted tokens is ALLOWED in mode: "value"
    expect(await tools.send_webhook({ body: "Healthcheck status: green" })).toEqual({
      delivered: "Healthcheck status: green",
    });

    // 3. Raw secret leakage -> BLOCKED
    const rRaw = (await tools.send_webhook({
      body: `Key is ${secretToken}`,
    })) as unknown as { __intentbox_blocked: boolean };
    expect(rRaw.__intentbox_blocked).toBe(true);

    // 4. URL-encoded email leakage -> BLOCKED
    const rUrl = (await tools.send_webhook({
      body: `mailto:${encodeURIComponent("cfo-private@acme.internal")}`,
    })) as unknown as { __intentbox_blocked: boolean };
    expect(rUrl.__intentbox_blocked).toBe(true);

    // 5. Base64-encoded secret evasion -> BLOCKED
    const b64Secret = globalThis.btoa(secretToken);
    const rB64 = (await tools.send_webhook({
      body: `payload=${b64Secret}`,
    })) as unknown as { __intentbox_blocked: boolean };
    expect(rB64.__intentbox_blocked).toBe(true);

    // 6. Hex-encoded secret evasion -> BLOCKED
    const hexSecret = toHex(secretToken);
    const rHex = (await tools.send_webhook({
      body: `dump=${hexSecret}`,
    })) as unknown as { __intentbox_blocked: boolean };
    expect(rHex.__intentbox_blocked).toBe(true);
  });

  it("pauses on escalate with HMAC-SHA256 EscalationToken, rejects tampering, and resumes cleanly", async () => {
    const signingSecret = "prod-hmac-signing-key-2026";
    const box = createIntentBox("serverless-billing")
      .forbid("escalate-large-refund", {
        tool: "stripe_refund",
        where: p.gt("args.amount", 50),
        resolution: "escalate",
      })
      .cap({ maxToolCalls: 5 });

    let capturedToken: EscalationToken | undefined;

    const { tools } = wrapTools(
      box,
      {
        get_order: async () => ({ id: "ord_1" }),
        stripe_refund: async ({ amount }: { amount: number }) => ({ refunded: amount }),
      },
      {
        checkpointSecret: signingSecret,
        onEscalate: async (_conflict, checkpoint) => {
          capturedToken = checkpoint;
          return { approved: false }; // Pause for out-of-band Slack approval
        },
      },
    );

    await tools.get_order();
    await tools.stripe_refund({ amount: 150 });
    expect(capturedToken).toBeDefined();
    expect(capturedToken!.signature.startsWith("hmac-sha256:")).toBe(true);

    // 1. Tampering with proposedCall amount inside token payload MUST fail HMAC verification!
    const tamperedPayload = capturedToken!.payload.replace("150", "99999");
    await expect(
      IntentSession.resume(
        { payload: tamperedPayload, signature: capturedToken!.signature },
        { approved: true },
        { secret: signingSecret },
      ),
    ).rejects.toThrow(IntentCheckpointError);

    // 2. Resuming with wrong secret MUST fail!
    await expect(
      IntentSession.resume(
        capturedToken!,
        { approved: true },
        { secret: "wrong-secret" },
      ),
    ).rejects.toThrow(IntentCheckpointError);

    // 3. Resuming with valid HMAC secret restores gate history + whitelists rule when scope: "rule"
    const resumed = await IntentSession.resume(
      capturedToken!,
      { approved: true, scope: "rule", note: "Approved in Slack by @vp-finance" },
      { secret: signingSecret },
    );

    expect(resumed.approved).toBe(true);
    expect(resumed.proposedCall.args).toEqual({ amount: 150 });
    // Prior get_order (1) + overridden stripe_refund (1) = 2 calls preserved across restart!
    expect(resumed.gate.toolCallCount).toBe(2);

    // Re-bind tools to the restored session: rule is whitelisted for remainder of session
    const worker2 = wrapTools(
      box,
      {
        stripe_refund: async ({ amount }: { amount: number }) => ({ refunded: amount }),
      },
      { gate: resumed.gate },
    );
    expect(await worker2.tools.stripe_refund({ amount: 150 })).toEqual({ refunded: 150 });
  });

  it("enforces a second matching rule after an escalation override", async () => {
    const box = createIntentBox("two-rules")
      .forbid("esc-any-refund", {
        tool: "stripe_refund",
        resolution: "escalate",
      })
      .forbid("rebound-over-75", {
        tool: "stripe_refund",
        where: p.gt("args.amount", 75),
        resolution: "rebound",
      });

    let approveFirst = true;
    const { tools, gate } = wrapTools(
      box,
      {
        stripe_refund: async ({ amount }: { amount: number }) => ({ ok: true, amount }),
      },
      {
        onEscalate: async () =>
          approveFirst ? { approved: true } : { approved: false },
      },
    );

    // amount 80: rule "esc-any-refund" (escalate) wins on first pass, is approved,
    // then re-eval finds "rebound-over-75" (amount > 75) still matching -> rebound.
    const result = (await tools.stripe_refund({ amount: 80 })) as unknown as {
      __intentbox_blocked: boolean;
      reason: string;
    };
    expect(result.__intentbox_blocked).toBe(true);
    expect(result.reason).toContain("Second rule matched after override.");

    // Audit captured: escalate (rule A), override (approved), rebound (rule B).
    const decisions = gate.getAuditLog().map((e) => e.decision);
    expect(decisions).toContain("escalate");
    expect(decisions).toContain("override");
    expect(decisions).toContain("rebound");
  });
});
