import { describe, expect, it } from "vitest";
import { compose, createIntentBox, IntentGate, p, verify } from "../src/index.js";
import {
  diffBoxes,
  hashBox,
  INTENTBOX_AST_JSON_SCHEMA,
  serializeAST,
  validateASTSchema,
} from "../src/ast/index.js";
import { runCli } from "../src/cli/index.js";

describe("Phase 4: Formal JSON Schema, Privilege-Widening Diffs & CLI", () => {
  it("validates serialized ASTs against the formal IntentBoxAST JSON Schema", () => {
    expect(INTENTBOX_AST_JSON_SCHEMA.$schema).toContain("2020-12");

    const validBox = createIntentBox("schema-test")
      .positive("Refund order", {
        requiredTools: ["stripe_refund"],
        requiredWhere: { stripe_refund: p.lte("args.amount", 50) },
      })
      .forbidDataFlow("no-pii-egress", {
        sourceTag: "pii",
        sinkTag: "external",
        mode: "strict",
      })
      .forbidSequence("no-dump", ["read_db", "http_post"], { withinSteps: 3 })
      .cap({ maxToolCalls: 10, ttlMs: 30_000 })
      .window("22:00-06:00", "UTC");

    const rawJson = JSON.parse(serializeAST(validBox)) as unknown;
    const check = validateASTSchema(rawJson);
    expect(check.valid).toBe(true);
    expect(check.errors).toHaveLength(0);

    const badCheck = validateASTSchema({ version: "0.2", id: "" });
    expect(badCheck.valid).toBe(false);
    expect(badCheck.errors.length).toBeGreaterThan(0);
  });

  it("flags privilege widenings accurately during policy diffs", () => {
    const strictV1 = createIntentBox("prod-policy")
      .allowTools(["get_order", "stripe_refund"])
      .forbid("max-refund-50", {
        tool: "stripe_refund",
        where: p.gt("args.amount", 50),
        resolution: "abort",
      })
      .forbid("no-sql", { tool: "run_sql" })
      .cap({ maxToolCalls: 10 })
      .window("22:00-06:00", "UTC");

    // Narrowing V2 (stricter cap + extra forbid) -> privilegeWidened === false
    const narrowerV2 = strictV1
      .forbid("no-email", { tool: "send_email" })
      .cap({ maxToolCalls: 5 });

    const safeDiff = diffBoxes(strictV1, narrowerV2);
    expect(safeDiff.privilegeWidened).toBe(false);
    expect(safeDiff.wideningReasons).toHaveLength(0);

    // Widened V3 (weakened abort -> rebound, dropped no-sql, raised maxToolCalls, removed window)
    const widenedV3 = createIntentBox("prod-policy")
      .allowTools(["get_order", "stripe_refund", "run_shell"])
      .forbid("max-refund-50", {
        tool: "stripe_refund",
        where: p.gt("args.amount", 50),
        resolution: "rebound",
      })
      .cap({ maxToolCalls: 50 });

    const riskyDiff = diffBoxes(strictV1, widenedV3);
    expect(riskyDiff.privilegeWidened).toBe(true);
    expect(riskyDiff.wideningReasons.length).toBeGreaterThanOrEqual(4);
  });

  it("executes CLI commands (verify, diff --fail-on-widen, hash, schema) deterministically", async () => {
    const policyV1 = createIntentBox("cli-policy")
      .forbid("no-shell", { tool: "exec_shell" })
      .cap({ maxToolCalls: 8 });
    const policyV2Widened = createIntentBox("cli-policy").cap({ maxToolCalls: 25 });
    const brokenPolicy = createIntentBox("broken")
      .requireTool("exec_shell")
      .forbid("no-shell", { tool: "exec_shell" });

    const files: Record<string, string> = {
      "v1.json": serializeAST(policyV1),
      "v2-widened.json": serializeAST(policyV2Widened),
      "broken.json": serializeAST(brokenPolicy),
    };

    const run = async (argv: string[]) => {
      let out = "";
      let err = "";
      const code = await runCli(argv, {
        readFile: async (f) => {
          const content = files[f];
          if (!content) throw new Error(`ENOENT: ${f}`);
          return content;
        },
        stdout: (s) => {
          out += s;
        },
        stderr: (s) => {
          err += s;
        },
      });
      return { code, out, err };
    };

    // 1. intentbox verify v1.json -> 0
    const rVerifyOk = await run(["verify", "v1.json"]);
    expect(rVerifyOk.code).toBe(0);
    expect(rVerifyOk.out).toContain("Verification PASSED");

    // 2. intentbox verify broken.json -> 1
    const rVerifyFail = await run(["verify", "broken.json"]);
    expect(rVerifyFail.code).toBe(1);
    expect(rVerifyFail.err).toContain("CAPABILITY_FORBIDDEN");

    // 3. intentbox diff v1.json v2-widened.json --fail-on-widen -> 1
    const rDiffFail = await run(["diff", "v1.json", "v2-widened.json", "--fail-on-widen"]);
    expect(rDiffFail.code).toBe(1);
    expect(rDiffFail.err).toContain("PRIVILEGE WIDENING DETECTED");

    // 4. intentbox hash v1.json -> matches hashBox(policyV1)
    const rHash = await run(["hash", "v1.json"]);
    expect(rHash.code).toBe(0);
    expect(rHash.out.trim()).toBe(hashBox(policyV1));

    // 5. intentbox schema -> outputs valid JSON Schema
    const rSchema = await run(["schema"]);
    expect(rSchema.code).toBe(0);
    expect(JSON.parse(rSchema.out).title).toBe("IntentBoxAST");
  });

  it("produces deterministic cross-language conformance vectors", () => {
    const org = createIntentBox("conformance-org")
      .forbid("max-refund-50", {
        tool: "stripe_refund",
        where: p.gt("args.amount", 50),
        resolution: "escalate",
      })
      .cap({ maxToolCalls: 10 });

    const task = createIntentBox("conformance-task").forbid("no-delete", {
      tool: "db_delete_*",
      resolution: "abort",
    });

    const composedAB = compose(org, task);
    const composedBA = compose(task, org);

    expect(hashBox(composedAB)).toBe(hashBox(composedBA));
    expect(verify(composedAB).valid).toBe(true);

    const gate = new IntentGate(composedAB, { now: () => 1_700_000_000_000 });
    expect(gate.evaluate({ toolName: "stripe_refund", args: { amount: 25 } }).decision).toBe(
      "allow",
    );
    expect(gate.evaluate({ toolName: "stripe_refund", args: { amount: 75 } }).decision).toBe(
      "escalate",
    );
    expect(gate.evaluate({ toolName: "db_delete_users", args: {} }).decision).toBe("abort");
  });
});
