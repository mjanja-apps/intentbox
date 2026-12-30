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

  describe("diffBoxes widening coverage", () => {
    it("flags toolPattern widening (specific glob -> wildcard)", () => {
      const before = createIntentBox("pol").forbid("no-sql", {
        tool: "run_sql",
        resolution: "abort",
      });
      const after = createIntentBox("pol").forbid("no-sql", {
        toolPattern: "*",
        resolution: "abort",
      });
      const d = diffBoxes(before, after);
      expect(d.modifiedNegatives).toContain("no-sql");
      expect(d.privilegeWidened).toBe(true);
      expect(d.wideningReasons.some((r) => r.includes("toolPattern"))).toBe(true);
    });

    it("flags toolPattern narrowing as non-widening (wildcard -> specific)", () => {
      const before = createIntentBox("pol").forbid("no-sql", {
        toolPattern: "*",
        resolution: "abort",
      });
      const after = createIntentBox("pol").forbid("no-sql", {
        tool: "run_sql",
        resolution: "abort",
      });
      const d = diffBoxes(before, after);
      expect(d.privilegeWidened).toBe(false);
    });

    it("flags toolTags removal (broadening rule scope)", () => {
      const before = createIntentBox("pol").forbid("tagged", {
        toolTags: ["db", "write"],
        resolution: "abort",
      });
      const after = createIntentBox("pol").forbid("tagged", {
        resolution: "abort",
      });
      const d = diffBoxes(before, after);
      expect(d.privilegeWidened).toBe(true);
      expect(d.wideningReasons.some((r) => r.includes("toolTags"))).toBe(true);
    });

    it("flags where weakening (amount > 100 -> amount > 10000) and where removal", () => {
      const strict = createIntentBox("pol").forbid("cap-100", {
        tool: "stripe_refund",
        where: p.gt("args.amount", 100),
        resolution: "abort",
      });
      const weak = createIntentBox("pol").forbid("cap-100", {
        tool: "stripe_refund",
        where: p.gt("args.amount", 10000),
        resolution: "abort",
      });
      const d1 = diffBoxes(strict, weak);
      expect(d1.privilegeWidened).toBe(true);

      const unconditional = createIntentBox("pol").forbid("cap-100", {
        tool: "stripe_refund",
        resolution: "abort",
      });
      const d2 = diffBoxes(strict, unconditional);
      expect(d2.privilegeWidened).toBe(true);
      expect(d2.wideningReasons.some((r) => r.includes("where"))).toBe(true);
    });

    it("flags dataflowMode strict -> value widening", () => {
      const strict = createIntentBox("pol").forbidDataFlow("no-leak", {
        sourceTag: "secrets",
        sinkTag: "egress",
        mode: "strict",
        resolution: "abort",
      });
      const weak = createIntentBox("pol").forbidDataFlow("no-leak", {
        sourceTag: "secrets",
        sinkTag: "egress",
        mode: "value",
        resolution: "abort",
      });
      const d = diffBoxes(strict, weak);
      expect(d.privilegeWidened).toBe(true);
      expect(d.wideningReasons.some((r) => r.includes("dataflowMode"))).toBe(true);
    });

    it("flags sequence shortening and withinSteps growth", () => {
      const before = createIntentBox("pol").forbidSequence("seq", [
        "read_db",
        "http_post",
      ]);
      const shortSeq = createIntentBox("pol").forbidSequence("seq", ["read_db"]);
      const d1 = diffBoxes(before, shortSeq);
      expect(d1.privilegeWidened).toBe(true);
      expect(d1.wideningReasons.some((r) => r.includes("sequence"))).toBe(true);

      const wideWindow = createIntentBox("pol").forbidSequence("seq", [
        "read_db",
        "http_post",
      ]);
      // withinSteps 5 vs 2 (wider window = easier to trigger)
      const before2 = createIntentBox("pol").forbidSequence("seq2", ["a", "b"], {
        withinSteps: 2,
      });
      const after2 = createIntentBox("pol").forbidSequence("seq2", ["a", "b"], {
        withinSteps: 5,
      });
      const d2 = diffBoxes(before2, after2);
      expect(d2.privilegeWidened).toBe(true);
      expect(d2.wideningReasons.some((r) => r.includes("withinSteps"))).toBe(true);
    });

    it("flags removed and modified tripwires", () => {
      const withTw = createIntentBox("pol").when("freeze", p.eq("context.x", "1"), (b) =>
        b.forbidTools(["shell"]),
      );
      const withoutTw = createIntentBox("pol");
      const d1 = diffBoxes(withTw, withoutTw);
      expect(d1.privilegeWidened).toBe(true);
      expect(d1.wideningReasons.some((r) => r.includes("Tripwire"))).toBe(true);

      const modifiedTw = createIntentBox("pol").when("freeze", p.eq("context.x", "2"), (b) =>
        b.forbidTools(["shell"]),
      );
      const d2 = diffBoxes(withTw, modifiedTw);
      expect(d2.privilegeWidened).toBe(true);
    });
  });

  describe("validateASTSchema parity", () => {
    it("rejects unknown keys on root, positives, negatives, tripwires, caps, preferences", () => {
      expect(
        validateASTSchema({ version: "0.1", id: "x", nope: 1 }).valid,
      ).toBe(false);
      expect(
        validateASTSchema({
          version: "0.1",
          id: "x",
          parentIds: [],
          positives: [{ id: "p", goal: "g", extra: 1 }],
          negatives: [],
          tripwires: [],
          caps: {},
          preferences: [],
        }).valid,
      ).toBe(false);
      expect(
        validateASTSchema({
          version: "0.1",
          id: "x",
          parentIds: [],
          positives: [],
          negatives: [{ id: "n", kind: "action", resolution: "abort", bogus: true }],
          tripwires: [],
          caps: {},
          preferences: [],
        }).valid,
      ).toBe(false);
      expect(
        validateASTSchema({
          version: "0.1",
          id: "x",
          parentIds: [],
          positives: [],
          negatives: [],
          tripwires: [{ id: "t", when: { op: "eq", path: "a", value: 1 }, narrow: {}, weird: 1 }],
          caps: {},
          preferences: [],
        }).valid,
      ).toBe(false);
      expect(
        validateASTSchema({
          version: "0.1",
          id: "x",
          parentIds: [],
          positives: [],
          negatives: [],
          tripwires: [],
          caps: { maxToolCalls: 0, phantom: 1 },
          preferences: [],
        }).valid,
      ).toBe(false);
      expect(
        validateASTSchema({
          version: "0.1",
          id: "x",
          parentIds: [],
          positives: [],
          negatives: [],
          tripwires: [],
          caps: {},
          preferences: [{ id: "pr", kind: "prefer", statement: "s", weight: 1, fake: 1 }],
        }).valid,
      ).toBe(false);
    });

    it("validates caps bounds and blockedWindows format/timezone", () => {
      const base = {
        version: "0.1",
        id: "x",
        parentIds: [],
        positives: [],
        negatives: [],
        tripwires: [],
        caps: {},
        preferences: [],
      };
      expect(
        validateASTSchema({ ...base, caps: { maxToolCalls: -1 } }).valid,
      ).toBe(false);
      expect(
        validateASTSchema({ ...base, caps: { maxCostUsd: -5 } }).valid,
      ).toBe(false);
      expect(
        validateASTSchema({ ...base, caps: { ttlMs: 0 } }).valid,
      ).toBe(false);
      expect(
        validateASTSchema({
          ...base,
          caps: { blockedWindows: [{ range: "25:00-06:00", timezone: "UTC" }] },
        }).valid,
      ).toBe(false);
      expect(
        validateASTSchema({
          ...base,
          caps: { blockedWindows: [{ range: "22:00-06:00", timezone: "Not/AZone" }] },
        }).valid,
      ).toBe(false);
      expect(
        validateASTSchema({
          ...base,
          caps: { blockedWindows: [{ range: "22:00-06:00", timezone: "UTC" }] },
        }).valid,
      ).toBe(true);
    });

    it("validates negatives sequence, withinSteps, maxRebounds, dataflowMode", () => {
      const base = {
        version: "0.1",
        id: "x",
        parentIds: [],
        positives: [],
        negatives: [],
        tripwires: [],
        caps: {},
        preferences: [],
      };
      expect(
        validateASTSchema({
          ...base,
          negatives: [{ id: "n", kind: "sequence", sequence: [], resolution: "abort" }],
        }).valid,
      ).toBe(false);
      expect(
        validateASTSchema({
          ...base,
          negatives: [{ id: "n", kind: "sequence", sequence: ["a"], withinSteps: 0, resolution: "abort" }],
        }).valid,
      ).toBe(false);
      expect(
        validateASTSchema({
          ...base,
          negatives: [{ id: "n", kind: "action", resolution: "abort", maxRebounds: -1 }],
        }).valid,
      ).toBe(false);
      expect(
        validateASTSchema({
          ...base,
          negatives: [{ id: "n", kind: "dataflow", resolution: "abort", dataflowMode: "loose" }],
        }).valid,
      ).toBe(false);
    });

    it("rejects bad regexes and unsafe dot paths in predicates", () => {
      const predBadRegex = {
        op: "regex",
        path: "args.amount",
        pattern: "(?",
      };
      expect(
        validateASTSchema({
          version: "0.1",
          id: "x",
          parentIds: [],
          positives: [],
          negatives: [{ id: "n", kind: "action", resolution: "abort", where: predBadRegex }],
          tripwires: [],
          caps: {},
          preferences: [],
        }).valid,
      ).toBe(false);

      const predProtoPath = {
        op: "eq",
        path: "__proto__.x",
        value: 1,
      };
      expect(
        validateASTSchema({
          version: "0.1",
          id: "x",
          parentIds: [],
          positives: [],
          negatives: [{ id: "n", kind: "action", resolution: "abort", where: predProtoPath }],
          tripwires: [],
          caps: {},
          preferences: [],
        }).valid,
      ).toBe(false);

      const predEmptySeg = {
        op: "eq",
        path: "args..amount",
        value: 1,
      };
      expect(
        validateASTSchema({
          version: "0.1",
          id: "x",
          parentIds: [],
          positives: [],
          negatives: [{ id: "n", kind: "action", resolution: "abort", where: predEmptySeg }],
          tripwires: [],
          caps: {},
          preferences: [],
        }).valid,
      ).toBe(false);
    });
  });
});
