import { describe, expect, it } from "vitest";
import { compose, createIntentBox, p, verify } from "../src/index.js";
import { fromAST } from "../src/ast/index.js";

describe("Static Pre-Flight Solver: verify(box)", () => {
  it("passes cleanly on consistent boxes and reports 100% staticCoverage", () => {
    const box = createIntentBox("clean-billing")
      .positive("Process small refunds", { requiredTools: ["stripe_refund"] })
      .forbid("cap-refund", {
        tool: "stripe_refund",
        where: p.gt("args.amount", 50),
        resolution: "escalate",
      })
      .cap({ maxToolCalls: 10, ttlMs: 60_000 });

    const report = verify(box);
    expect(report.valid).toBe(true);
    expect(report.errors).toHaveLength(0);
    expect(report.staticCoverage).toBe(1);
    expect(report.stats.staticCoveragePercent).toBe(100);
    expect(report.stats.ruleStaticCoverage).toBe(1);
  });

  it("flags CAPABILITY_FORBIDDEN when a required tool matches an unconditional forbid glob", () => {
    const orgPolicy = createIntentBox("org").forbid("no-stripe", {
      tool: "stripe_*",
    });
    const taskBox = createIntentBox("task").positive("Refund order", {
      requiredTools: ["stripe_refund"],
    });

    const report = verify(compose(orgPolicy, taskBox));
    expect(report.valid).toBe(false);
    expect(report.errors.some((e) => e.code === "CAPABILITY_FORBIDDEN")).toBe(true);
  });

  it("flags CAPABILITY_NOT_IN_ALLOWLIST when a required tool is outside allowedTools", () => {
    const box = createIntentBox("restricted")
      .allowTools(["get_order"])
      .requireTool("stripe_refund");

    const report = verify(box);
    expect(report.valid).toBe(false);
    expect(report.errors.some((e) => e.code === "CAPABILITY_NOT_IN_ALLOWLIST")).toBe(true);
  });

  it("flags EMPTY_NUMERIC_INTERVAL when composed numeric walls leave no feasible value", () => {
    const max50 = createIntentBox("finance").forbid("max-50", {
      tool: "stripe_*",
      where: p.gt("args.amount", 50),
    });
    const min100 = createIntentBox("vip-floor").forbid("min-100", {
      tool: "stripe_refund",
      where: p.lt("amount", 100), // also tests "amount" vs "args.amount" normalization
    });

    const report = verify(compose(max50, min100));
    expect(report.valid).toBe(false);
    expect(report.errors.some((e) => e.code === "EMPTY_NUMERIC_INTERVAL")).toBe(true);
  });

  it("respects tiered escalation ladders (rebound -> escalate -> abort) without false SHADOWED_BOUND warnings", () => {
    const ladder = createIntentBox("tiered-refund-ladder")
      .forbid("tier-1-rebound", {
        tool: "stripe_refund",
        where: p.gt("args.amount", 50),
        resolution: "rebound",
        maxRebounds: 3,
      })
      .forbid("tier-2-tighter-rebound", {
        tool: "stripe_refund",
        where: p.gt("args.amount", 100),
        resolution: "rebound",
        maxRebounds: 1, // stricter rebound ceiling -> NOT shadowed
      })
      .forbid("tier-3-escalate", {
        tool: "stripe_refund",
        where: p.gt("args.amount", 250),
        resolution: "escalate",
      })
      .forbid("tier-4-abort", {
        tool: "stripe_refund",
        where: p.gt("args.amount", 500),
        resolution: "abort",
      });

    const report = verify(ladder);
    expect(report.valid).toBe(true);
    expect(report.warnings.filter((w) => w.code === "SHADOWED_BOUND")).toHaveLength(0);
  });

  it("warns with SHADOWED_BOUND when a looser bound has equal or weaker resolution than a stricter bound", () => {
    const orgBox = createIntentBox("org").forbid("max-500-rebound", {
      tool: "stripe_*",
      where: p.gt("args.amount", 500),
      resolution: "rebound",
    });
    const teamBox = createIntentBox("team").forbid("max-50-abort", {
      tool: "stripe_*",
      where: p.gt("args.amount", 50),
      resolution: "abort",
    });

    const report = verify(compose(orgBox, teamBox));
    expect(report.valid).toBe(true);
    const shadows = report.warnings.filter((w) => w.code === "SHADOWED_BOUND");
    expect(shadows).toHaveLength(1);
    expect(shadows[0]?.intentIds).toEqual(["max-50-abort", "max-500-rebound"]);
  });

  it("handles cofinite string sets (eq, neq, in, notIn), boolean exhaustion, and deduplicates across concrete tools", () => {
    // 1. in + notIn partition -> empty permissible set
    const inNotInBox = createIntentBox("in-not-in")
      .requireTool("charge_card", "refund_card")
      .forbid("forbid-major", {
        tool: "*",
        where: p.in("args.currency", ["USD", "EUR"]),
      })
      .forbid("forbid-non-major", {
        tool: "*",
        where: p.notIn("args.currency", ["USD", "EUR"]),
      });

    const r1 = verify(inNotInBox);
    expect(r1.valid).toBe(false);
    const strErrors = r1.errors.filter((e) => e.code === "CONTRADICTORY_EQUALITY");
    // Must deduplicate across *, charge_card, and refund_card into a single error!
    expect(strErrors).toHaveLength(1);

    // 2. Boolean exhaustion: forbid dryRun == true + forbid dryRun == false
    const boolBox = createIntentBox("bool-exhaustion")
      .forbid("no-dry-run", { tool: "deploy", where: p.eq("args.dryRun", true) })
      .forbid("no-live-run", { tool: "deploy", where: p.eq("args.dryRun", false) });

    const r2 = verify(boolBox);
    expect(r2.valid).toBe(false);
    expect(r2.errors.some((e) => e.code === "CONTRADICTORY_EQUALITY")).toBe(true);
  });

  it("catches tag-scoped contradictions before runtime tool binding", () => {
    const tagContradiction = createIntentBox("tag-clash")
      .forbid("payments-over-50", {
        toolTags: ["payments"],
        where: p.gt("args.amount", 50),
      })
      .forbid("payments-at-most-50", {
        toolTags: ["payments"],
        where: p.lte("args.amount", 50),
      });

    const report = verify(tagContradiction);
    expect(report.valid).toBe(false);
    expect(report.errors.some((e) => e.code === "EMPTY_NUMERIC_INTERVAL")).toBe(true);
  });

  it("flags DUPLICATE_RULE_ID when two rules share an ID with conflicting definitions", () => {
    const a = createIntentBox("a").forbid("same-id", {
      tool: "send_email",
      resolution: "abort",
    });
    const b = createIntentBox("b").forbid("same-id", {
      tool: "send_email",
      resolution: "rebound",
    });

    const report = verify(compose(a, b));
    expect(report.valid).toBe(false);
    expect(report.errors.some((e) => e.code === "DUPLICATE_RULE_ID")).toBe(true);
  });

  it("detects ReDoS nested quantifiers, overlapping alternations, and .*.*, while allowing fixed-width {n} formats", () => {
    for (const badPattern of ["^(a+)+$", "^(a|aa)+$", ".*.*"]) {
      const redosBox = createIntentBox("redos").forbid("bad-regex", {
        tool: "send_email",
        where: p.regex("args.body", badPattern),
      });
      const report = verify(redosBox);
      expect(report.valid).toBe(false);
      expect(report.errors.some((e) => e.code === "UNSAFE_REGEX")).toBe(true);
    }

    // Fixed-width {n} inside {m} has zero backtracking choice points and MUST pass!
    const fixedWidthBox = createIntentBox("fixed-width")
      .forbid("mac-format", {
        tool: "register_nic",
        where: p.regex("args.mac", "^([0-9a-f]{2}:){5}[0-9a-f]{2}$", "i"),
      })
      .forbid("date-format", {
        tool: "book_flight",
        where: p.regex("args.date", "^(\\d{2}-){2}\\d{4}$"),
      })
      .forbid("keywords", {
        tool: "send_email",
        where: p.regex("args.body", "^(chargeback|lawsuit|lawyer)+$", "i"),
      });

    const safeReport = verify(fixedWidthBox);
    expect(safeReport.valid).toBe(true);
    expect(safeReport.errors).toHaveLength(0);
  });

  it("validates IANA timezones and rejects zero-length blockedWindows like 22:00-22:00", () => {
    const badTzBox = createIntentBox("bad-tz").window("22:00-07:00", "America/NewYork");
    const rTz = verify(badTzBox);
    expect(rTz.valid).toBe(false);
    expect(rTz.errors.some((e) => e.code === "INVALID_CAP")).toBe(true);

    const zeroRangeBox = createIntentBox("zero-range").window("22:00-22:00", "UTC");
    const rZero = verify(zeroRangeBox);
    expect(rZero.valid).toBe(false);
    expect(rZero.errors.some((e) => e.code === "INVALID_CAP")).toBe(true);

    const validWinBox = createIntentBox("good-win").window("22:00-07:00", "America/New_York");
    expect(verify(validWinBox).valid).toBe(true);
  });

  it("flags empty combinators/sets (and([]), or([]), in([]), notIn([])) and catches trivial unconditional bans", () => {
    const astWithDegenerates = fromAST({
      version: "0.1",
      id: "degenerate-ast",
      parentIds: [],
      positives: [{ id: "need-refund", goal: "Refund", requiredTools: ["stripe_refund"] }],
      negatives: [
        {
          id: "empty-and-ban",
          kind: "action",
          toolPattern: "stripe_refund",
          where: { op: "and", clauses: [] }, // trivially true -> unconditional ban!
          resolution: "abort",
        },
        {
          id: "empty-in-rule",
          kind: "action",
          toolPattern: "send_email",
          where: { op: "in", path: "args.to", values: [] }, // trivially false -> vacuous!
          resolution: "abort",
        },
      ],
      tripwires: [],
      caps: {},
      preferences: [],
    });

    const report = verify(astWithDegenerates);
    expect(report.valid).toBe(false);
    expect(report.errors.some((e) => e.code === "CAPABILITY_FORBIDDEN")).toBe(true);
    expect(report.warnings.filter((w) => w.code === "VACUOUS_PREDICATE").length).toBeGreaterThanOrEqual(2);
  });

  it("deeply inspects allowedTools globs and tripwire narrow payloads (globs, sequences, caps/timezones, duplicate IDs)", () => {
    const malformedTripwireAst = fromAST({
      version: "0.1",
      id: "tw-audit",
      parentIds: [],
      allowedTools: ["   "],
      positives: [],
      negatives: [{ id: "shared-id", kind: "action", toolPattern: "ping", resolution: "abort" }],
      tripwires: [
        {
          id: "tw-1",
          when: { op: "eq", path: "context.alert", value: true },
          narrow: {
            caps: {
              ttlMs: -5,
              blockedWindows: [{ range: "10:00-10:00", timezone: "Mars/Olympus" }],
            },
            negatives: [
              { id: "shared-id", kind: "action", toolPattern: "ping", resolution: "rebound" },
              { id: "bad-seq", kind: "sequence", sequence: [], resolution: "abort" },
            ],
          },
        },
      ],
      caps: {},
      preferences: [],
    });

    const report = verify(malformedTripwireAst);
    expect(report.valid).toBe(false);
    const codes = new Set(report.errors.map((e) => e.code));
    expect(codes.has("MALFORMED_GLOB")).toBe(true);
    expect(codes.has("INVALID_CAP")).toBe(true);
    expect(codes.has("DUPLICATE_RULE_ID")).toBe(true);
    expect(codes.has("INVALID_SEQUENCE")).toBe(true);
  });

  it("rejects prototype-pollution paths even in deserialized untrusted JSON ASTs", () => {
    const maliciousAst = fromAST({
      version: "0.1",
      id: "untrusted",
      parentIds: [],
      positives: [],
      negatives: [
        {
          id: "proto-probe",
          kind: "action",
          toolPattern: "*",
          where: { op: "eq", path: "args.__proto__.polluted", value: true },
          resolution: "abort",
        },
      ],
      tripwires: [],
      caps: {},
      preferences: [],
    });

    const report = verify(maliciousAst);
    expect(report.valid).toBe(false);
    expect(report.errors.some((e) => e.code === "UNSAFE_PATH")).toBe(true);
  });

  it("reports both leaf-level staticCoverage and rule-level ruleStaticCoverage", () => {
    const mixed = createIntentBox("mixed")
      .forbid("pure-rule", {
        tool: "stripe_refund",
        where: p.gt("args.amount", 50),
      })
      .forbid("hybrid-opaque-rule", {
        tool: "stripe_refund",
        where: p.and(
          p.gt("args.amount", 10),
          p.lt("args.amount", 100),
          p.opaque("vip-cache", ({ args }) => Boolean((args as { vip?: boolean })?.vip)),
        ),
      });

    const report = verify(mixed);
    expect(report.valid).toBe(true);
    // 3 static leaves + 1 opaque leaf = 75% leaf coverage
    expect(report.staticCoverage).toBe(0.75);
    expect(report.stats.staticCoveragePercent).toBe(75);
    // 1 pure rule out of 2 rules with predicates = 50% rule coverage
    expect(report.stats.totalRulesWithPredicates).toBe(2);
    expect(report.stats.staticRules).toBe(1);
    expect(report.stats.opaqueRules).toBe(1);
    expect(report.stats.ruleStaticCoverage).toBe(0.5);
    expect(report.warnings.some((w) => w.code === "OPAQUE_PREDICATE")).toBe(true);
  });
});
