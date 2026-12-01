import { describe, expect, it } from "vitest";
import {
  boxFromAST,
  compose,
  createIntentBox,
  IntentGate,
  p,
  type IntentBox,
} from "../src/index.js";
import {
  canonicalStringify,
  diffBoxes,
  fromAST,
  hashBox,
  serializeAST,
  toAST,
} from "../src/ast/index.js";

/** Simple deterministic Mulberry32 PRNG for reproducible property-based tests. */
function createPrng(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function generateRandomBox(id: string, rand: () => number): IntentBox {
  const toolsPool = ["stripe_refund", "stripe_charge", "send_email", "read_db", "http_post"];
  const resolutions = ["abort", "escalate", "rebound"] as const;

  let box = createIntentBox(id);

  // Optional allowlist
  if (rand() < 0.4) {
    const picked = toolsPool.filter(() => rand() < 0.7);
    if (picked.length > 0) {
      box = box.allowTools(picked);
    }
  }

  // 1..3 random negative rules
  const numNegs = 1 + Math.floor(rand() * 3);
  for (let i = 0; i < numNegs; i++) {
    const tool = toolsPool[Math.floor(rand() * toolsPool.length)]!;
    const threshold = Math.floor(rand() * 500);
    const resolution = resolutions[Math.floor(rand() * resolutions.length)]!;
    box = box.forbid(`${id}-neg-${i}`, {
      tool,
      where: p.gt("args.amount", threshold),
      resolution,
    });
  }

  // Optional caps
  if (rand() < 0.6) {
    box = box.cap({
      maxToolCalls: 2 + Math.floor(rand() * 20),
      ttlMs: 5_000 + Math.floor(rand() * 60_000),
    });
  }

  return box;
}

describe("Canonical Serialization & Structural Hashing", () => {
  it("produces identical hashes regardless of object key insertion order", () => {
    const objA = { b: 2, a: 1, nested: { z: true, y: [3, 2, 1] } };
    const objB = { nested: { y: [3, 2, 1], z: true }, a: 1, b: 2 };
    expect(canonicalStringify(objA)).toBe(canonicalStringify(objB));
  });

  it("round-trips IntentBox -> JSON -> IntentBoxAST -> IntentBox with identical hash", () => {
    const original = createIntentBox("billing-v1")
      .positive("Handle customer refunds", { requiredTools: ["stripe_refund"] })
      .forbid("cap-50", {
        tool: "stripe_refund",
        where: p.gt("args.amount", 50),
        resolution: "escalate",
      })
      .cap({ maxToolCalls: 10, ttlMs: 30_000 })
      .window("22:00-07:00", "UTC")
      .prefer("cheap-model", "Prefer flash tier models", { weight: 0.8 });

    const serialized = serializeAST(original);
    const parsedAst = fromAST(serialized);
    const rehydrated = boxFromAST(parsedAst);

    expect(hashBox(rehydrated)).toBe(hashBox(original));
    expect(toAST(rehydrated)).toEqual(toAST(original));
  });

  it("computes structured diffs between policy revisions", () => {
    const v1 = createIntentBox("policy")
      .forbid("no-sql", { tool: "run_sql" })
      .cap({ maxToolCalls: 20 });

    const v2 = v1
      .forbid("no-email", { tool: "send_email" })
      .cap({ maxToolCalls: 10 });

    const diff = diffBoxes(v1, v2);
    expect(diff.identical).toBe(false);
    expect(diff.addedNegatives).toEqual(["no-email"]);
    expect(diff.removedNegatives).toEqual([]);
    expect(diff.changedCaps).toEqual(["maxToolCalls"]);
  });
});

describe("Algebraic Laws (Property-Based Suite)", () => {
  it("satisfies Commutativity: compose(A, B) === compose(B, A) across 100 random pairs", () => {
    const rand = createPrng(0xdecafbad);

    for (let trial = 0; trial < 100; trial++) {
      const boxA = generateRandomBox(`boxA-${trial}`, rand);
      const boxB = generateRandomBox(`boxB-${trial}`, rand);

      const ab = compose(boxA, boxB);
      const ba = compose(boxB, boxA);

      expect(hashBox(ab)).toBe(hashBox(ba));
      expect(toAST(ab)).toEqual(toAST(ba));

      // Verify identical runtime decision on probe tool calls
      const gateAB = new IntentGate(ab, { now: () => 1_000 });
      const gateBA = new IntentGate(ba, { now: () => 1_000 });
      const resAB = gateAB.evaluate({ toolName: "stripe_refund", args: { amount: 250 } });
      const resBA = gateBA.evaluate({ toolName: "stripe_refund", args: { amount: 250 } });
      expect(resAB.decision).toBe(resBA.decision);
    }
  });

  it("satisfies Associativity: compose(compose(A, B), C) === compose(A, compose(B, C)) across 100 triples", () => {
    const rand = createPrng(0x12345678);

    for (let trial = 0; trial < 100; trial++) {
      const a = generateRandomBox(`A-${trial}`, rand);
      const b = generateRandomBox(`B-${trial}`, rand);
      const c = generateRandomBox(`C-${trial}`, rand);

      const left = compose(compose(a, b), c);
      const right = compose(a, compose(b, c));

      expect(hashBox(left)).toBe(hashBox(right));
      expect(toAST(left)).toEqual(toAST(right));
    }
  });

  it("satisfies Idempotence: compose(A, A) === A", () => {
    const rand = createPrng(42);
    for (let trial = 0; trial < 50; trial++) {
      const a = generateRandomBox(`idem-${trial}`, rand);
      const aa = compose(a, a);
      expect(hashBox(aa)).toBe(hashBox(a));
    }
  });

  it("satisfies Negative Dominance: hard negatives absorb positive intents & stricter resolutions win regardless of merge order", () => {
    const strictOrg = createIntentBox("org").forbid("hard-abort", {
      tool: "stripe_*",
      where: p.gt("args.amount", 100),
      resolution: "abort",
    });

    const lenientTask = createIntentBox("task")
      .positive("Issue VIP $500 refund", { requiredTools: ["stripe_refund"] })
      .forbid("soft-rebound", {
        tool: "stripe_refund",
        where: p.gt("args.amount", 50),
        resolution: "rebound",
      });

    const merged1 = compose(strictOrg, lenientTask);
    const merged2 = compose(lenientTask, strictOrg);

    const r1 = new IntentGate(merged1).evaluate({
      toolName: "stripe_refund",
      args: { amount: 250 },
    });
    const r2 = new IntentGate(merged2).evaluate({
      toolName: "stripe_refund",
      args: { amount: 250 },
    });

    expect(r1.decision).toBe("abort");
    expect(r2.decision).toBe("abort");
  });

  it("satisfies Monotonic Delegation: fork() strips widening methods at compile time & runtime and cannot raise caps", () => {
    const parent = createIntentBox("parent")
      .allowTools(["stripe_refund", "get_order", "send_email"])
      .forbid("no-over-50", { tool: "stripe_refund", where: p.gt("args.amount", 50) })
      .cap({ maxToolCalls: 5, maxCostUsd: 1.5, ttlMs: 10_000 });

    const child = parent
      .fork("sub-agent")
      // Attempting to raise caps above parent limits must clamp to parent's stricter ceiling
      .cap({ maxToolCalls: 999, maxCostUsd: 500, ttlMs: 999_999 })
      // Attempting to widen allowlist must intersect with parent's allowlist
      .allowTools(["get_order", "drop_database"]);

    // Compile-time narrowing verification: NarrowedIntentBox does not expose positive() or requireTool()
    // @ts-expect-error NarrowedIntentBox omits positive() to prevent goal widening
    expect(child.positive).toBeUndefined();
    // @ts-expect-error NarrowedIntentBox omits requireTool() to prevent capability widening
    expect(child.requireTool).toBeUndefined();

    // Runtime immutability & ceiling enforcement
    expect(child.ast.caps.maxToolCalls).toBe(5);
    expect(child.ast.caps.maxCostUsd).toBe(1.5);
    expect(child.ast.caps.ttlMs).toBe(10_000);
    expect(child.ast.allowedTools).toEqual(["get_order"]);
    expect(child.ast.parentIds).toContain("parent");

    // Mutating frozen AST arrays at runtime must throw
    expect(() => {
      (child.ast.negatives as unknown as unknown[]).pop();
    }).toThrow();
  });
});
