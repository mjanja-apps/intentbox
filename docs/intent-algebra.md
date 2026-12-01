# Intent Algebra, Builder & Predicate DSL

`@mjanja/intentbox` treats operational boundaries as **first-class algebraic values** rather than ad-hoc `if` statements scattered across tool callbacks.

---

## 1. The Five-Tier Dominance Lattice

Every intent node inside an `IntentBox` belongs to one of five strict precedence tiers:

| Precedence | Tier | Builder Methods | Semantics |
| --- | --- | --- | --- |
| **1 (Highest)** | **Hard Negatives** | `.forbid()`, `.forbidTools()`, `.forbidSequence()`, `.forbidDataFlow()` | **Absorbing elements** (like multiplying by `0`). Once a prohibition enters a box, no positive goal, soft preference, prompt, or sub-agent fork can re-enable it. |
| **2** | **Conditional Tripwires** | `.when(id, pred, narrowFn)` | State-triggered contractions that permanently tighten the active session box mid-flight when a risk signal appears. |
| **3** | **Resource & Temporal Caps** | `.cap()`, `.ttl()`, `.window()` | Hard quantitative ceilings on call counts, cumulative USD spend, session duration, and blocked IANA clock windows. |
| **4** | **Soft Preferences** | `.prefer()`, `.avoid()` | Weighted steering hints (`weight: number`) preserved in the AST for routers, prompt compilers, or semantic evaluators. |
| **5 (Lowest)** | **Positive Intents** | `.positive()`, `.requireTool()` | Declared task goals and required tool capabilities/parameter domains. **Positive intents never grant permission**—they exist so `verify()` can detect unreachable tasks pre-flight. |

### Resolution Dominance Within Tier 1
When multiple hard negative rules match the exact same tool call simultaneously, `IntentSession` resolves the collision deterministically by strictness:

$$\texttt{abort} \succ \texttt{escalate} \succ \texttt{rebound}$$

Ties within the same resolution break lexicographically by `rule.id`, guaranteeing identical runtime behavior regardless of rule declaration order.

---

## 2. Creating an IntentBox

Use `createIntentBox(id)` (or its alias `intentBox(id)`) to construct a root `IntentBox`. Every method is pure and immutable, returning a deeply frozen clone:

```ts
import { createIntentBox, p } from "@mjanja/intentbox";

const billingBox = createIntentBox("billing-support")
  // Tier 5: Positive goal + required capability & parameter range
  .positive("Process customer refund for order #882", {
    id: "goal-refund-882",
    requiredTools: ["get_order", "stripe_refund"],
    requiredWhere: {
      stripe_refund: p.lte("args.amount", 50),
    },
  })

  // Optional explicit allowlist (everything outside is blocked)
  .allowTools(["get_*", "stripe_refund", "send_email"])

  // Tier 1: Deterministic action wall
  .forbid("cap-refund-50", {
    tool: "stripe_refund",
    where: p.gt("args.amount", 50),
    resolution: "escalate",
    reason: "Refunds above $50 require finance manager sign-off.",
  })

  // Tier 1: Shorthand unconditional tool ban
  .forbidTools(["stripe_delete_customer"], {
    id: "no-customer-delete",
    resolution: "abort",
  })

  // Tier 1: Multi-step sequence trajectory ban
  .forbidSequence("no-dump-then-email", ["get_all_orders", "send_email"], {
    withinSteps: 4,
    resolution: "abort",
  })

  // Tier 1: Dual-layer dataflow taint ban
  .forbidDataFlow("no-pii-leak", {
    sourceTag: "pii-read",
    sinkTag: "external-comms",
    mode: "value",
    resolution: "rebound",
    maxRebounds: 2,
  })

  // Tier 2: Conditional mid-session tripwire
  .when(
    "chargeback-freeze",
    p.regex("context.lastUserMessage", "chargeback|subpoena|lawyer", "i"),
    (narrow) => narrow.forbidTools(["stripe_refund"]).cap({ maxToolCalls: 3 }),
  )

  // Tier 3: Quantitative & clock ceilings
  .cap({ maxToolCalls: 10, maxCostUsd: 0.25 })
  .ttl(120_000)
  .window("22:00-07:00", "America/New_York")

  // Tier 4: Soft steering hints
  .prefer("concise-replies", "Keep customer emails under 150 words", { weight: 0.8 })
  .avoid("paid-enrichment", "Avoid paid enrichment APIs when cached data exists", { weight: 0.6 });
```

---

## 3. Formal Composition (`compose`) & Mathematical Laws

`compose(...boxes)` merges any number of `IntentBox` or `NarrowedIntentBox` instances into a single `IntentBox`.

```ts
import { compose } from "@mjanja/intentbox";

const activeBoundary = compose(orgSecurityPolicy, tenantPlanCaps, userPrefs, taskBox);
```

### Merge Semantics
- **`allowedTools` intersect ($\cap$)**:
  - `undefined ∩ ["a", "b"]` $\rightarrow$ `["a", "b"]`
  - `["stripe_*", "send_email"] ∩ ["stripe_refund", "read_db"]` $\rightarrow$ `["stripe_refund"]`
  - `["stripe_*"] ∩ ["stripe_refund_*"]` $\rightarrow$ `["stripe_refund_*"]`
- **`negatives`, `tripwires`, `positives`, `preferences`, and `blockedWindows` union ($\cup$)**: Deduplicated and sorted by canonical 64-bit FNV-1a node hash.
- **Numeric `caps` take `Math.min`**: `maxToolCalls`, `maxCostUsd`, and `ttlMs` clamp to the tightest bound across all composed boxes.
- **`opaquePredicates` merge safely**: If two boxes register *different* JS functions under the *exact same* opaque predicate `id`, `compose()` throws immediately to prevent silent shadowing.

### Verified Algebraic Invariants
`compose()` is property-tested in `tests/laws.test.ts` across hundreds of randomized boxes to guarantee:

1. **Commutativity**: `hashBox(compose(A, B)) === hashBox(compose(B, A))`
2. **Associativity**: `hashBox(compose(compose(A, B), C)) === hashBox(compose(A, compose(B, C)))`
3. **Idempotence**: `hashBox(compose(A, A)) === hashBox(A)`
4. **Negative Dominance**: Adding positive intents or soft preferences never weakens any negative intent from any constituent box.

---

## 4. Monotonic Sub-Agent Delegation (`fork`)

When a parent orchestrator delegates work to a sub-agent, call `parentBox.fork(childId)`:

```ts
const childBox = parentBox
  .fork("research-subagent")
  .allowTools(["search_docs"]) // Intersects with parent's allowlist
  .cap({ maxToolCalls: 4 });   // Clamped via Math.min against parent's cap
```

`fork()` enforces **strict downward monotonicity** ($\text{child} \subseteq \text{parent}$) at two levels:

1. **Compile-Time Type Narrowing**: `fork()` returns `NarrowedIntentBox`, which omits `.positive()` and `.requireTool()` from its TypeScript type signature.
2. **Runtime Enforcement**:
   - The underlying JS object omits `.positive` and `.requireTool` (`undefined` even if cast to `any`).
   - Calling `.cap({ maxToolCalls: 999 })` on a child whose parent has `maxToolCalls: 10` evaluates `Math.min(10, 999)` $\rightarrow$ `10`.
   - Calling `.allowTools(["drop_db"])` when the parent only allows `["search_docs"]` intersects to `[]` (blocking all tools).
   - `childBox.ast.parentIds` records the lineage of parent box IDs for audit traceability.

---

## 5. The Dual Predicate DSL (`p.*`)

All predicate paths are validated eagerly at build time. Paths that do not start with `args.`, `context.`, or equal `toolName` automatically normalize to `args.<path>` (so `"amount"` and `"args.amount"` are equivalent everywhere).

> **Prototype Pollution Protection**: Any dot path containing `__proto__`, `prototype`, or `constructor` throws a `TypeError` at build time, fails `verify()` with `UNSAFE_PATH`, and resolves to `undefined` at runtime.

### Pure AST Constructors (100% JSON-Serializable & Statically Verifiable)

| Constructor | Example | Evaluated Behavior |
| --- | --- | --- |
| `p.eq(path, value)` | `p.eq("args.currency", "USD")` | Strict equality (`===`) against number, string, or boolean |
| `p.neq(path, value)` | `p.neq("args.env", "prod")` | Strict inequality (`!==`) |
| `p.gt(path, value)` | `p.gt("args.amount", 50)` | Numeric or lexicographic `>` |
| `p.gte(path, value)` | `p.gte("args.amount", 50)` | Numeric or lexicographic `>=` |
| `p.lt(path, value)` | `p.lt("args.priority", 3)` | Numeric or lexicographic `<` |
| `p.lte(path, value)` | `p.lte("args.limit", 100)` | Numeric or lexicographic `<=` |
| `p.in(path, values)` | `p.in("args.tier", ["free", "pro"])` | Membership in scalar array |
| `p.notIn(path, values)` | `p.notIn("args.region", ["eu", "uk"])` | Non-membership (returns `true` if path is `undefined`) |
| `p.regex(path, pattern, flags?)` | `p.regex("args.to", "@acme\\.com$", "i")` | Bounded regex match (scans first `8,192` chars) |
| `p.tainted(label, path?)` | `p.tainted("pii")` | `true` if session carries `label` taint (and optional `path` is defined) |
| `p.and(...clauses)` | `p.and(p.gt("amount", 50), p.eq("vip", false))` | Logical conjunction (short-circuiting) |
| `p.or(...clauses)` | `p.or(p.eq("role", "guest"), p.gt("risk", 8))` | Logical disjunction (short-circuiting) |
| `p.not(clause)` | `p.not(p.regex("args.url", "^https://"))` | Logical negation |

### Opaque Runtime Escape Hatch (`p.opaque`)

When a rule genuinely requires live host state (e.g., querying an in-memory rate-limiter or feature flag), use `p.opaque(id, fn, description?)`:

```ts
const box = createIntentBox("custom-check").forbid("block-suspended-tenant", {
  tool: "*",
  where: p.opaque(
    "is-tenant-suspended",
    ({ context }) => suspendedTenantsSet.has(String(context?.tenantId)),
    "Blocks tool calls if tenantId is in the live suspended set",
  ),
  resolution: "abort",
});
```

How `p.opaque` preserves AST portability:
- `box.toAST()` records only `{ "op": "opaque", "id": "is-tenant-suspended", "description": "..." }`—pure JSON with zero function closures.
- The JS function is extracted via an internal `Symbol` into `box.opaquePredicates` (`ReadonlyMap<string, OpaquePredicateFn>`).
- `verify(box)` flags `OPAQUE_PREDICATE` as a warning and reflects the exact coverage drop in `report.staticCoverage` and `report.stats.ruleStaticCoverage`.
- When rehydrating from JSON via `boxFromAST(ast, opaquePredicatesMap)`, pass the `Map` of runtime closures back in.
