# Static Pre-Flight Verification (`verify`)

Because `@mjanja/intentbox` compiles boundaries into structured AST nodes rather than opaque prompt prose, `verify(box)` can mathematically audit a composed policy **synchronously in `< 1 ms` with zero network or LLM calls**—catching impossible agent configurations at build time, in CI, or right before spinning up an agent session.

```ts
import { verify } from "@mjanja/intentbox";
// Or standalone solver subpath:
// import { verify } from "@mjanja/intentbox/verify";

const report = verify(composedBox);
if (!report.valid) {
  for (const err of report.errors) {
    console.error(`[${err.code}] ${err.message}`);
  }
}
```

---

## 1. What `verify()` Solves & Audits

### Pass 1 & 2: Caps, Clock Windows, Allowlists, Duplicate IDs & Tripwires
- **Quantitative Caps**: Rejects negative/NaN `maxToolCalls` or `maxCostUsd`, non-positive `ttlMs`, and `maxToolCalls === 0` when positive intents require tool execution (`INVALID_CAP`).
- **Operational Time Windows**: Validates `"HH:MM-HH:MM"` 24-hour syntax, rejects ambiguous zero-length endpoints (`"22:00-22:00"`), and validates IANA timezone identifiers (e.g., rejecting typos like `"America/NewYork"`) via `Intl.DateTimeFormat` (`INVALID_CAP`).
- **Allowlists & Globs**: Rejects empty or control-character patterns in `allowedTools`, `toolPattern`, and `toolTags` (`MALFORMED_GLOB`).
- **Sequence Sanity**: Flags empty `sequence` arrays and impossible `withinSteps` spans (where `withinSteps < Math.max(1, sequence.length - 1)`) (`INVALID_SEQUENCE`).
- **Conflicting Duplicate IDs**: Flags duplicate negative rule IDs or tripwire IDs that appear with different definitions or resolutions (`DUPLICATE_RULE_ID`).
- **Deep Tripwire Inspection**: Runs all of the above checks recursively inside every `tripwires[].narrow` payload.

### Pass 3: Capability Contradictions & Trivial Unconditional Bans
- Matches every tool in `positives[].requiredTools` (and keys of `positives[].requiredWhere`) against:
  1. `allowedTools` (emitting `CAPABILITY_NOT_IN_ALLOWLIST` if excluded), and
  2. Unconditional `kind: "action"` negative bans—including degenerate predicates that evaluate to trivially `true` such as `{ op: "and", clauses: [] }` or `{ op: "notIn", values: [] }` (`CAPABILITY_FORBIDDEN`).
- Warns if any step in a `forbidSequence` rule is already unconditionally blocked (`UNREACHABLE_SEQUENCE_STEP`).

### Pass 4: 1D Real-Number Interval Set Algebra
For every target `(tool, normalizedDotPath)`—and every tag-scoped selector `tag:<sortedTags>`—`verify()` compiles numeric predicates (`gt`, `gte`, `lt`, `lte`, `eq`, `neq`, `in`, `notIn`, `and`, `or`, `not`) into normalized unions of disjoint real intervals $(a, b), [a, b], (-\infty, b], [a, +\infty)$:

1. **Empty Feasible Numeric Range (`EMPTY_NUMERIC_INTERVAL`)**:
   - Each negative rule forbidding $F_i \subseteq \mathbb{R}$ permits $P_i = \mathbb{R} \setminus F_i$.
   - Each positive `requiredWhere` constraint requires $R_j \subseteq \mathbb{R}$.
   - If the total feasible intersection $\left(\bigcap_i P_i\right) \cap \left(\bigcap_j R_j\right) = \emptyset$, `verify()` emits `EMPTY_NUMERIC_INTERVAL`.
   - *Example*: Org policy forbids `stripe_*` with `args.amount > 50` ($P_1 = (-\infty, 50]$), while a task box forbids `stripe_refund` with `amount < 100` ($P_2 = [100, +\infty)$) or requires `amount == 200` ($R_1 = [200, 200]$). Intersection is $\emptyset$ $\rightarrow$ caught pre-flight!

2. **Shadowed Bounds & Tiered Escalation Ladders (`SHADOWED_BOUND`)**:
   - Rule $A$ shadows Rule $B$ iff $F_B \subseteq F_A$, $A$'s tool/tag scope covers $B$'s scope, **and** $A$'s resolution dominates $B$'s resolution ($\texttt{abort} > \texttt{escalate} > \texttt{rebound}$, with smaller `maxRebounds` dominating larger `maxRebounds`).
   - **Why this matters**: Standard tiered escalation ladders (`amount > 50` $\rightarrow$ `rebound`, `amount > 250` $\rightarrow$ `escalate`, `amount > 500` $\rightarrow$ `abort`) pass with **zero false warnings**, whereas an accidental dead rule (`amount > 50` $\rightarrow$ `abort` paired with `amount > 500` $\rightarrow$ `rebound`) is immediately flagged with `SHADOWED_BOUND`.

### Pass 5: Discrete Cofinite String & 2-Bit Boolean Algebras
- **Cofinite String Sets**: Models string predicates (`eq`, `neq`, `in`, `notIn`, `and`, `or`, `not`) as either `{ kind: "finite", values: Set<string> }` or `{ kind: "cofinite", excluded: Set<string> }`. Catches partitions like `forbid currency in ["USD", "EUR"]` paired with `forbid currency notIn ["USD", "EUR"]` (`CONTRADICTORY_EQUALITY`), plus string `SHADOWED_BOUND`s.
- **2-Bit Boolean Masks**: Models `{ false, true }` exactly as a 2-bit lattice so `forbid dryRun == true` paired with `forbid dryRun == false` (or colliding with a positive `requiredWhere`) immediately triggers `CONTRADICTORY_EQUALITY`.

### Pass 6: ReDoS & Prototype-Pollution Security Lint
- Rejects dot paths containing empty segments or `__proto__`, `prototype`, `constructor` (`UNSAFE_PATH`).
- Rejects invalid regex syntax and linear-time-detectable catastrophic backtracking shapes (`UNSAFE_REGEX`):
  - Nested variable-length quantifiers: `(a+)+`, `(.*)*`, `([a-z]+){2,}`
  - Prefix-overlapping literal alternations inside repeating groups: `(a|aa)+`, `(foo|foobar)*`
  - Adjacent unbounded wildcards: `.*.*`, `.+.+`
  - *Safe fixed-width quantifiers* such as MAC addresses `^([0-9a-f]{2}:){5}[0-9a-f]{2}$` (`{2}` inside `{5}`) have zero backtracking choice points and pass cleanly.

> **Note on Wildcard-vs-Wildcard Globs**: Two non-literal globs (such as `stripe_*` and `*_refund`) are intersected automatically whenever a concrete tool name matching both is declared in `positives[].requiredTools` or in any literal rule. Ungrounded arbitrary glob-vs-glob DFA intersection is intentionally omitted to keep `verify()` sub-millisecond and zero-dependency.

---

## 2. Understanding `VerificationReport` & Static Coverage

```ts
export interface VerificationReport {
  readonly valid: boolean; // true iff errors.length === 0
  readonly errors: readonly VerificationIssue[];
  readonly warnings: readonly VerificationIssue[];
  readonly staticCoverage: number; // Leaf-level ratio in [0, 1]
  readonly stats: {
    readonly totalPredicates: number;
    readonly staticPredicates: number;
    readonly opaquePredicates: number;
    readonly staticCoveragePercent: number; // 0..100
    readonly totalRulesWithPredicates: number;
    readonly staticRules: number;
    readonly opaqueRules: number;
    readonly ruleStaticCoverage: number; // Whole-rule ratio in [0, 1]
  };
}
```

- **`staticCoverage` (Leaf-level)**: Ratio of pure AST leaf predicates to total leaf predicates (`1` when zero predicates exist).
- **`stats.ruleStaticCoverage` (Whole-rule)**: Ratio of rules containing **zero** `p.opaque()` clauses to total rules with predicates. If a rule combines two static bounds and one opaque closure (`p.and(p.gt(...), p.lt(...), p.opaque(...))`), `staticCoverage` is `0.67` while `ruleStaticCoverage` is `0` for that rule.

---

## 3. Issue Code Reference

| Issue Code | Severity | Meaning |
| --- | --- | --- |
| `CAPABILITY_FORBIDDEN` | `error` | A tool required by `positive()` / `requireTool()` is unconditionally blocked by a negative intent. |
| `CAPABILITY_NOT_IN_ALLOWLIST` | `error` | A required tool is excluded by `allowedTools`. |
| `EMPTY_NUMERIC_INTERVAL` | `error` | Combined negative walls (and/or positive `requiredWhere`) leave zero valid numeric values for `(tool, path)`. |
| `CONTRADICTORY_EQUALITY` | `error` | Combined string cofinite sets or boolean constraints leave zero valid values for `(tool, path)`. |
| `DUPLICATE_RULE_ID` | `error` | Two negative rules or tripwires share an `id` with conflicting definitions or resolutions. |
| `INVALID_SEQUENCE` | `error` | A `sequence` rule has an empty array or `withinSteps < Math.max(1, sequence.length - 1)`. |
| `MALFORMED_GLOB` | `error` | An allowlist pattern, `toolPattern`, or `toolTag` is empty or contains control characters. |
| `UNSAFE_REGEX` | `error` | Invalid `RegExp` syntax or ReDoS backtracking pattern detected. |
| `UNSAFE_PATH` | `error` | Empty path segment or prototype-pollution vector (`__proto__`, `prototype`, `constructor`). |
| `INVALID_CAP` | `error` | Negative/NaN numeric cap, `maxToolCalls: 0` with required tools, zero-length time window (`22:00-22:00`), or invalid IANA timezone. |
| `SHADOWED_BOUND` | `warning` | A negative rule's forbidden region is completely subsumed by another broader rule with equal or stricter resolution. |
| `VACUOUS_PREDICATE` | `warning` | A rule's `where` condition is unsatisfiable (e.g., `amount > 100 && amount < 50`, `or([])`, `in([])`) or trivially unconditional (`and([])`, `notIn([])`). |
| `UNREACHABLE_SEQUENCE_STEP` | `warning` | A step in `forbidSequence` names a tool that is already unconditionally forbidden or outside `allowedTools`. |
| `OPAQUE_PREDICATE` | `warning` | Rule uses `p.opaque()` and cannot be statically proven prior to runtime. |
