# Portable AST, CLI & Cross-Language Schema

Every `IntentBox` compiles to a canonical, deterministic JSON Intermediate Representation (**`IntentBoxAST`**). Policies authored in TypeScript can be stored in databases, diffed in pull requests, hashed for audit logs, and evaluated identically in non-JavaScript runtimes (Rust, Python, Go, PHP).

---

## 1. Serialization, Rehydration & Canonical Hashing (`@mjanja/intentbox/ast`)

```ts
import { createIntentBox, boxFromAST, p } from "@mjanja/intentbox";
import {
  toAST,
  serializeAST,
  fromAST,
  hashBox,
  hashAST,
  validateASTSchema,
} from "@mjanja/intentbox/ast";

const policy = createIntentBox("prod-billing")
  .forbid("max-50", { tool: "stripe_refund", where: p.gt("args.amount", 50) })
  .cap({ maxToolCalls: 10 });

// 1. Canonical key-sorted JSON string (deterministic across JS engines)
const jsonString = serializeAST(policy);

// 2. Pure-JS 64-bit FNV-1a structural fingerprint (16 lowercase hex chars, zero node:crypto)
const fingerprint = hashBox(policy); // e.g. "f61965b514158286"

// 3. Validate untrusted JSON against the formal Draft 2020-12 JSON Schema
const schemaCheck = validateASTSchema(JSON.parse(jsonString));
if (!schemaCheck.valid) {
  throw new Error(schemaCheck.errors.join("\n"));
}

// 4. Parse & normalize back into a frozen IntentBoxAST, then rehydrate an IntentBox
const ast = fromAST(jsonString);
console.assert(hashAST(ast) === fingerprint);
const rehydratedBox = boxFromAST(ast);
```

### Why Canonical Hashing Matters
`normalizeAST()` recursively sorts object keys lexicographically, deduplicates rule sets by canonical node hash, and sorts unordered rule collections deterministically. Two policies constructed in completely different orders—such as `compose(A, B)` vs. `compose(B, A)`—always emit byte-identical JSON and identical 64-bit FNV-1a digests.

---

## 2. Policy Diffing & Privilege-Widening Detection (`diffBoxes`)

When teams manage agent boundaries as version-controlled policy files or database records, accidental privilege widenings during code changes are a critical security risk. `diffBoxes(before, after)` computes a structural diff and explicitly flags **any relaxation of enforcement**:

```ts
import { diffBoxes } from "@mjanja/intentbox/ast";

const diff = diffBoxes(prodPolicyV1, candidatePolicyV2);
if (diff.privilegeWidened) {
  console.error("Privilege widening detected:", diff.wideningReasons);
}
```

### What Triggers `privilegeWidened: true`?
1. **Removed Negative Intents**: Any negative rule ID present in `before` is missing in `after`.
2. **Weakened Resolution Severity**: A rule's resolution drops down the severity rank (`abort` $\rightarrow$ `escalate`/`rebound`, or `escalate` $\rightarrow$ `rebound`).
3. **Raised Rebound Ceiling**: A `"rebound"` rule increases `maxRebounds` (giving a misbehaving model more attempts).
4. **Unconditional $\rightarrow$ Conditional Relaxation**: An unconditional ban (`where: undefined`) adds a `where` filter, opening previously blocked inputs.
5. **Allowlist Expansion**: `before` had an explicit `allowedTools` list and `after` either removes `allowedTools` completely or adds a pattern not covered by `before.allowedTools`.
6. **Relaxed Numeric or Clock Caps**: `maxToolCalls`, `maxCostUsd`, or `ttlMs` increases or is removed, or an existing `blockedWindows` entry is dropped.

Conversely, **purely tightening changes** (adding new `forbid` rules, lowering `maxToolCalls`, adding `blockedWindows`, shrinking `allowedTools`, escalating `rebound` $\rightarrow$ `abort`) report `privilegeWidened: false`.

---

## 3. CLI Reference (`npx intentbox`)

`@mjanja/intentbox` includes a zero-dependency CLI binary (`intentbox`) for local development and CI pipelines.

### `intentbox verify <policy.json> [--strict-warnings] [--json]`
Validates the file against the `IntentBoxAST` JSON Schema and runs the full `verify()` static solver.
- Exits `0` if valid, `1` on schema or verification errors.
- `--strict-warnings`: Also exits `1` if any warnings (`SHADOWED_BOUND`, `VACUOUS_PREDICATE`, `OPAQUE_PREDICATE`, `UNREACHABLE_SEQUENCE_STEP`) are present.
- `--json`: Emits machine-readable JSON (`{ hash, valid, errors, warnings, staticCoverage, stats }`).

### `intentbox diff <before.json> <after.json> [--fail-on-widen] [--json]`
Compares two serialized `IntentBoxAST` JSON files.
- `--fail-on-widen`: Exits `1` if `privilegeWidened === true` (ideal for gating pull requests that touch agent policies without security sign-off).
- `--json`: Emits the `IntentBoxDiff` object as JSON.

### `intentbox hash <policy.json>`
Prints the canonical 16-character 64-bit FNV-1a structural hash of the policy.

### `intentbox schema`
Prints the formal Draft 2020-12 `IntentBoxAST` JSON Schema to `stdout`.

---

## 4. GitHub Actions Pull Request Policy Gate Recipe

Drop this workflow into `.github/workflows/policy-gate.yml` to block contradictory agent policies and unauthorized privilege widenings in pull requests:

```yaml
name: Agent Policy Gate

on:
  pull_request:
    paths:
      - "policies/**/*.json"

jobs:
  verify-policies:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - uses: actions/setup-node@v4
        with:
          node-version: 22

      - run: npm ci

      - name: Verify candidate policy satisfiability & ReDoS safety
        run: npx intentbox verify policies/prod-agent.json --strict-warnings

      - name: Block unapproved privilege widenings vs main
        run: |
          git show origin/main:policies/prod-agent.json > /tmp/base-policy.json
          npx intentbox diff /tmp/base-policy.json policies/prod-agent.json --fail-on-widen
```

---

## 5. Cross-Language Portability (Rust, Python, Go, PHP)

Two machine-readable artifacts ship inside the published package under `./schema/`:

1. **`@mjanja/intentbox/schema`** (`schema/intentbox-ast.schema.json`): Complete Draft 2020-12 JSON Schema defining `IntentBoxAST`, recursive `PredicateAST`, `NegativeIntentNode`, `PositiveIntentNode`, `TripwireNode`, `IntentCaps`, `BlockedWindow`, and `PreferenceNode`.
2. **`schema/conformance-vectors.json`**: Reference test vectors containing:
   - `canonicalJson`: Exact key-sorted UTF-8 JSON string
   - `expectedFnv1a64Hash`: Exact 64-bit FNV-1a hex digest (using offset basis `0xcbf29ce484222325` and prime `0x100000001b3` over UTF-16 code units: low byte always, high byte when non-zero)
   - `expectedVerifyValid`: Expected pre-flight satisfiability verdict
   - `evaluations`: Input `(toolName, args)` pairs and their exact deterministic gate decisions (`"allow"`, `"escalate"`, `"abort"`, `"rebound"`).
