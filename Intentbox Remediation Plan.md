# `@mjanja/intentbox` v0.2.0 — Engineering Remediation Plan

Actionable fix plan and implementation instructions based on the static audit of `@mjanja/intentbox` (`v0.2.0`). Work is grouped into four prioritized phases so security and correctness fixes ship first without breaking existing APIs.

> **Verification note:** Run `npm run check` (`npm run typecheck && npm test && npm run build`) on **Node >= 20** (matching `package.json` `engines` and `.github/workflows/ci.yml`) after each task or PR.

---

## Summary Roadmap

| Phase | Focus | Priority | Key Modules |
| :--- | :--- | :--- | :--- |
| **Phase 1** | Security, secret hygiene & policy widening | **P0 — Immediate** | `taint.ts`, `checkpoint.ts`, `gate.ts`, `canonical.ts` |
| **Phase 2** | Runtime correctness & schema validation | **P1 — High** | `schema.ts`, `adapter.ts`, `mcp.ts`, `evaluator.ts`, `semantic.ts` |
| **Phase 3** | Verifier, builder, CLI & cross-language parity | **P2 — Medium** | `verify.ts`, `builder.ts`, `trajectory.ts`, `cli/index.ts`, `otel.ts` |
| **Phase 4** | Refactoring & deduplication | **P3 — Cleanup** | `adapter.ts`, `mcp.ts`, `ai-sdk.ts`, `gate.ts`, `predicate.ts`, `compose.ts` |

---

## Phase 1 — Security, Secret Hygiene & Widening Detection (P0)

### 1.1 Stop leaking plaintext secrets in checkpoints and snapshots
- **Files:** `src/runtime/taint.ts` (lines 417–429), `src/runtime/gate.ts` (lines 626–664), `src/runtime/checkpoint.ts` (lines 89–108)
- **Problem:** `TaintTracker.exportState()` serializes raw lowercased secrets in `valuesByLabel`. Because `createEscalationToken()` defaults to an unsigned `fnv1a64` checksum when no `secret` is supplied, checkpoints or session snapshots sent over HTTP or queues carry captured secrets in cleartext.
- **Instructions:**
  1. Split export modes or add an option (e.g., `includeRawValues?: boolean`, defaulting to `false` for `createEscalationToken()` unless a secret/encryption key is configured, or keep raw values strictly opt-in for trusted in-memory `snapshot()`).
  2. In `TaintTracker`, store normalized **fingerprints/digests** (or keyed HMAC-SHA256 digests when a secret is provided) so leaked values can still be matched on resume without exposing plaintext strings.
  3. Update `createEscalationToken()` to emit a clear warning or throw if `taintState` contains sensitive values while `options.secret` is omitted (or document the explicit `allowUnsignedWithSecrets` opt-in).
  4. Update `tests/phase3.test.ts` and `tests/v02.test.ts` to assert that raw secret strings do not appear in serialized unsigned tokens.

### 1.2 Fix false-positive tainting and silent secret eviction
- **File:** `src/runtime/taint.ts` (lines 30, 75, 138–180, 249, 274, 338)
- **Problems:**
  - `ingestSensitiveOutput()` indexes any top-level string (`depth === 0`) or value under a sensitive key with length `>= 4` (e.g. `"none"`, `"done"`, `"true"`, `"error"`). `containsTaintedValue()` matches with `lower.includes(needle)`, blocking unrelated tool calls.
  - `scanAndTaintSecrets()` uses length `>= 6` instead of `>= 4`, and increments `count++` even when the secret was already registered.
  - `MAX_INDEXED_TOKENS_PER_LABEL = 256` fills from noisy high-entropy tokens (UUIDs, URLs, hashes) and silently drops real API keys seen afterward.
  - `expandNormalizedVariants()` runs `BASE64_CANDIDATE_RE` on both `raw` and every split segment (redundant work) and only decodes one layer (missing URL-encoded Base64).
  - The PEM regex (`/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]{16,128}/g`) indexes one 128-char block, so leaking a shorter slice of the key body bypasses `includes()`.
- **Instructions:**
  1. Raise the minimum length for untyped/top-level strings (e.g. `>= 8`, or exclude a small common-word stoplist) and align `ingestSensitiveOutput()` and `scanAndTaintSecrets()` thresholds.
  2. Have `registerSensitiveValue()` return a `boolean` (`true` only if newly added) and only increment `count` in `scanAndTaintSecrets()` on `true`.
  3. Maintain separate priority storage (or reserve capacity) for **structured secrets** (`detectSecrets()`) so noisy high-entropy tokens can never evict real API keys/JWTs. Expose a dropped-token counter/flag for audit visibility.
  4. In `expandNormalizedVariants()`, deduplicate regex scanning over split segments and run up to 2 decoding passes (e.g. URL → Base64/Hex) with a bounded max length.
  5. For PEM blocks, also index smaller body line chunks (e.g. 32–48 chars of base64 body) so partial key leaks are detected.
  6. Add regression tests in `tests/v02.test.ts` covering: benign short strings (`"done"`, `"true"`), >256 noisy tokens followed by an API key, double-encoded URL+Base64 leaks, and partial PEM body leaks.

### 1.3 Close widening false negatives in `diffBoxes()`
- **File:** `src/ast/canonical.ts` (lines 186–298)
- **Problem:** `intentbox diff --fail-on-widen` only checks `oldNode.where === undefined && newNode.where !== undefined` when a negative rule is modified. It silently passes when:
  - `toolPattern` shrinks (e.g., `"*"` → `"delete_*"`),
  - `toolTags` narrows or is added,
  - `where` is weakened (e.g., `amount > 100` → `amount > 10000`),
  - `dataflowMode` drops from `"strict"` to `"value"`,
  - `sequence` grows or `withinSteps` shrinks,
  - `tripwires` are removed or narrowed.
- **Instructions:**
  1. Compare all relevant fields on modified `NegativeIntentNode` entries (`toolPattern`, `toolTags`, `where`, `dataflowMode`, `sequence`, `withinSteps`, `correlatePath`, `appliesTo`, `sourceTag`, `sinkTag`).
  2. Compare `astA.tripwires` vs `astB.tripwires`: flag removed or modified tripwires unless provably stricter.
  3. Where static comparison cannot prove tightening (e.g., arbitrary modified `where` predicates), treat the modification as potentially widened and include a clear reason in `wideningReasons`.
  4. Add CI/unit tests in `tests/phase4.test.ts` for each widening vector listed above.

---

## Phase 2 — Runtime Correctness & Schema Validation (P1)

### 2.1 Bring `validateASTSchema()` to parity with `INTENTBOX_AST_JSON_SCHEMA`
- **File:** `src/ast/schema.ts` (lines 319–430)
- **Problem:** The runtime validator omits `additionalProperties: false` checks, skips validating `caps`, `preferences`, `tripwires[].narrow`, kind-specific `negatives[]` fields (`sequence`, `withinSteps`, `maxRebounds`, `dataflowMode`), regex syntax, and forbidden dot-path segments (`__proto__`, `prototype`, `constructor`).
- **Instructions:**
  1. Reject unexpected keys on root, `positives[]`, `negatives[]`, `tripwires[]`, `caps`, `blockedWindows[]`, `preferences[]`, and `PredicateAST` nodes.
  2. Validate `caps` (`maxToolCalls >= 0`, `maxCostUsd >= 0`, `ttlMs > 0`, `blockedWindows` format `HH:MM-HH:MM` and non-empty `timezone`).
  3. Validate `preferences[]` (`id`, `kind`, `statement`, `weight`), `tripwires[].narrow`, and `negatives[]` (`sequence`, `withinSteps >= 1`, `maxRebounds >= 0`, `dataflowMode`).
  4. Inside `validatePredicateSchema()`: validate dot-paths via `FORBIDDEN_PATH_SEGMENTS` (rejecting empty segments too) and verify regex syntax with `new RegExp(pattern, flags)`.
  5. Add negative test cases in `tests/phase4.test.ts` confirming invalid caps, unknown fields, bad regexes, and `__proto__` paths are rejected.

### 2.2 Ensure escalation overrides cannot bypass other matching rules
- **Files:** `src/runtime/adapter.ts` (lines 135–146), `src/adapters/mcp.ts` (lines 138–150, 239–250), `src/runtime/gate.ts` (lines 369–406)
- **Problem:** When `onEscalate` returns `{ approved: true }`, `recordOverride()` runs and the wrapped tool executes immediately without checking if a second non-overridden rule also matched the call.
- **Instructions:**
  1. Re-evaluate the invocation via `gate.evaluateAsync()` after recording a rule override—or track a one-shot approved rule ID for the suspended call and run the full check loop excluding only that approved rule.
  2. Handle any secondary `"rebound"`, `"escalate"`, `"abort"`, or `"deadlock"` decision normally before invoking the underlying tool.
  3. Add a test in `tests/adapter.test.ts` with two overlapping rules on the same tool call (one `"escalate"`, one `"rebound"` / second `"escalate"`) verifying the second rule still fires after the first is approved.

### 2.3 Harden regex evaluation and caching
- **Files:** `src/runtime/evaluator.ts` (line 218), `src/algebra/predicate.ts` (line 102), `src/algebra/verify.ts` (lines 615–695)
- **Problems:**
  - `evalPredicate()` compiles `new RegExp(ast.pattern, ast.flags)` on every call instead of caching it.
  - `hasNestedQuantifiers()` is only invoked in `verify()`, not in `p.regex()` or `evalPredicate()`.
  - `hasNestedQuantifiers()` misses backreferences (`\1`, `\2`) and non-literal overlapping alternations inside repeating groups (e.g. `(\w|\d)+$`).
- **Instructions:**
  1. Move `hasNestedQuantifiers()` into a shared utility (e.g., `src/runtime/regex-safety.ts`) to avoid circular imports.
  2. Reject backreferences (`/(?<!\\)\\[1-9]/` outside character classes) and conservative overlapping character-class/shorthand alternations inside repeating groups.
  3. Call the shared check in `p.regex()`, `validateASTSchema()`, and `verify()`.
  4. Add a bounded `Map<string, RegExp>` cache in `evaluator.ts` keyed by `${flags}\0${pattern}` (cap at e.g. 256 entries to prevent unbounded memory growth).

### 2.4 Clarify/fix `tainted` predicate field-level semantics
- **File:** `src/runtime/evaluator.ts` (lines 222–230)
- **Problem:** `{ op: "tainted", label, path }` only checks `ctx.taintedLabels?.has(label)` and `resolveDotPath(ctx, path) !== undefined`. It does **not** check whether the value at `path` actually contains tainted data.
- **Instructions:**
  - Either wire `TaintTracker.containsTaintedValue()` into `EvalContext` (pass a scoped check callback for `ast.path` when present), **or** clearly document `path` as a presence check in `docs/intent-algebra.md` and `docs/api-reference.md` while introducing a distinct value-taint check. Recommend wiring the value-level check so behavior matches user expectations.

### 2.5 Add timeouts and strict JSON parsing to semantic evaluators
- **File:** `src/runtime/semantic.ts` (lines 26–60, 74–163)
- **Problems:**
  - `createOllamaSemanticEvaluator` and `createOpenAICompatibleSemanticEvaluator` have no request timeout, so a hung endpoint stalls `IntentGate.evalMutex` indefinitely.
  - `Boolean(parsed["violated"])` coerces non-empty strings like `"false"` to `true`.
  - `confidence` is not clamped to `[0, 1]`.
- **Instructions:**
  1. Add `timeoutMs?: number` (default e.g. `10_000`) and pass `signal: AbortSignal.timeout(timeoutMs)` to `fetchFn` (guarding for runtimes without `AbortSignal.timeout` via `AbortController` + `setTimeout`).
  2. In `parseVerdictJson()`, require `typeof parsed["violated"] === "boolean"` (failing closed if non-boolean) and clamp `confidence` with `Math.min(1, Math.max(0, rawConfidence))`.
  3. Add unit tests with a mocked `fetchImpl` for timeout rejection, string `"false"`, and out-of-range confidence values.

---

## Phase 3 — Verifier, Builder, CLI & Cross-Language Parity (P2)

### 3.1 Fix incomplete glob intersection in `intersectAllowlists()`
- **File:** `src/algebra/builder.ts` (lines 43–82)
- **Problem:** Two non-literal, non-trailing-`*` globs (e.g., `["*delete*"]` and `["*_db"]`) produce `[]` (blocking all tools) even though `"delete_db"` matches both.
- **Instructions:**
  - Implement a small product/intersection matcher or handle common cases (`*x*` + `*y`, `prefix*suffix` + `prefix*`) without returning false empty sets—or fail explicitly when intersecting unsupported wildcards. Add property tests in `tests/laws.test.ts` verifying commutativity and non-emptiness for overlapping globs.

### 3.2 Add build-time validation to builder methods
- **File:** `src/algebra/builder.ts` (lines 153–186, 368–384)
- **Instructions:**
  - Validate `maxRebounds` (finite integer `>= 0`), `withinSteps` (finite integer `>= 1`), and non-empty `sequence` inside `buildNegativeNode()`.
  - Validate `caps` (`maxToolCalls >= 0`, `maxCostUsd >= 0`, `ttlMs > 0`, `blockedWindows` range/timezone format) inside `cap()` / `ttl()` / `window()`.

### 3.3 Close remaining static-verifier gaps in `verify.ts`
- **File:** `src/algebra/verify.ts` (lines 1007–1068, 1243–1257, 1293–1319)
- **Instructions:**
  1. In `inspectNegativeNodes()`: validate `isMalformedGlob(step)` for every sequence step, reject bare `"tag:"` selectors, validate `maxRebounds` bounds, and verify `dataflow` rules have a non-empty `sourceTag` plus at least one of `sinkTag` or `toolPattern`.
  2. In `AnalysisTarget` (`lines 1201–1257`): store `tags: readonly string[] | null` instead of splitting `tagKey` on `"&"` (which breaks if a tag contains `"&"`).
  3. In positive requirement extraction (`lines 1293–1319`): flatten top-level `and` clauses before calling the single-path extractors so `p.and(p.gte("amount", 0), p.eq("currency", "USD"))` is checked against negative walls on both `amount` and `currency`.

### 3.4 Bound trajectory history growth
- **File:** `src/runtime/trajectory.ts` (lines 75, 147)
- **Problem:** `historyNames.push(call.toolName)` grows unboundedly over long sessions, inflating memory and checkpoint/snapshot sizes.
- **Instructions:**
  - Add a configurable cap (e.g. `maxHistoryLength = 500`, keeping the most recent calls as a ring buffer) while preserving `stepCounter` monotonically for `withinSteps` window math.

### 3.5 Fix cross-language `fnv1a64` encoding and `canonicalizeValue()` edge cases
- **File:** `src/ast/canonical.ts` (lines 23–60)
- **Problem:** `fnv1a64()` hashes UTF-16 code units (skipping zero high bytes), which diverges from UTF-8 FNV-1a implementations in Rust, Go, Python, and PHP on non-ASCII characters. `canonicalizeValue()` doesn't handle circular objects, `BigInt`, `Date`, `Map`, or `Set`.
- **Instructions:**
  1. Encode strings with `new TextEncoder().encode(input)` before hashing (documenting the breaking hash change for non-ASCII inputs and updating `schema/conformance-vectors.json` if needed).
  2. Track a `WeakSet` for cycle detection in `canonicalizeValue()`, throw a clear `TypeError` on cycles or unsupported `BigInt`, and convert `Date` via `.toISOString()` if encountered.

### 3.6 Fix CLI error handling, version strings, and unique IDs
- **Files:** `src/cli/index.ts` (lines 17, 64, 138, 187), `src/runtime/otel.ts` (lines 77, 185), `src/runtime/gate.ts` (line 653)
- **Instructions:**
  1. **Version strings:** Update `src/cli/index.ts:17` (`v0.1.0` → `v0.2.0`) and `src/runtime/otel.ts:185` (`version: "0.1.0"` → `"0.2.0"`). Consider defining a single exported `PACKAGE_VERSION` constant.
  2. **CLI safety:** Wrap `readFile()` + `JSON.parse()` in `try/catch` and run `validateASTSchema()` inside `hash` and `diff` (matching `verify`).
  3. **CLI entrypoint check:** Replace POSIX-only suffix checks in `mainIfInvokedAsCli()` with normalized path / `import.meta.url` comparison so Windows paths and renamed bin symlinks work reliably.
  4. **Unique IDs:** Use `globalThis.crypto?.randomUUID()` (with a monotonic counter fallback) for `createOtelAuditSink()` default `traceId` and `createEscalationToken()` `tokenId` so same-millisecond calls never collide.
  5. **Schema/snapshot versioning:** Document why `IntentBoxAST` / `EscalationSnapshot` use `"0.1"` while `IntentGateSnapshot` uses `"0.2"`, or align them cleanly on the next breaking release.

---

## Phase 4 — Refactoring & Deduplication (P3)

1. **Unify adapter execution flow** (`src/runtime/adapter.ts`, `src/adapters/mcp.ts`)
   - Extract the repeated ~45-line `evaluateAsync` → `allow` / `abort` / `deadlock` / `escalate` / `rebound` dispatch block shared by `wrapTools()`, `wrapMcpClient()`, and `wrapMcpToolHandler()` into one internal helper (e.g. `executeWithGate()`).
2. **Unify tool visibility filtering** (`src/adapters/mcp.ts:52`, `src/adapters/ai-sdk.ts:38`)
   - Merge identical `isToolDiscoverable()` and `isToolPermittedInStep()` into a single helper and pass `options.tags` so tag-based unconditional `action` bans are also pruned from `listTools()` and `prepareStep()`.
3. **Unify semantic evaluation loop** (`src/runtime/gate.ts:443, 563`)
   - Extract the duplicated candidate filtering, sequential `await`, priority sort, and `resolveConflict` logic shared by `evaluateAsync()` and `verifyResponse()` into a private helper method.
4. **Freeze composite predicate nodes** (`src/algebra/predicate.ts:125–141`)
   - Wrap `p.and()`, `p.or()`, and `p.not()` return values with `Object.freeze()` (matching leaf constructors; avoid `deepFreeze` here only if preserving non-enumerable `OPAQUE_FN_SYMBOL` matters—verify with `tests/laws.test.ts`).
5. **Fix `compose()` same-ID edge case** (`src/algebra/compose.ts:75`)
   - Only collapse to `first.id` when boxes are structurally identical (`hashBox(b) === hashBox(first)`), not merely when they share the same `id` string.

---

## Suggested PR Breakdown & Definition of Done

1. **PR 1 (Security — P0):** Phase 1.1 + 1.2 (checkpoint secret hygiene, taint threshold/eviction/decoding/PEM fixes).
2. **PR 2 (CI/Diff & Schema — P0/P1):** Phase 1.3 + 2.1 (`diffBoxes` widening coverage + `validateASTSchema` parity).
3. **PR 3 (Runtime Safety — P1):** Phase 2.2 + 2.3 + 2.4 + 2.5 (override re-eval, regex safety/cache, taint predicate docs/semantics, semantic timeouts).
4. **PR 4 (Verifier, CLI & Polish — P2):** Phase 3.1–3.6 (glob intersection, builder checks, verifier gaps, trajectory cap, UTF-8 FNV-1a, CLI/versions/IDs).
5. **PR 5 (Cleanup — P3):** Phase 4.1–4.5 (adapter/gate deduplication, predicate freezing, `compose()` fix).

**Before merging each PR:**
- [ ] New regression tests added for every fixed issue.
- [ ] `npm run typecheck` passes with 0 errors.
- [ ] `npm test` passes across all suites (`laws`, `verify`, `adapter`, `phase2`, `phase3`, `phase4`, `v02`).
- [ ] `npm run build` produces clean ESM/CJS/DTS bundles in `dist/`.
- [ ] Docs updated where runtime semantics or CLI flags change (`docs/runtime-taint-and-checkpoints.md`, `docs/ast-cli-and-portability.md`, `docs/api-reference.md`).
