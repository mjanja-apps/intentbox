# Complete TypeScript API Reference

Exhaustive API reference for **`@mjanja/intentbox`** v0.1.0 across all subpath entrypoints.

---

## 1. `@mjanja/intentbox` (Root) & `@mjanja/intentbox/runtime`

`@mjanja/intentbox` exports everything in `@mjanja/intentbox/runtime` plus `@mjanja/intentbox/verify`.

### Functions

#### `createIntentBox(id: string): IntentBox` (alias: `intentBox`)
Creates a deeply frozen root `IntentBox` with `version: "0.1"` and empty rule sets. Throws `TypeError` if `id` is empty/whitespace.

#### `compose(...boxes: AnyIntentBox[]): IntentBox`
Commutative, associative, and idempotent algebraic merge across 1+ `IntentBox` or `NarrowedIntentBox` instances:
- Intersects `allowedTools`
- Unions `negatives`, `tripwires`, `positives`, `preferences`, and `blockedWindows` (deduplicated & canonically sorted)
- Clamps `maxToolCalls`, `maxCostUsd`, and `ttlMs` via `Math.min`
- Merges `opaquePredicates` (throws if distinct functions share the same `id`).

#### `boxFromAST(ast: IntentBoxAST, opaquePredicates?: ReadonlyMap<string, OpaquePredicateFn>): AnyIntentBox`
Rehydrates an immutable `IntentBox` from a parsed `IntentBoxAST` and optional map of runtime opaque closures.

#### `wrapTools<T extends ToolMap>(box: AnyIntentBox, tools: T, options?: WrapToolsOptions<T>): WrappedToolset<T>`
Wraps plain async functions and `{ execute }` tool descriptors with full deterministic + lazy semantic enforcement and automatic output taint ingestion. Returns `{ tools: T, gate: IntentGate }`.

- **`WrapToolsOptions<T>`**:
  - `tags?: Partial<Record<keyof T, readonly string[]>>` — Capability/taint tags per tool
  - `gate?: IntentGate` — Existing or resumed session gate to bind
  - `checkpointSecret?: string` — HMAC-SHA256 secret used when minting `EscalationToken`s
  - `onEscalate?: (conflict: IntentConflict, checkpoint: EscalationToken) => Promise<EscalationDecision> | EscalationDecision`
  - `formatRebound?: (conflict: IntentConflict, remainingAttempts: number) => unknown`
  - `onAudit?: (event: AuditEvent) => void`
  - Plus all `IntentSessionOptions`: `now`, `context`, `taintedLabels`, `taint`, `semanticEvaluator`.

#### Evaluator Utilities
- `matchesGlob(pattern: string, input: string): boolean` — Linear two-pointer `*` / `?` wildcard matcher (zero `RegExp`).
- `evalPredicate(ast: PredicateAST, ctx: EvalContext, opaqueMap?: ReadonlyMap<string, OpaquePredicateFn>): boolean`
- `validateDotPath(path: string): readonly string[]`
- `normalizeDotPath(path: string): string`
- `resolveDotPath(ctx: EvalContext, rawPath: string): unknown` — Prototype-safe walker using `Object.hasOwn()` exclusively.

---

### Interfaces: `NarrowedIntentBox` & `IntentBox`

`IntentBox extends NarrowedIntentBox`. Calling `.fork(childId)` returns `NarrowedIntentBox` (omitting `positive` and `requireTool`):

| Method | Available On | Signature |
| --- | --- | --- |
| `positive` | `IntentBox` only | `(goal: string, opts?: { id?: string; requiredTools?: readonly string[]; requiredWhere?: Readonly<Record<string, PredicateAST>> }) => IntentBox` |
| `requireTool` | `IntentBox` only | `(...tools: string[]) => IntentBox` |
| `allowTools` | Both | `(tools: readonly string[]) => Self` (intersects with existing allowlist) |
| `forbid` | Both | `(id: string, rule: NegativeRuleInput) => Self` |
| `forbidTools` | Both | `(tools: readonly string[], opts?: { id?: string; resolution?: Resolution; reason?: string }) => Self` |
| `forbidSequence` | Both | `(id: string, sequence: readonly string[], opts?: SequenceRuleOptions) => Self` |
| `forbidDataFlow` | Both | `(id: string, rule: DataFlowRuleInput) => Self` |
| `when` | Both | `(id: string, predicate: PredicateAST, narrowFn: (box: NarrowedIntentBox) => NarrowedIntentBox) => Self` |
| `cap` | Both | `(caps: IntentCaps) => Self` (numeric caps clamp via `Math.min`) |
| `ttl` | Both | `(ttlMs: number) => Self` |
| `window` | Both | `(range: string, timezone?: string) => Self` (`timezone` defaults to `"UTC"`) |
| `prefer` | Both | `(id: string, statement: string, opts?: { weight?: number }) => Self` |
| `avoid` | Both | `(id: string, statement: string, opts?: { weight?: number }) => Self` |
| `fork` | Both | `(childId: string) => NarrowedIntentBox` |
| `toAST` | Both | `() => IntentBoxAST` |

---

### Predicate Builder Namespace: `p`

- `p.eq(path: string, value: number | string | boolean): PredicateAST`
- `p.neq(path: string, value: number | string | boolean): PredicateAST`
- `p.gt(path: string, value: number | string): PredicateAST`
- `p.gte(path: string, value: number | string): PredicateAST`
- `p.lt(path: string, value: number | string): PredicateAST`
- `p.lte(path: string, value: number | string): PredicateAST`
- `p.in(path: string, values: ReadonlyArray<string | number | boolean>): PredicateAST`
- `p.notIn(path: string, values: ReadonlyArray<string | number | boolean>): PredicateAST`
- `p.regex(path: string, pattern: string, flags?: string): PredicateAST`
- `p.tainted(label: string, path?: string): PredicateAST`
- `p.and(...clauses: PredicateAST[]): PredicateAST`
- `p.or(...clauses: PredicateAST[]): PredicateAST`
- `p.not(clause: PredicateAST): PredicateAST`
- `p.opaque(id: string, fn: (ctx: EvalContext) => boolean, description?: string): PredicateAST`

---

### Class: `IntentGate` (alias: `IntentSession`)

```ts
class IntentGate {
  constructor(box: AnyIntentBox, options?: IntentSessionOptions);

  readonly currentBox: AnyIntentBox;
  readonly toolCallCount: number;
  readonly accumulatedCostUsd: number;
  readonly isSealed: boolean;
  readonly activeTaintLabels: ReadonlySet<string>;

  getAuditLog(): ReadonlyArray<AuditEvent>;
  getReboundCount(intentId: string): number;

  updateContext(patch: Readonly<Record<string, unknown>>): void;
  addTaint(...labels: string[]): void;
  registerSecret(label: string, secretValue: string): void;
  ingestToolOutput(
    toolName: string,
    toolTags: readonly string[],
    output: unknown,
    explicitLabels?: readonly string[],
  ): void;
  recordCost(deltaUsd: number): void;
  recordOverride(
    invocation: ProposedToolInvocation,
    intentId: string,
    note?: string,
    scope?: "once" | "rule",
  ): AuditEvent;

  evaluate(invocation: ProposedToolInvocation): GateEvaluationResult;
  evaluateAsync(invocation: ProposedToolInvocation): Promise<GateEvaluationResult>;
  verifyResponse(responseText: string): Promise<GateEvaluationResult>;

  createEscalationToken(
    conflict: IntentConflict,
    options?: CreateCheckpointOptions,
  ): Promise<EscalationToken>;

  static resume(
    token: EscalationToken,
    decision: ResumeEscalationDecision,
    options?: ResumeSessionOptions,
  ): Promise<{
    readonly gate: IntentGate;
    readonly approved: boolean;
    readonly conflict: IntentConflict;
    readonly proposedCall: IntentConflict["proposedCall"];
  }>;
}
```

### Error Classes
- **`IntentAbortError extends Error`**: Exposes `readonly conflict: IntentConflict`. Thrown on `"abort"` resolution, cap/window exhaustion, allowlist denial, or unhandled escalation.
- **`IntentDeadlockError extends Error`**: Exposes `readonly conflict: IntentConflict`. Thrown when `reboundCount[intentId]` exceeds `maxRebounds`.
- **`IntentCheckpointError extends Error`**: Thrown when an `EscalationToken` is malformed, expired, missing a required secret, or fails constant-time HMAC-SHA256 / FNV-1a verification.

---

## 2. `@mjanja/intentbox/verify`

- `verify(boxOrAst: AnyIntentBox | IntentBoxAST): VerificationReport`
- `hasNestedQuantifiers(pattern: string): boolean`
- Types: `VerificationReport`, `VerificationIssue`, `VerificationIssueCode`.

---

## 3. `@mjanja/intentbox/ast`

- `toAST(boxOrAst: AnyIntentBox | IntentBoxAST): IntentBoxAST`
- `serializeAST(boxOrAst: AnyIntentBox | IntentBoxAST): string`
- `fromAST(input: string | unknown): IntentBoxAST`
- `hashBox(box: AnyIntentBox): string`
- `hashAST(ast: IntentBoxAST): string`
- `hashValue(value: unknown): string`
- `fnv1a64(input: string): string`
- `canonicalizeValue(value: unknown): unknown`
- `canonicalStringify(value: unknown): string`
- `normalizeAST(ast: IntentBoxAST): IntentBoxAST`
- `diffBoxes(before: AnyIntentBox | IntentBoxAST, after: AnyIntentBox | IntentBoxAST): IntentBoxDiff`
- `INTENTBOX_AST_JSON_SCHEMA`: Draft 2020-12 JSON Schema object
- `validateASTSchema(input: unknown): SchemaValidationResult`
- `assertValidASTSchema(input: unknown): asserts input is IntentBoxAST`

---

## 4. `@mjanja/intentbox/mcp`

- `wrapMcpClient<C extends McpClientLike>(box: AnyIntentBox, client: C, options?: McpProxyOptions): { readonly client: C; readonly gate: IntentGate }`
- `wrapMcpToolHandler<Req extends McpCallRequestFrame, Extra, Res extends McpToolCallResult>(box: AnyIntentBox, handler: (request: Req, extra: Extra) => Promise<Res> | Res, options?: McpProxyOptions): { readonly handler: (request: Req, extra: Extra) => Promise<Res | McpToolCallResult>; readonly gate: IntentGate }`

---

## 5. `@mjanja/intentbox/ai-sdk`

- `guardAiSdkTools<T extends AiSdkToolMap>(box: AnyIntentBox, tools: T, options?: WrapToolsOptions<T>): GuardedAiSdkToolset<T>`
  - Returns `{ tools, gate, prepareStep, verifyOutput }`.

---

## 6. `@mjanja/intentbox/semantic`

- `createOllamaSemanticEvaluator(options: OllamaSemanticOptions): SemanticEvaluator`
- `createOpenAICompatibleSemanticEvaluator(options: OpenAICompatibleSemanticOptions): SemanticEvaluator`
- `createCustomSemanticEvaluator(fn: (input: SemanticCheckInput) => Promise<SemanticCheckVerdict> | SemanticCheckVerdict): SemanticEvaluator`

---

## 7. `@mjanja/intentbox/otel`

- `createOtelAuditSink(options?: OtelAuditSinkOptions): OtelAuditSink`
  - Returns `{ traceId, onAudit, getSpans, toOtlpPayload }`.

---

## 8. `@mjanja/intentbox/testing`

- `assertBox(box: AnyIntentBox): BoundIntentBoxAssertions & { readonly not: BoundIntentBoxAssertions }`
  - `.toVerifyCleanly(opts?: { allowWarnings?: boolean })`
  - `.toFailVerificationWith(expectedCode?: VerificationIssueCode)`
  - `.toAllowToolCall(toolName: string, args?: unknown, options?: ...)`
  - `.toBlockToolCall(toolName: string, args?: unknown, options?: ToolCallExpectationOptions)`
  - `.toDeadlockOnRepeatedViolation(toolName: string, args?: unknown, options?: ...)`
  - `.toDeadlockOnSequence(steps: readonly SequenceStepInput[], options?: ...)`
- `intentBoxMatchers`: Object compatible with Vitest / Jest `expect.extend(intentBoxMatchers)`
- `replayTrajectory(box: AnyIntentBox, steps: readonly SequenceStepInput[], options?: ...): { readonly results: ReadonlyArray<GateEvaluationResult>; readonly gate: IntentGate }`
