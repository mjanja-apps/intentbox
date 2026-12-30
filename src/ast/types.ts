export const OPAQUE_FN_SYMBOL = Symbol.for("intentbox.opaqueFn");

export type Resolution = "abort" | "escalate" | "rebound";

export type ScalarValue = number | string | boolean;

export interface EvalContext {
  readonly toolName: string;
  readonly toolTags: readonly string[];
  readonly args: unknown;
  readonly context?: Readonly<Record<string, unknown>>;
  readonly taintedLabels?: ReadonlySet<string>;
  /**
   * Optional scoped value-taint check: given a taint label and a candidate value,
   * returns whether the value contains tainted data (fingerprint match). Used by
   * the `tainted` predicate when a `path` is present, so it checks the actual
   * value rather than mere path presence.
   */
  readonly taintCheck?: (label: string, value: unknown) => boolean;
}

export type OpaquePredicateFn = (ctx: EvalContext) => boolean;

export interface OpaquePredicateCarrier {
  readonly [OPAQUE_FN_SYMBOL]?: OpaquePredicateFn;
}

export type PredicateAST =
  | {
      readonly op: "eq" | "neq" | "gt" | "gte" | "lt" | "lte";
      readonly path: string;
      readonly value: ScalarValue;
    }
  | {
      readonly op: "in" | "notIn";
      readonly path: string;
      readonly values: ReadonlyArray<string | number | boolean>;
    }
  | {
      readonly op: "regex";
      readonly path: string;
      readonly pattern: string;
      readonly flags?: string;
    }
  | {
      readonly op: "tainted";
      readonly path?: string;
      readonly label: string;
    }
  | {
      readonly op: "and" | "or";
      readonly clauses: ReadonlyArray<PredicateAST>;
    }
  | {
      readonly op: "not";
      readonly clause: PredicateAST;
    }
  | ({
      readonly op: "opaque";
      readonly id: string;
      readonly description?: string;
    } & OpaquePredicateCarrier);

export type NegativeIntentKind = "action" | "sequence" | "dataflow" | "semantic";

export type DataFlowEnforcementMode = "strict" | "value";

export interface NegativeIntentNode {
  readonly id: string;
  readonly kind: NegativeIntentKind;
  readonly reason?: string;
  readonly toolPattern?: string;
  readonly toolTags?: readonly string[];
  readonly where?: PredicateAST;
  readonly sequence?: readonly string[];
  /** Optional maximum call-index span for sequence trajectories (e.g. within 3 steps). */
  readonly withinSteps?: number;
  /** Optional dot-path (e.g. "args.customerId") that must match across all steps in a sequence. */
  readonly correlatePath?: string;
  readonly sourceTag?: string;
  readonly sinkTag?: string;
  /**
   * "strict" (default): once a sourceTag tool executes, any sinkTag tool is blocked unconditionally
   * plus value-fingerprint checks run. "value": only blocks sinkTag calls carrying tainted values
   * (including URL, Base64, or hex-encoded variants).
   */
  readonly dataflowMode?: DataFlowEnforcementMode;
  readonly statement?: string;
  /** For semantic rules, optional list of target tool patterns or "final_response". */
  readonly appliesTo?: readonly string[];
  readonly resolution: Resolution;
  readonly maxRebounds?: number;
}

export interface BlockedWindow {
  /** 24h HH:MM-HH:MM operational window, e.g. "22:00-07:00". */
  readonly range: string;
  /** IANA timezone identifier, e.g. "UTC" or "America/New_York". */
  readonly timezone: string;
}

export interface IntentCaps {
  readonly maxToolCalls?: number;
  readonly maxCostUsd?: number;
  readonly ttlMs?: number;
  readonly blockedWindows?: ReadonlyArray<BlockedWindow>;
}

export interface PositiveIntentNode {
  readonly id: string;
  readonly goal: string;
  readonly requiredTools?: readonly string[];
  /**
   * Optional per-tool parameter domain required to achieve the positive goal
   * (e.g. `{ stripe_refund: p.eq("args.amount", 200) }`), verified statically against negative walls.
   */
  readonly requiredWhere?: Readonly<Record<string, PredicateAST>>;
}

export interface PreferenceNode {
  readonly id: string;
  readonly kind?: "prefer" | "avoid";
  readonly statement: string;
  readonly weight: number;
}

export interface TripwireNode {
  readonly id: string;
  readonly when: PredicateAST;
  readonly narrow: Partial<IntentBoxAST>;
}

export interface IntentBoxAST {
  readonly version: "0.1";
  readonly id: string;
  readonly parentIds: readonly string[];
  readonly allowedTools?: readonly string[];
  readonly positives: ReadonlyArray<PositiveIntentNode>;
  readonly negatives: ReadonlyArray<NegativeIntentNode>;
  readonly tripwires: ReadonlyArray<TripwireNode>;
  readonly caps: IntentCaps;
  readonly preferences: ReadonlyArray<PreferenceNode>;
}

export interface NegativeRuleInput {
  readonly kind?: NegativeIntentKind;
  /** Tool name or glob pattern (e.g. "stripe_refund" or "stripe_*"). Alias for toolPattern. */
  readonly tool?: string;
  /** Tool name or glob pattern (e.g. "stripe_*"). */
  readonly toolPattern?: string;
  /** Match tools carrying any of these capability tags. */
  readonly toolTags?: readonly string[];
  /** Deterministic or opaque predicate evaluated against call arguments/context. */
  readonly where?: PredicateAST;
  /** Ordered sequence of tool names or "tag:<name>" selectors for trajectory bans. */
  readonly sequence?: readonly string[];
  /** Maximum tool-call step distance between first and last step of `sequence`. */
  readonly withinSteps?: number;
  /** Dot path whose value must match across every step of `sequence`. */
  readonly correlatePath?: string;
  /** Taint source tag for dataflow walls. */
  readonly sourceTag?: string;
  /** Taint sink tag for dataflow walls. */
  readonly sinkTag?: string;
  /** Dataflow enforcement mode: "strict" (session tag + value) or "value" (fingerprinted values only). */
  readonly dataflowMode?: DataFlowEnforcementMode;
  /** Natural-language rule statement for semantic verifiers or human explanations. */
  readonly statement?: string;
  /** Optional target tool patterns or "final_response" for semantic rules. */
  readonly appliesTo?: readonly string[];
  /** Human/LLM-readable explanation when this negative intent triggers. */
  readonly reason?: string;
  /** Enforcement resolution when triggered. Defaults to "abort". */
  readonly resolution?: Resolution;
  /** Maximum rebound attempts before transitioning to IntentDeadlockError. Defaults to 2. */
  readonly maxRebounds?: number;
}

export interface SequenceRuleOptions {
  readonly withinSteps?: number;
  readonly correlatePath?: string;
  readonly where?: PredicateAST;
  readonly resolution?: Resolution;
  readonly maxRebounds?: number;
  readonly reason?: string;
}

export interface DataFlowRuleInput {
  readonly sourceTag: string;
  readonly sinkTag?: string;
  readonly tool?: string;
  readonly mode?: DataFlowEnforcementMode;
  readonly where?: PredicateAST;
  readonly resolution?: Resolution;
  readonly maxRebounds?: number;
  readonly reason?: string;
}

export interface PositiveIntentOptions {
  readonly id?: string;
  readonly requiredTools?: readonly string[];
  readonly requiredWhere?: Readonly<Record<string, PredicateAST>>;
}

export interface NarrowedIntentBox {
  readonly id: string;
  readonly ast: Readonly<IntentBoxAST>;
  readonly opaquePredicates: ReadonlyMap<string, OpaquePredicateFn>;

  allowTools(tools: readonly string[]): NarrowedIntentBox;
  forbid(id: string, rule: NegativeRuleInput): NarrowedIntentBox;
  forbidTools(
    tools: readonly string[],
    opts?: { readonly id?: string; readonly resolution?: Resolution; readonly reason?: string },
  ): NarrowedIntentBox;
  forbidSequence(
    id: string,
    sequence: readonly string[],
    opts?: SequenceRuleOptions,
  ): NarrowedIntentBox;
  forbidDataFlow(id: string, rule: DataFlowRuleInput): NarrowedIntentBox;
  when(
    id: string,
    predicate: PredicateAST,
    narrowFn: (box: NarrowedIntentBox) => NarrowedIntentBox,
  ): NarrowedIntentBox;
  cap(caps: IntentCaps): NarrowedIntentBox;
  ttl(ttlMs: number): NarrowedIntentBox;
  window(range: string, timezone?: string): NarrowedIntentBox;
  prefer(id: string, statement: string, opts?: { readonly weight?: number }): NarrowedIntentBox;
  avoid(id: string, statement: string, opts?: { readonly weight?: number }): NarrowedIntentBox;
  fork(childId: string): NarrowedIntentBox;
  toAST(): IntentBoxAST;
}

export interface IntentBox extends NarrowedIntentBox {
  positive(goal: string, opts?: PositiveIntentOptions): IntentBox;
  requireTool(...tools: string[]): IntentBox;

  allowTools(tools: readonly string[]): IntentBox;
  forbid(id: string, rule: NegativeRuleInput): IntentBox;
  forbidTools(
    tools: readonly string[],
    opts?: { readonly id?: string; readonly resolution?: Resolution; readonly reason?: string },
  ): IntentBox;
  forbidSequence(
    id: string,
    sequence: readonly string[],
    opts?: SequenceRuleOptions,
  ): IntentBox;
  forbidDataFlow(id: string, rule: DataFlowRuleInput): IntentBox;
  when(
    id: string,
    predicate: PredicateAST,
    narrowFn: (box: NarrowedIntentBox) => NarrowedIntentBox,
  ): IntentBox;
  cap(caps: IntentCaps): IntentBox;
  ttl(ttlMs: number): IntentBox;
  window(range: string, timezone?: string): IntentBox;
  prefer(id: string, statement: string, opts?: { readonly weight?: number }): IntentBox;
  avoid(id: string, statement: string, opts?: { readonly weight?: number }): IntentBox;
}

export type AnyIntentBox = IntentBox | NarrowedIntentBox;

export type ConflictOriginKind = NegativeIntentKind | "cap" | "allowlist";

export type GateDecisionKind =
  | "allow"
  | "rebound"
  | "escalate"
  | "override"
  | "abort"
  | "deadlock";

export interface IntentConflict {
  readonly intentId: string;
  readonly boxId: string;
  readonly kind: ConflictOriginKind;
  readonly resolution: Resolution | "deadlock";
  readonly reason: string;
  readonly proposedCall: {
    readonly toolName: string;
    readonly toolTags: readonly string[];
    readonly args: unknown;
  };
  readonly trajectory: readonly string[];
  readonly reboundCount: number;
  readonly timestamp: number;
}

export interface AuditEvent {
  readonly index: number;
  readonly boxId: string;
  readonly toolName: string;
  readonly toolTags: readonly string[];
  readonly decision: GateDecisionKind;
  readonly intentId?: string;
  readonly tripwiresFired?: readonly string[];
  readonly taintedLabels?: readonly string[];
  readonly note?: string;
  readonly timestamp: number;
}

export interface SemanticCheckInput {
  readonly ruleId: string;
  readonly statement: string;
  readonly toolName: string;
  readonly toolTags: readonly string[];
  readonly args: unknown;
  readonly output?: unknown;
  readonly context?: Readonly<Record<string, unknown>>;
}

export interface SemanticCheckVerdict {
  readonly violated: boolean;
  readonly confidence?: number;
  readonly explanation?: string;
}

export interface SemanticEvaluator {
  evaluate(input: SemanticCheckInput): Promise<SemanticCheckVerdict> | SemanticCheckVerdict;
}

export interface TaintOptions {
  /** Minimum string token length indexed for value-level taint fingerprinting. Defaults to 8. */
  readonly minTokenLength?: number;
  /** Minimum Shannon entropy (bits/char) to auto-fingerprint unmarked substrings. Defaults to 3.0. */
  readonly minEntropy?: number;
  /** Object property key regex whose string values are always fingerprinted on sensitive outputs. */
  readonly sensitiveKeyPattern?: string;
  /** Pre-registered secret values (e.g. API keys) mapped by taint label. */
  readonly initialSecrets?: Readonly<Record<string, readonly string[]>>;
}

export interface IntentSessionOptions {
  /** Custom clock function (epoch ms) for deterministic testing. Defaults to Date.now. */
  readonly now?: () => number;
  /** Initial session context accessible via "context.<field>" predicates. */
  readonly context?: Readonly<Record<string, unknown>>;
  /** Initial tainted labels present in the session. */
  readonly taintedLabels?: Iterable<string>;
  /** Configuration for value-level taint fingerprinting and secret redaction/detection. */
  readonly taint?: TaintOptions;
  /** Optional pluggable semantic verifier invoked lazily for `kind: "semantic"` rules. */
  readonly semanticEvaluator?: SemanticEvaluator;
}

export class IntentAbortError extends Error {
  public readonly conflict: IntentConflict;

  constructor(conflict: IntentConflict) {
    super(`[IntentBox Abort] (${conflict.intentId}): ${conflict.reason}`);
    this.name = "IntentAbortError";
    this.conflict = conflict;
  }
}

export class IntentDeadlockError extends Error {
  public readonly conflict: IntentConflict;

  constructor(conflict: IntentConflict) {
    super(`[IntentBox Deadlock] (${conflict.intentId}): ${conflict.reason}`);
    this.name = "IntentDeadlockError";
    this.conflict = conflict;
  }
}

export class IntentCheckpointError extends Error {
  constructor(message: string) {
    super(`[IntentBox Checkpoint] ${message}`);
    this.name = "IntentCheckpointError";
  }
}
