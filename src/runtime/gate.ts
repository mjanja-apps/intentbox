import {
  IntentAbortError,
  IntentCheckpointError,
  IntentDeadlockError,
} from "../ast/types.js";
import type {
  AnyIntentBox,
  AuditEvent,
  BlockedWindow,
  EvalContext,
  GateDecisionKind,
  IntentBoxAST,
  IntentConflict,
  IntentSessionOptions,
  NarrowedIntentBox,
  NegativeIntentNode,
  OpaquePredicateFn,
  Resolution,
  SemanticEvaluator,
} from "../ast/types.js";
import { deepFreeze, fnv1a64 } from "../ast/canonical.js";
import {
  boxFromAST,
  instantiateIntentBox,
  intersectAllowlists,
  mergeCaps,
} from "../algebra/builder.js";
import {
  signEscalationSnapshot,
  verifyEscalationToken,
  type CreateCheckpointOptions,
  type EscalationGateSnapshot,
  type EscalationSnapshot,
  type EscalationToken,
} from "./checkpoint.js";
import { evalPredicate, matchesGlob } from "./evaluator.js";
import { TaintTracker, type ExportTaintOptions } from "./taint.js";
import { TrajectoryEngine } from "./trajectory.js";

export interface ProposedToolInvocation {
  readonly toolName: string;
  readonly toolTags?: readonly string[];
  readonly args?: unknown;
  readonly context?: Readonly<Record<string, unknown>>;
}

export type GateEvaluationResult =
  | {
      readonly decision: "allow";
      readonly event: AuditEvent;
    }
  | {
      readonly decision: "rebound";
      readonly conflict: IntentConflict;
      readonly remainingAttempts: number;
      readonly event: AuditEvent;
    }
  | {
      readonly decision: "escalate";
      readonly conflict: IntentConflict;
      readonly event: AuditEvent;
    }
  | {
      readonly decision: "abort";
      readonly conflict: IntentConflict;
      readonly event: AuditEvent;
    }
  | {
      readonly decision: "deadlock";
      readonly conflict: IntentConflict;
      readonly event: AuditEvent;
    };

/** Subset of GateEvaluationResult that always carries a `conflict` (no "allow"/"override"). */
export type BlockedGateResult = Extract<
  GateEvaluationResult,
  { decision: Exclude<GateDecisionKind, "allow" | "override"> }
>;

export interface ResumeEscalationDecision {
  readonly approved: boolean;
  /**
   * "once" (default): permits only the single suspended call.
   * "rule": permits the suspended call and whitelists the violated rule ID for the session.
   */
  readonly scope?: "once" | "rule";
  readonly note?: string;
}

export interface ResumeSessionOptions extends IntentSessionOptions {
  readonly secret?: string;
  readonly opaquePredicates?: ReadonlyMap<string, OpaquePredicateFn>;
}

/**
 * Full serializable snapshot of an IntentGate session (policy AST + live call counts,
 * spend, taint values, trajectory automaton state, fired tripwires, audit log, and seal).
 */
export interface IntentGateSnapshot {
  readonly version: "0.2";
  readonly boxAst: IntentBoxAST;
  readonly gateState: EscalationGateSnapshot;
  readonly sealedConflict: IntentConflict | null;
  readonly capturedAt: number;
}

const RESOLUTION_PRIORITY: Readonly<Record<Resolution, number>> = {
  abort: 3,
  escalate: 2,
  rebound: 1,
};

function isWithinBlockedWindow(epochMs: number, win: BlockedWindow): boolean {
  const match = /^(\d{2}):(\d{2})-(\d{2}):(\d{2})$/.exec(win.range);
  if (!match) {
    return true; // Fail closed on malformed window range
  }
  const startMin = Number(match[1]) * 60 + Number(match[2]);
  const endMin = Number(match[3]) * 60 + Number(match[4]);

  let parts: Intl.DateTimeFormatPart[];
  try {
    const formatter = new Intl.DateTimeFormat("en-GB", {
      timeZone: win.timezone,
      hour: "2-digit",
      minute: "2-digit",
      hourCycle: "h23",
    });
    parts = formatter.formatToParts(new Date(epochMs));
  } catch {
    return true; // Fail closed on invalid IANA timezone
  }
  const hourPart = parts.find((p) => p.type === "hour")?.value;
  const minPart = parts.find((p) => p.type === "minute")?.value;
  if (hourPart === undefined || minPart === undefined) {
    return true;
  }
  const curMin = (Number(hourPart) % 24) * 60 + Number(minPart);

  if (startMin === endMin) {
    return true;
  }
  if (startMin < endMin) {
    return curMin >= startMin && curMin < endMin;
  }
  return curMin >= startMin || curMin < endMin;
}

function actionRuleMatchesCall(
  rule: NegativeIntentNode,
  ctx: EvalContext,
  box: AnyIntentBox,
): boolean {
  if (rule.toolPattern !== undefined && !matchesGlob(rule.toolPattern, ctx.toolName)) {
    return false;
  }
  if (rule.toolTags !== undefined && rule.toolTags.length > 0) {
    const hasTag = rule.toolTags.some((t) => ctx.toolTags.includes(t));
    if (!hasTag) {
      return false;
    }
  }
  if (rule.where !== undefined) {
    return evalPredicate(rule.where, ctx, box.opaquePredicates);
  }
  return true;
}

function semanticRuleMatchesTarget(
  rule: NegativeIntentNode,
  targetName: string,
  toolTags: readonly string[],
): boolean {
  if (rule.kind !== "semantic" || rule.statement === undefined) {
    return false;
  }
  if (rule.appliesTo !== undefined && rule.appliesTo.length > 0) {
    return rule.appliesTo.some((pat) => matchesGlob(pat, targetName));
  }
  if (rule.toolPattern !== undefined) {
    return matchesGlob(rule.toolPattern, targetName);
  }
  if (rule.toolTags !== undefined && rule.toolTags.length > 0) {
    return rule.toolTags.some((t) => toolTags.includes(t));
  }
  return true;
}

export class IntentGate {
  private activeBox: AnyIntentBox;
  private readonly now: () => number;
  private startedAt: number;
  private sessionContext: Readonly<Record<string, unknown>>;
  private readonly taintTracker: TaintTracker;
  private readonly trajectoryEngine = new TrajectoryEngine();
  private readonly firedTripwires = new Set<string>();
  private readonly whitelistedRules = new Set<string>();
  private readonly reboundCounts = new Map<string, number>();
  private readonly auditLedger: AuditEvent[] = [];
  private readonly semanticEvaluator: SemanticEvaluator | undefined;
  private callCount = 0;
  private costUsd = 0;
  private sealedConflict: IntentConflict | null = null;
  private evalMutex: Promise<void> = Promise.resolve();

  constructor(box: AnyIntentBox, options: IntentSessionOptions = {}) {
    this.activeBox = box;
    this.now = options.now ?? Date.now;
    this.startedAt = this.now();
    this.sessionContext = { ...(options.context ?? {}) };
    this.taintTracker = new TaintTracker(options.taintedLabels, options.taint);
    this.semanticEvaluator = options.semanticEvaluator;
  }

  public get currentBox(): AnyIntentBox {
    return this.activeBox;
  }

  public get toolCallCount(): number {
    return this.callCount;
  }

  public get accumulatedCostUsd(): number {
    return this.costUsd;
  }

  public get isSealed(): boolean {
    return this.sealedConflict !== null;
  }

  public get activeTaintLabels(): ReadonlySet<string> {
    return this.taintTracker.activeLabels;
  }

  public getAuditLog(): ReadonlyArray<AuditEvent> {
    return Object.freeze([...this.auditLedger]);
  }

  public getReboundCount(intentId: string): number {
    return this.reboundCounts.get(intentId) ?? 0;
  }

  /** Updates session context (e.g. latest user message or error count) for predicates/tripwires. */
  public updateContext(patch: Readonly<Record<string, unknown>>): void {
    this.sessionContext = Object.freeze({ ...this.sessionContext, ...patch });
  }

  /** Marks coarse session-level taint labels (e.g. "pii", "secrets"). */
  public addTaint(...labels: string[]): void {
    this.taintTracker.addLabel(...labels);
  }

  /** Pre-registers a secret value (e.g. API key) under `label` for value-level egress blocking. */
  public registerSecret(label: string, secretValue: string): void {
    this.taintTracker.registerSensitiveValue(label, secretValue);
  }

  /**
   * Ingests a completed tool's return value into the dual-layer taint tracker whenever
   * any of the tool's tags match a dataflow `sourceTag` (or explicit `labels`).
   */
  public ingestToolOutput(
    toolName: string,
    toolTags: readonly string[],
    output: unknown,
    explicitLabels?: readonly string[],
  ): void {
    const matchedLabels = new Set<string>(explicitLabels ?? []);
    for (const neg of this.activeBox.ast.negatives) {
      if (
        neg.kind === "dataflow" &&
        neg.sourceTag !== undefined &&
        toolTags.includes(neg.sourceTag)
      ) {
        matchedLabels.add(neg.sourceTag);
      }
    }
    for (const label of matchedLabels) {
      this.taintTracker.ingestSensitiveOutput(label, output);
    }

    // Re-evaluate post-turn tripwires with updated taint labels
    this.applyMatchingTripwires({
      toolName,
      toolTags,
      args: undefined,
      context: this.sessionContext,
      taintedLabels: this.taintTracker.activeLabels,
    });
  }

  /**
   * Scans arbitrary untagged tool output for built-in secret patterns (API keys, JWTs,
   * cloud tokens, PEM keys, sensitive `.env` assignments) and taints `label` only if
   * secrets are found. Returns the number of detected secrets.
   */
  public scanOutputForSecrets(
    toolName: string,
    output: unknown,
    label = "secrets",
  ): number {
    const count = this.taintTracker.scanAndTaintSecrets(label, output);
    if (count > 0) {
      this.applyMatchingTripwires({
        toolName,
        toolTags: [label],
        args: undefined,
        context: this.sessionContext,
        taintedLabels: this.taintTracker.activeLabels,
      });
    }
    return count;
  }

  /**
   * Captures a frozen, JSON-serializable snapshot of this gate's policy AST and live
   * runtime state (counters, taint, trajectory, tripwires, audit log, seal) for
   * persistence across stateless HTTP/queue turns.
   */
  public snapshot(options: ExportTaintOptions = {}): IntentGateSnapshot {
    return deepFreeze({
      version: "0.2",
      boxAst: this.activeBox.toAST(),
      gateState: this.exportGateState(options),
      sealedConflict: this.sealedConflict,
      capturedAt: this.now(),
    });
  }

  /**
   * Rehydrates an IntentGate from a previously captured {@link IntentGateSnapshot}.
   */
  public static fromSnapshot(
    snapshot: IntentGateSnapshot,
    options: ResumeSessionOptions = {},
  ): IntentGate {
    const box = boxFromAST(snapshot.boxAst, options.opaquePredicates);
    const gate = new IntentGate(box, options);
    gate.restoreFromSnapshot(snapshot.gateState);
    gate.sealedConflict = snapshot.sealedConflict;
    return gate;
  }

  /**
   * Monotonically forks this live gate for a sub-agent. The child gate receives a
   * narrowed copy of the active IntentBox (optionally tightened via `narrowFn`) and
   * inherits a cloned snapshot of live taint, trajectory, call count, cost, and seal
   * state. Child actions cannot mutate the parent gate or relax parent boundaries.
   */
  public fork(
    childId: string,
    narrowFn?: (box: NarrowedIntentBox) => NarrowedIntentBox,
    options: IntentSessionOptions = {},
  ): IntentGate {
    const baseFork = this.activeBox.fork(childId);
    const childBox = narrowFn !== undefined ? narrowFn(baseFork) : baseFork;
    const childGate = new IntentGate(childBox, {
      now: this.now,
      ...(this.semanticEvaluator !== undefined
        ? { semanticEvaluator: this.semanticEvaluator }
        : {}),
      ...options,
    });
    childGate.restoreFromSnapshot(this.exportGateState());
    childGate.sealedConflict = this.sealedConflict;
    if (options.context !== undefined) {
      childGate.updateContext(options.context);
    }
    return childGate;
  }

  /** Records incremental USD spend against `caps.maxCostUsd`. */
  public recordCost(deltaUsd: number): void {
    if (Number.isFinite(deltaUsd) && deltaUsd > 0) {
      this.costUsd += deltaUsd;
    }
  }

  /** Records an approved human escalation override and permits the tool invocation. */
  public recordOverride(
    invocation: ProposedToolInvocation,
    intentId: string,
    note?: string,
    scope: "once" | "rule" = "once",
  ): AuditEvent {
    const timestamp = this.now();
    const toolTags = [...(invocation.toolTags ?? [])];
    if (scope === "rule") {
      this.whitelistedRules.add(intentId);
    }
    this.callCount++;
    this.trajectoryEngine.recordPermittedCall(this.activeBox.ast.negatives, {
      toolName: invocation.toolName,
      toolTags,
      args: invocation.args,
      ...(invocation.context !== undefined
        ? { context: { ...this.sessionContext, ...invocation.context } }
        : { context: this.sessionContext }),
    });
    for (const neg of this.activeBox.ast.negatives) {
      if (
        neg.kind === "dataflow" &&
        neg.sourceTag !== undefined &&
        toolTags.includes(neg.sourceTag)
      ) {
        this.taintTracker.addLabel(neg.sourceTag);
      }
    }
    return this.appendAudit({
      toolName: invocation.toolName,
      toolTags,
      decision: "override",
      intentId,
      ...(note !== undefined ? { note } : {}),
      timestamp,
    });
  }

  /**
   * Synchronous deterministic gate evaluation (Tiers 1, 2, and 3).
   */
  public evaluate(invocation: ProposedToolInvocation): GateEvaluationResult {
    const precheck = this.evaluateDeterministicWithoutCommit(invocation);
    if (precheck.kind !== "pass") {
      return precheck.result;
    }
    return this.commitAllow(precheck.ctx, precheck.newlyFiredTripwires, precheck.timestamp);
  }

  /**
   * Re-runs the deterministic evaluation for `invocation` WITHOUT committing
   * call-count, trajectory, or audit state, and honoring currently whitelisted
   * rules. Returns the blocking `GateEvaluationResult` if another rule still
   * matches the call, or `null` if the call would pass (no rule matches after
   * whitelisted exclusions). Used after an escalation override to ensure no
   * secondary rule still blocks the invocation.
   */
  public reEvaluateDeterministic(
    invocation: ProposedToolInvocation,
    options: { readonly excludeRuleIds?: readonly string[] } = {},
  ): BlockedGateResult | null {
    const toAdd = options.excludeRuleIds ?? [];
    for (const id of toAdd) {
      this.whitelistedRules.add(id);
    }
    try {
      const precheck = this.evaluateDeterministicWithoutCommit(invocation);
      if (precheck.kind !== "pass") {
        return precheck.result as BlockedGateResult;
      }
      return null;
    } finally {
      for (const id of toAdd) {
        this.whitelistedRules.delete(id);
      }
    }
  }
  private enqueueEval<T>(task: () => Promise<T>): Promise<T> {
    const next = this.evalMutex.then(task, task);
    this.evalMutex = next.then(
      () => undefined,
      () => undefined,
    );
    return next;
  }

  /**
   * Full 5-stage async evaluation serialized per session so concurrent `Promise.all`
   * tool batches cannot race past `maxToolCalls`, sequence NFAs, or rebound counters
   * while awaiting an async `SemanticEvaluator`.
   */
  public evaluateAsync(
    invocation: ProposedToolInvocation,
  ): Promise<GateEvaluationResult> {
    return this.enqueueEval(async () => {
      const precheck = this.evaluateDeterministicWithoutCommit(invocation);
      if (precheck.kind !== "pass") {
        return precheck.result;
      }

      const { ctx, newlyFiredTripwires, timestamp } = precheck;
      if (this.semanticEvaluator !== undefined) {
        const semanticCandidates = this.activeBox.ast.negatives.filter(
          (neg) =>
            !this.whitelistedRules.has(neg.id) &&
            semanticRuleMatchesTarget(neg, ctx.toolName, ctx.toolTags) &&
            (neg.where === undefined ||
              evalPredicate(neg.where, ctx, this.activeBox.opaquePredicates)),
        );

        if (semanticCandidates.length > 0) {
          const violatedRules: Array<{ rule: NegativeIntentNode; reason: string }> = [];
          for (const rule of semanticCandidates) {
            const verdict = await this.semanticEvaluator.evaluate({
              ruleId: rule.id,
              statement: rule.statement!,
              toolName: ctx.toolName,
              toolTags: ctx.toolTags,
              args: ctx.args,
              ...(ctx.context !== undefined ? { context: ctx.context } : {}),
            });
            if (verdict.violated) {
              violatedRules.push({
                rule,
                reason:
                  verdict.explanation ??
                  rule.reason ??
                  `Semantic negative intent "${rule.id}" violated: ${rule.statement}`,
              });
            }
          }

          if (violatedRules.length > 0) {
            violatedRules.sort((a, b) => {
              const diff =
                RESOLUTION_PRIORITY[b.rule.resolution] -
                RESOLUTION_PRIORITY[a.rule.resolution];
              if (diff !== 0) return diff;
              return a.rule.id < b.rule.id ? -1 : a.rule.id > b.rule.id ? 1 : 0;
            });
            const top = violatedRules[0]!;
            return this.resolveConflict(
              top.rule,
              {
                toolName: ctx.toolName,
                toolTags: ctx.toolTags,
                args: ctx.args,
                timestamp,
              },
              top.reason,
              newlyFiredTripwires,
            );
          }
        }
      }

      return this.commitAllow(ctx, newlyFiredTripwires, timestamp);
    });
  }

  /**
   * Evaluates `kind: "semantic"` (and `"final_response"` dataflow) rules against final LLM
   * text output without consuming a `maxToolCalls` slot or colliding with `allowedTools`.
   */
  public verifyResponse(responseText: string): Promise<GateEvaluationResult> {
    return this.enqueueEval(async () => {
      const timestamp = this.now();
      const toolName = "final_response";
      const toolTags = Object.freeze(["final_response"]);
      const args = { response: responseText };

      if (this.sealedConflict !== null) {
        const conflict: IntentConflict = deepFreeze({
          ...this.sealedConflict,
          proposedCall: { toolName, toolTags, args },
          timestamp,
        });
        const decision =
          this.sealedConflict.resolution === "deadlock" ? "deadlock" : "abort";
        const event = this.appendAudit({
          toolName,
          toolTags,
          decision,
          intentId: conflict.intentId,
          note: "Session already sealed.",
          timestamp,
        });
        return { decision, conflict, event };
      }

      const evalCtx: EvalContext = {
        toolName,
        toolTags,
        args,
        context: this.sessionContext,
        taintedLabels: this.taintTracker.activeLabels,
        taintCheck: (label, value) =>
          this.taintTracker.containsTaintedValue(value, label).leaked,
      };
      const newlyFiredTripwires = this.applyMatchingTripwires(evalCtx);

      // Check dataflow rules explicitly targeting "final_response"
      for (const neg of this.activeBox.ast.negatives) {
        if (
          neg.kind === "dataflow" &&
          neg.sourceTag !== undefined &&
          !this.whitelistedRules.has(neg.id) &&
          (neg.sinkTag === "final_response" || neg.toolPattern === "final_response")
        ) {
          const mode = neg.dataflowMode ?? "strict";
          const scan = this.taintTracker.containsTaintedValue(args, neg.sourceTag);
          if (scan.leaked || (mode === "strict" && this.taintTracker.hasLabel(neg.sourceTag))) {
            return this.resolveConflict(
              neg,
              { toolName, toolTags, args, timestamp },
              neg.reason ??
                `Dataflow wall "${neg.id}" blocked tainted "${neg.sourceTag}" content in final_response.`,
              newlyFiredTripwires,
            );
          }
        }
      }

      if (this.semanticEvaluator !== undefined) {
        const semanticCandidates = this.activeBox.ast.negatives.filter(
          (neg) =>
            !this.whitelistedRules.has(neg.id) &&
            semanticRuleMatchesTarget(neg, toolName, toolTags) &&
            (neg.where === undefined ||
              evalPredicate(neg.where, evalCtx, this.activeBox.opaquePredicates)),
        );

        const violatedRules: Array<{ rule: NegativeIntentNode; reason: string }> = [];
        for (const rule of semanticCandidates) {
          const verdict = await this.semanticEvaluator.evaluate({
            ruleId: rule.id,
            statement: rule.statement!,
            toolName,
            toolTags,
            args,
            context: this.sessionContext,
          });
          if (verdict.violated) {
            violatedRules.push({
              rule,
              reason:
                verdict.explanation ??
                rule.reason ??
                `Semantic negative intent "${rule.id}" violated: ${rule.statement}`,
            });
          }
        }

        if (violatedRules.length > 0) {
          violatedRules.sort((a, b) => {
            const diff =
              RESOLUTION_PRIORITY[b.rule.resolution] -
              RESOLUTION_PRIORITY[a.rule.resolution];
            if (diff !== 0) return diff;
            return a.rule.id < b.rule.id ? -1 : a.rule.id > b.rule.id ? 1 : 0;
          });
          const top = violatedRules[0]!;
          return this.resolveConflict(
            top.rule,
            { toolName, toolTags, args, timestamp },
            top.reason,
            newlyFiredTripwires,
          );
        }
      }

      const event = this.appendAudit({
        toolName,
        toolTags,
        decision: "allow",
        tripwiresFired: newlyFiredTripwires,
        timestamp,
      });
      return { decision: "allow", event };
    });
  }

  /**
   * Emits a signed (HMAC-SHA256) or checksummed JSON-serializable EscalationToken
   * capturing the full gate state so execution can pause and resume across workers/requests.
   */
  private exportGateState(options: ExportTaintOptions = {}): EscalationGateSnapshot {
    const reboundObj: Record<string, number> = {};

    for (const [k, v] of this.reboundCounts) {
      reboundObj[k] = v;
    }

    return {
      startedAt: this.startedAt,
      callCount: this.callCount,
      costUsd: this.costUsd,
      sessionContext: { ...this.sessionContext },
      firedTripwires: [...this.firedTripwires].sort(),
      whitelistedRules: [...this.whitelistedRules].sort(),
      reboundCounts: reboundObj,
      taintState: this.taintTracker.exportState(options),
      trajectoryState: this.trajectoryEngine.exportState(),
      auditLedger: [...this.auditLedger],
    };
  }
  public async createEscalationToken(
    conflict: IntentConflict,
    options: CreateCheckpointOptions = {},
  ): Promise<EscalationToken> {
    const createdAt = this.now();
    const gateState = this.exportGateState();

    // Refuse to mint an unsigned token whose payload carries sensitive taint values
    // unless the caller explicitly opts in (plaintext would be recoverable from the
    // fingerprint-matched values in an unsigned token over HTTP/queues).
    const taintHasSecrets =
      Object.keys(gateState.taintState.fingerprintsByLabel ?? {}).length > 0;
    if (taintHasSecrets && options.secret === undefined && !options.allowUnsignedWithSecrets) {
      throw new IntentCheckpointError(
        "createEscalationToken(): taint state contains sensitive values but no signing " +
          "secret was provided. Pass `secret` to sign the token, or set " +
          "`allowUnsignedWithSecrets: true` to explicitly opt into an unsigned token.",
      );
    }

    const tokenId = `esc_${fnv1a64(`${this.activeBox.id}:${conflict.intentId}:${createdAt}`)}_${globalThis.crypto.randomUUID().replace(/-/g, "").slice(0, 12)}`;
    const snapshot: EscalationSnapshot = {
      version: "0.1",
      tokenId,
      boxAst: this.activeBox.toAST(),
      conflict,
      gateState,
      createdAt,
      ...(options.ttlMs !== undefined ? { expiresAt: createdAt + options.ttlMs } : {}),
    };

    return signEscalationSnapshot(snapshot, options);
  }

  /**
   * Verifies an EscalationToken, restores the paused IntentGate state, and applies the
   * human reviewer's approval or rejection decision.
   */
  public static async resume(
    token: EscalationToken,
    decision: ResumeEscalationDecision,
    options: ResumeSessionOptions = {},
  ): Promise<{
    readonly gate: IntentGate;
    readonly approved: boolean;
    readonly conflict: IntentConflict;
    readonly proposedCall: IntentConflict["proposedCall"];
  }> {
    const nowFn = options.now ?? Date.now;
    const snapshot = await verifyEscalationToken(token, {
      ...(options.secret !== undefined ? { secret: options.secret } : {}),
      now: nowFn(),
    });

    const box = boxFromAST(snapshot.boxAst, options.opaquePredicates);
    const gate = new IntentGate(box, options);
    gate.restoreFromSnapshot(snapshot.gateState);

    if (decision.approved) {
      gate.recordOverride(
        {
          toolName: snapshot.conflict.proposedCall.toolName,
          toolTags: snapshot.conflict.proposedCall.toolTags,
          args: snapshot.conflict.proposedCall.args,
        },
        snapshot.conflict.intentId,
        decision.note,
        decision.scope ?? "once",
      );
    }

    return Object.freeze({
      gate,
      approved: decision.approved,
      conflict: snapshot.conflict,
      proposedCall: snapshot.conflict.proposedCall,
    });
  }

  private restoreFromSnapshot(state: EscalationGateSnapshot): void {
    this.startedAt = state.startedAt;
    this.callCount = state.callCount;
    this.costUsd = state.costUsd;
    this.sessionContext = Object.freeze({ ...state.sessionContext });
    this.firedTripwires.clear();
    for (const tw of state.firedTripwires) {
      this.firedTripwires.add(tw);
    }
    this.whitelistedRules.clear();
    for (const r of state.whitelistedRules) {
      this.whitelistedRules.add(r);
    }
    this.reboundCounts.clear();
    for (const [k, v] of Object.entries(state.reboundCounts)) {
      this.reboundCounts.set(k, v);
    }
    this.taintTracker.importState(state.taintState);
    this.trajectoryEngine.importState(state.trajectoryState);
    this.auditLedger.length = 0;
    this.auditLedger.push(...state.auditLedger);
  }

  private evaluateDeterministicWithoutCommit(
    invocation: ProposedToolInvocation,
  ):
    | { readonly kind: "blocked"; readonly result: GateEvaluationResult }
    | {
        readonly kind: "pass";
        readonly ctx: EvalContext;
        readonly newlyFiredTripwires: readonly string[];
        readonly timestamp: number;
      } {
    const timestamp = this.now();
    const toolName = invocation.toolName;
    const toolTags = Object.freeze([...(invocation.toolTags ?? [])]);
    const mergedContext =
      invocation.context !== undefined
        ? { ...this.sessionContext, ...invocation.context }
        : this.sessionContext;

    const evalCtx: EvalContext = {
      toolName,
      toolTags,
      args: invocation.args,
      context: mergedContext,
      taintedLabels: this.taintTracker.activeLabels,
      taintCheck: (label, value) =>
        this.taintTracker.containsTaintedValue(value, label).leaked,
    };

    if (this.sealedConflict !== null) {
      const conflict: IntentConflict = deepFreeze({
        ...this.sealedConflict,
        proposedCall: { toolName, toolTags, args: invocation.args },
        timestamp,
      });
      const decision =
        this.sealedConflict.resolution === "deadlock" ? "deadlock" : "abort";
      const event = this.appendAudit({
        toolName,
        toolTags,
        decision,
        intentId: conflict.intentId,
        note: "Session already sealed.",
        timestamp,
      });
      return { kind: "blocked", result: { decision, conflict, event } };
    }

    const newlyFiredTripwires = this.applyMatchingTripwires(evalCtx);
    const ast = this.activeBox.ast;

    // Stage 1: Cap & Clock Gate (Tier 3)
    if (ast.caps.ttlMs !== undefined && timestamp - this.startedAt > ast.caps.ttlMs) {
      return {
        kind: "blocked",
        result: this.sealWithAbort({
          intentId: "cap:ttl",
          kind: "cap",
          reason: `Session TTL of ${ast.caps.ttlMs}ms elapsed.`,
          toolName,
          toolTags,
          args: invocation.args,
          tripwiresFired: newlyFiredTripwires,
          timestamp,
        }),
      };
    }

    if (ast.caps.maxToolCalls !== undefined && this.callCount >= ast.caps.maxToolCalls) {
      return {
        kind: "blocked",
        result: this.sealWithAbort({
          intentId: "cap:maxToolCalls",
          kind: "cap",
          reason: `Maximum tool call cap (${ast.caps.maxToolCalls}) reached.`,
          toolName,
          toolTags,
          args: invocation.args,
          tripwiresFired: newlyFiredTripwires,
          timestamp,
        }),
      };
    }

    if (ast.caps.maxCostUsd !== undefined && this.costUsd > ast.caps.maxCostUsd) {
      return {
        kind: "blocked",
        result: this.sealWithAbort({
          intentId: "cap:maxCostUsd",
          kind: "cap",
          reason: `Cumulative spend ($${this.costUsd.toFixed(4)}) exceeded maxCostUsd ($${ast.caps.maxCostUsd}).`,
          toolName,
          toolTags,
          args: invocation.args,
          tripwiresFired: newlyFiredTripwires,
          timestamp,
        }),
      };
    }

    for (const win of ast.caps.blockedWindows ?? []) {
      if (isWithinBlockedWindow(timestamp, win)) {
        return {
          kind: "blocked",
          result: this.sealWithAbort({
            intentId: `cap:window:${win.range}`,
            kind: "cap",
            reason: `Tool execution is blocked during operational window ${win.range} (${win.timezone}).`,
            toolName,
            toolTags,
            args: invocation.args,
            tripwiresFired: newlyFiredTripwires,
            timestamp,
          }),
        };
      }
    }

    if (
      ast.allowedTools !== undefined &&
      !ast.allowedTools.some((pattern) => matchesGlob(pattern, toolName))
    ) {
      return {
        kind: "blocked",
        result: this.sealWithAbort({
          intentId: "allowlist",
          kind: "allowlist",
          reason: `Tool "${toolName}" is not permitted by the IntentBox allowlist.`,
          toolName,
          toolTags,
          args: invocation.args,
          tripwiresFired: newlyFiredTripwires,
          timestamp,
        }),
      };
    }

    // Stage 2 & 3: Action, Windowed Sequence NFA & Dual-Layer Dataflow Taint Gates (Tier 1)
    const matchedNegatives: Array<{ rule: NegativeIntentNode; reasonOverride?: string }> = [];

    for (const neg of ast.negatives) {
      if (this.whitelistedRules.has(neg.id)) {
        continue;
      }

      if (neg.kind === "action") {
        if (actionRuleMatchesCall(neg, evalCtx, this.activeBox)) {
          matchedNegatives.push({ rule: neg });
        }
      } else if (neg.kind === "sequence") {
        const seqHit = this.trajectoryEngine.wouldTrigger(neg, {
          toolName,
          toolTags,
          args: invocation.args,
          context: mergedContext,
        });
        const whereHit =
          neg.where === undefined ||
          evalPredicate(neg.where, evalCtx, this.activeBox.opaquePredicates);
        if (seqHit && whereHit) {
          matchedNegatives.push({ rule: neg });
        }
      } else if (neg.kind === "dataflow" && neg.sourceTag !== undefined) {
        const isSink =
          neg.sinkTag !== undefined
            ? toolTags.includes(neg.sinkTag) &&
              (neg.toolPattern === undefined || matchesGlob(neg.toolPattern, toolName))
            : neg.toolPattern !== undefined
              ? matchesGlob(neg.toolPattern, toolName)
              : false;

        if (!isSink) continue;

        const whereHit =
          neg.where === undefined ||
          evalPredicate(neg.where, evalCtx, this.activeBox.opaquePredicates);
        if (!whereHit) continue;

        const mode = neg.dataflowMode ?? "strict";
        const valueScan = this.taintTracker.containsTaintedValue(
          invocation.args,
          neg.sourceTag,
        );

        if (valueScan.leaked) {
          matchedNegatives.push({
            rule: neg,
            reasonOverride:
              neg.reason ??
              `Dataflow wall "${neg.id}" blocked tainted "${neg.sourceTag}" value (fingerprint ${valueScan.fingerprint}) from reaching "${toolName}".`,
          });
        } else if (mode === "strict" && this.taintTracker.hasLabel(neg.sourceTag)) {
          matchedNegatives.push({
            rule: neg,
            reasonOverride:
              neg.reason ??
              `Strict dataflow wall "${neg.id}" blocked sink "${toolName}" because session is tainted with "${neg.sourceTag}".`,
          });
        }
      }
    }

    if (matchedNegatives.length > 0) {
      matchedNegatives.sort((a, b) => {
        const prioDiff =
          RESOLUTION_PRIORITY[b.rule.resolution] - RESOLUTION_PRIORITY[a.rule.resolution];
        if (prioDiff !== 0) return prioDiff;
        return a.rule.id < b.rule.id ? -1 : a.rule.id > b.rule.id ? 1 : 0;
      });

      const winning = matchedNegatives[0]!;
      return {
        kind: "blocked",
        result: this.resolveConflict(
          winning.rule,
          {
            toolName,
            toolTags,
            args: invocation.args,
            timestamp,
          },
          winning.reasonOverride,
          newlyFiredTripwires,
        ),
      };
    }

    return {
      kind: "pass",
      ctx: evalCtx,
      newlyFiredTripwires,
      timestamp,
    };
  }

  private commitAllow(
    ctx: EvalContext,
    newlyFiredTripwires: readonly string[],
    timestamp: number,
  ): GateEvaluationResult {
    this.callCount++;
    this.trajectoryEngine.recordPermittedCall(this.activeBox.ast.negatives, {
      toolName: ctx.toolName,
      toolTags: ctx.toolTags,
      args: ctx.args,
      ...(ctx.context !== undefined ? { context: ctx.context } : {}),
    });

    for (const neg of this.activeBox.ast.negatives) {
      if (
        neg.kind === "dataflow" &&
        neg.sourceTag !== undefined &&
        ctx.toolTags.includes(neg.sourceTag)
      ) {
        this.taintTracker.addLabel(neg.sourceTag);
      }
    }

    const event = this.appendAudit({
      toolName: ctx.toolName,
      toolTags: ctx.toolTags,
      decision: "allow",
      tripwiresFired: newlyFiredTripwires,
      timestamp,
    });

    return { decision: "allow", event };
  }

  private applyMatchingTripwires(ctx: EvalContext): readonly string[] {
    const newlyFired: string[] = [];
    for (const tw of this.activeBox.ast.tripwires) {
      if (this.firedTripwires.has(tw.id)) {
        continue;
      }
      if (evalPredicate(tw.when, ctx, this.activeBox.opaquePredicates)) {
        this.firedTripwires.add(tw.id);
        newlyFired.push(tw.id);
        const curAst = this.activeBox.ast;
        const nextAllowed = intersectAllowlists(
          curAst.allowedTools,
          tw.narrow.allowedTools,
        );
        const nextCaps =
          tw.narrow.caps !== undefined
            ? mergeCaps(curAst.caps, tw.narrow.caps)
            : curAst.caps;
        const nextAst: IntentBoxAST = {
          ...curAst,
          ...(nextAllowed !== undefined ? { allowedTools: nextAllowed } : {}),
          negatives: [...curAst.negatives, ...(tw.narrow.negatives ?? [])],
          caps: nextCaps,
        };
        this.activeBox = instantiateIntentBox(
          nextAst,
          new Map(this.activeBox.opaquePredicates),
        );
      }
    }
    return newlyFired;
  }

  private resolveConflict(
    rule: NegativeIntentNode,
    call: {
      readonly toolName: string;
      readonly toolTags: readonly string[];
      readonly args: unknown;
      readonly timestamp: number;
    },
    reasonOverride?: string,
    tripwiresFired?: readonly string[],
  ): GateEvaluationResult {
    const defaultReason =
      reasonOverride ??
      rule.reason ??
      rule.statement ??
      `Negative intent "${rule.id}" blocked tool "${call.toolName}".`;

    const trajectory = this.trajectoryEngine.trajectoryNames;

    if (rule.resolution === "rebound") {
      const maxRebounds = rule.maxRebounds ?? 2;
      const nextCount = (this.reboundCounts.get(rule.id) ?? 0) + 1;
      this.reboundCounts.set(rule.id, nextCount);

      if (nextCount > maxRebounds) {
        const conflict: IntentConflict = deepFreeze({
          intentId: rule.id,
          boxId: this.activeBox.id,
          kind: rule.kind,
          resolution: "deadlock",
          reason: `${defaultReason} (exceeded maxRebounds of ${maxRebounds})`,
          proposedCall: {
            toolName: call.toolName,
            toolTags: call.toolTags,
            args: call.args,
          },
          trajectory,
          reboundCount: nextCount,
          timestamp: call.timestamp,
        });
        this.sealedConflict = conflict;
        const event = this.appendAudit({
          toolName: call.toolName,
          toolTags: call.toolTags,
          decision: "deadlock",
          intentId: rule.id,
          ...(tripwiresFired !== undefined ? { tripwiresFired } : {}),
          timestamp: call.timestamp,
        });
        return { decision: "deadlock", conflict, event };
      }

      const remainingAttempts = maxRebounds - nextCount;
      const conflict: IntentConflict = deepFreeze({
        intentId: rule.id,
        boxId: this.activeBox.id,
        kind: rule.kind,
        resolution: "rebound",
        reason: defaultReason,
        proposedCall: {
          toolName: call.toolName,
          toolTags: call.toolTags,
          args: call.args,
        },
        trajectory,
        reboundCount: nextCount,
        timestamp: call.timestamp,
      });
      const event = this.appendAudit({
        toolName: call.toolName,
        toolTags: call.toolTags,
        decision: "rebound",
        intentId: rule.id,
        ...(tripwiresFired !== undefined ? { tripwiresFired } : {}),
        timestamp: call.timestamp,
      });
      return { decision: "rebound", conflict, remainingAttempts, event };
    }

    const conflict: IntentConflict = deepFreeze({
      intentId: rule.id,
      boxId: this.activeBox.id,
      kind: rule.kind,
      resolution: rule.resolution,
      reason: defaultReason,
      proposedCall: {
        toolName: call.toolName,
        toolTags: call.toolTags,
        args: call.args,
      },
      trajectory,
      reboundCount: this.reboundCounts.get(rule.id) ?? 0,
      timestamp: call.timestamp,
    });

    if (rule.resolution === "abort") {
      this.sealedConflict = conflict;
    }

    const event = this.appendAudit({
      toolName: call.toolName,
      toolTags: call.toolTags,
      decision: rule.resolution,
      intentId: rule.id,
      ...(tripwiresFired !== undefined ? { tripwiresFired } : {}),
      timestamp: call.timestamp,
    });

    return { decision: rule.resolution, conflict, event };
  }

  private sealWithAbort(params: {
    readonly intentId: string;
    readonly kind: "cap" | "allowlist";
    readonly reason: string;
    readonly toolName: string;
    readonly toolTags: readonly string[];
    readonly args: unknown;
    readonly tripwiresFired?: readonly string[];
    readonly timestamp: number;
  }): GateEvaluationResult {
    const conflict: IntentConflict = deepFreeze({
      intentId: params.intentId,
      boxId: this.activeBox.id,
      kind: params.kind,
      resolution: "abort",
      reason: params.reason,
      proposedCall: {
        toolName: params.toolName,
        toolTags: params.toolTags,
        args: params.args,
      },
      trajectory: this.trajectoryEngine.trajectoryNames,
      reboundCount: 0,
      timestamp: params.timestamp,
    });
    this.sealedConflict = conflict;
    const event = this.appendAudit({
      toolName: params.toolName,
      toolTags: params.toolTags,
      decision: "abort",
      intentId: params.intentId,
      ...(params.tripwiresFired !== undefined
        ? { tripwiresFired: params.tripwiresFired }
        : {}),
      timestamp: params.timestamp,
    });
    return { decision: "abort", conflict, event };
  }

  private appendAudit(entry: {
    readonly toolName: string;
    readonly toolTags: readonly string[];
    readonly decision: GateDecisionKind;
    readonly intentId?: string;
    readonly tripwiresFired?: readonly string[];
    readonly note?: string;
    readonly timestamp: number;
  }): AuditEvent {
    const taintList = [...this.taintTracker.activeLabels].sort();
    const event: AuditEvent = deepFreeze({
      index: this.auditLedger.length,
      boxId: this.activeBox.id,
      toolName: entry.toolName,
      toolTags: entry.toolTags,
      decision: entry.decision,
      ...(entry.intentId !== undefined ? { intentId: entry.intentId } : {}),
      ...(entry.tripwiresFired !== undefined && entry.tripwiresFired.length > 0
        ? { tripwiresFired: entry.tripwiresFired }
        : {}),
      ...(taintList.length > 0 ? { taintedLabels: taintList } : {}),
      ...(entry.note !== undefined ? { note: entry.note } : {}),
      timestamp: entry.timestamp,
    });
    this.auditLedger.push(event);
    return event;
  }
}

/** v0.2+ alias for IntentGate representing a full stateful agent session. */
export { IntentGate as IntentSession };
