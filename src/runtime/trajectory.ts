import type { EvalContext, NegativeIntentNode } from "../ast/types.js";
import { canonicalStringify, deepFreeze } from "../ast/canonical.js";
import { matchesGlob, resolveDotPath } from "./evaluator.js";

export interface TrajectoryCallRecord {
  readonly stepIndex: number;
  readonly toolName: string;
  readonly toolTags: readonly string[];
  readonly args: unknown;
  readonly context?: Readonly<Record<string, unknown>>;
}

export interface PartialSequenceState {
  /** Index in `rule.sequence` of the NEXT selector expected (1 .. sequence.length - 1). */
  readonly nextSelectorIndex: number;
  /** Session stepIndex where `sequence[0]` matched. */
  readonly firstStepIndex: number;
  /** Canonical JSON representation of correlated argument value if `correlatePath` is set. */
  readonly correlatedKey?: string;
}

export interface SerializedTrajectoryState {
  readonly stepCounter: number;
  readonly partialsByRuleId: Readonly<Record<string, ReadonlyArray<PartialSequenceState>>>;
  readonly historyToolNames: readonly string[];
}

export function stepSelectorMatchesCall(
  selector: string,
  toolName: string,
  toolTags: readonly string[],
): boolean {
  if (selector.startsWith("tag:")) {
    const tag = selector.slice(4);
    return toolTags.includes(tag);
  }
  return matchesGlob(selector, toolName);
}

function extractCorrelationKey(
  correlatePath: string | undefined,
  call: {
    readonly toolName: string;
    readonly toolTags: readonly string[];
    readonly args: unknown;
    readonly context?: Readonly<Record<string, unknown>>;
  },
): string | undefined {
  if (correlatePath === undefined) {
    return undefined;
  }
  const evalCtx: EvalContext = {
    toolName: call.toolName,
    toolTags: call.toolTags,
    args: call.args,
    ...(call.context !== undefined ? { context: call.context } : {}),
  };
  const resolved = resolveDotPath(evalCtx, correlatePath);
  if (resolved === undefined) {
    return undefined;
  }
  return canonicalStringify(resolved);
}

/**
 * Non-backtracking NFA trajectory engine supporting:
 * - Ordered multi-step tool/tag bans (`["tag:secrets-read", "tag:outbound-http"]`)
 * - Optional step-window distance limits (`withinSteps`)
 * - Optional cross-step argument correlation (`correlatePath`)
 * - Full JSON snapshot export/import for resumable checkpoints
 */
export class TrajectoryEngine {
  private stepCounter = 0;
  private readonly partials = new Map<string, PartialSequenceState[]>();
  private readonly historyNames: string[] = [];

  public get trajectoryNames(): readonly string[] {
    return Object.freeze([...this.historyNames]);
  }

  /**
   * Checks without mutating state whether invoking `call` right now would complete
   * the forbidden trajectory of `rule`.
   */
  public wouldTrigger(
    rule: NegativeIntentNode,
    call: {
      readonly toolName: string;
      readonly toolTags: readonly string[];
      readonly args: unknown;
      readonly context?: Readonly<Record<string, unknown>>;
    },
  ): boolean {
    const seq = rule.sequence;
    if (rule.kind !== "sequence" || !seq || seq.length === 0) {
      return false;
    }

    const currentStep = this.stepCounter;
    const lastSelector = seq[seq.length - 1]!;
    if (!stepSelectorMatchesCall(lastSelector, call.toolName, call.toolTags)) {
      return false;
    }

    const corrKey = extractCorrelationKey(rule.correlatePath, call);
    if (rule.correlatePath !== undefined && corrKey === undefined) {
      return false;
    }

    if (seq.length === 1) {
      return true;
    }

    const activeStates = this.partials.get(rule.id) ?? [];
    for (const st of activeStates) {
      if (st.nextSelectorIndex !== seq.length - 1) {
        continue;
      }
      if (
        rule.withinSteps !== undefined &&
        currentStep - st.firstStepIndex > rule.withinSteps
      ) {
        continue;
      }
      if (rule.correlatePath !== undefined && st.correlatedKey !== corrKey) {
        continue;
      }
      return true;
    }

    return false;
  }

  /**
   * Advances NFA partial states after a tool call has been permitted (or overridden).
   */
  public recordPermittedCall(
    rules: readonly NegativeIntentNode[],
    call: {
      readonly toolName: string;
      readonly toolTags: readonly string[];
      readonly args: unknown;
      readonly context?: Readonly<Record<string, unknown>>;
    },
  ): void {
    const currentStep = this.stepCounter++;
    this.historyNames.push(call.toolName);

    for (const rule of rules) {
      const seq = rule.sequence;
      if (rule.kind !== "sequence" || !seq || seq.length < 2) {
        continue;
      }

      const corrKey = extractCorrelationKey(rule.correlatePath, call);
      const prevStates = this.partials.get(rule.id) ?? [];
      const nextStates: PartialSequenceState[] = [];

      for (const st of prevStates) {
        // Drop states whose window has already expired
        if (
          rule.withinSteps !== undefined &&
          currentStep - st.firstStepIndex >= rule.withinSteps
        ) {
          continue;
        }
        // Keep existing waiting state alive (subsequence semantics)
        nextStates.push(st);

        // Also advance if current call matches `seq[st.nextSelectorIndex]`
        const expectedSel = seq[st.nextSelectorIndex];
        if (
          expectedSel !== undefined &&
          st.nextSelectorIndex < seq.length - 1 &&
          stepSelectorMatchesCall(expectedSel, call.toolName, call.toolTags) &&
          (rule.correlatePath === undefined ||
            (corrKey !== undefined && st.correlatedKey === corrKey))
        ) {
          nextStates.push({
            nextSelectorIndex: st.nextSelectorIndex + 1,
            firstStepIndex: st.firstStepIndex,
            ...(st.correlatedKey !== undefined ? { correlatedKey: st.correlatedKey } : {}),
          });
        }
      }

      // Start a new NFA state if `seq[0]` matches this call
      if (
        stepSelectorMatchesCall(seq[0]!, call.toolName, call.toolTags) &&
        (rule.correlatePath === undefined || corrKey !== undefined)
      ) {
        nextStates.push({
          nextSelectorIndex: 1,
          firstStepIndex: currentStep,
          ...(corrKey !== undefined ? { correlatedKey: corrKey } : {}),
        });
      }

      // Deduplicate equivalent NFA states (keep newest `firstStepIndex` per `(nextSelectorIndex, correlatedKey)`)
      const deduped = new Map<string, PartialSequenceState>();
      for (const st of nextStates) {
        const key = `${st.nextSelectorIndex}:${st.correlatedKey ?? ""}`;
        const existing = deduped.get(key);
        if (existing === undefined || st.firstStepIndex > existing.firstStepIndex) {
          deduped.set(key, st);
        }
      }

      this.partials.set(rule.id, [...deduped.values()]);
    }
  }

  public exportState(): SerializedTrajectoryState {
    const partialsByRuleId: Record<string, ReadonlyArray<PartialSequenceState>> = {};
    for (const [ruleId, list] of this.partials) {
      if (list.length > 0) {
        partialsByRuleId[ruleId] = list.map((s) => ({ ...s }));
      }
    }
    return deepFreeze({
      stepCounter: this.stepCounter,
      partialsByRuleId,
      historyToolNames: [...this.historyNames],
    });
  }

  public importState(state: SerializedTrajectoryState): void {
    this.stepCounter = state.stepCounter;
    this.historyNames.length = 0;
    this.historyNames.push(...state.historyToolNames);
    this.partials.clear();
    for (const [ruleId, list] of Object.entries(state.partialsByRuleId)) {
      this.partials.set(
        ruleId,
        list.map((s) => ({ ...s })),
      );
    }
  }
}
