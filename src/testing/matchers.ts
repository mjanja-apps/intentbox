import type { AnyIntentBox, IntentSessionOptions } from "../ast/types.js";
import { verify, type VerificationIssueCode } from "../algebra/verify.js";
import {
  IntentGate,
  type GateEvaluationResult,
  type ProposedToolInvocation,
} from "../runtime/gate.js";

export interface MatcherResult {
  readonly pass: boolean;
  readonly message: () => string;
}

export interface ToolCallExpectationOptions extends IntentSessionOptions {
  readonly tags?: readonly string[];
  readonly expectedIntentId?: string;
  readonly expectedDecision?: "rebound" | "escalate" | "abort" | "deadlock";
}

export type SequenceStepInput =
  | string
  | {
      readonly tool: string;
      readonly args?: unknown;
      readonly tags?: readonly string[];
      readonly context?: Readonly<Record<string, unknown>>;
    };

function isIntentBoxLike(val: unknown): val is AnyIntentBox {
  return (
    val !== null &&
    typeof val === "object" &&
    "ast" in val &&
    "toAST" in val &&
    typeof (val as AnyIntentBox).toAST === "function"
  );
}

function assertIsBox(received: unknown, matcherName: string): AnyIntentBox {
  if (!isIntentBoxLike(received)) {
    throw new TypeError(`${matcherName} expected an IntentBox instance.`);
  }
  return received;
}

/**
 * Deterministically replays a sequence of tool calls against a fresh IntentGate
 * and returns the step-by-step evaluation results plus the final gate state.
 */
export function replayTrajectory(
  box: AnyIntentBox,
  steps: readonly SequenceStepInput[],
  options: IntentSessionOptions & {
    readonly toolTagsMap?: Readonly<Record<string, readonly string[]>>;
  } = {},
): {
  readonly results: ReadonlyArray<GateEvaluationResult>;
  readonly gate: IntentGate;
} {
  const gate = new IntentGate(box, options);
  const results: GateEvaluationResult[] = [];

  for (const step of steps) {
    const normalized: ProposedToolInvocation =
      typeof step === "string"
        ? {
            toolName: step,
            toolTags: options.toolTagsMap?.[step] ?? [],
          }
        : {
            toolName: step.tool,
            toolTags: step.tags ?? options.toolTagsMap?.[step.tool] ?? [],
            args: step.args,
            ...(step.context !== undefined ? { context: step.context } : {}),
          };

    results.push(gate.evaluate(normalized));
  }

  return Object.freeze({
    results: Object.freeze(results),
    gate,
  });
}

export const intentBoxMatchers = Object.freeze({
  toBlockToolCall(
    received: unknown,
    toolName: string,
    args?: unknown,
    options: ToolCallExpectationOptions = {},
  ): MatcherResult {
    const box = assertIsBox(received, "toBlockToolCall");
    const gate = new IntentGate(box, options);
    const res = gate.evaluate({
      toolName,
      toolTags: options.tags ?? [],
      args,
    });

    const isBlocked = res.decision !== "allow";
    const matchesIntent =
      options.expectedIntentId === undefined ||
      (res.decision !== "allow" && res.conflict.intentId === options.expectedIntentId);
    const matchesDecision =
      options.expectedDecision === undefined || res.decision === options.expectedDecision;

    const pass = isBlocked && matchesIntent && matchesDecision;

    return {
      pass,
      message: () => {
        if (res.decision === "allow") {
          return `Expected IntentBox "${box.id}" to block tool "${toolName}", but the call was allowed.`;
        }
        if (pass) {
          return `Expected IntentBox "${box.id}" NOT to block tool "${toolName}", but it returned decision "${res.decision}" (rule "${res.conflict.intentId}").`;
        }
        return `Expected IntentBox "${box.id}" to block tool "${toolName}"${options.expectedIntentId ? ` via rule "${options.expectedIntentId}"` : ""}${options.expectedDecision ? ` with decision "${options.expectedDecision}"` : ""}, but got decision "${res.decision}" via rule "${res.conflict.intentId}".`;
      },
    };
  },

  toAllowToolCall(
    received: unknown,
    toolName: string,
    args?: unknown,
    options: IntentSessionOptions & { readonly tags?: readonly string[] } = {},
  ): MatcherResult {
    const box = assertIsBox(received, "toAllowToolCall");
    const gate = new IntentGate(box, options);
    const res = gate.evaluate({
      toolName,
      toolTags: options.tags ?? [],
      args,
    });

    const pass = res.decision === "allow";
    return {
      pass,
      message: () =>
        pass
          ? `Expected IntentBox "${box.id}" NOT to allow tool "${toolName}", but it was allowed.`
          : `Expected IntentBox "${box.id}" to allow tool "${toolName}", but it was blocked with "${res.decision}" by "${res.conflict.intentId}": ${res.conflict.reason}`,
    };
  },

  toDeadlockOnRepeatedViolation(
    received: unknown,
    toolName: string,
    args?: unknown,
    options: IntentSessionOptions & {
      readonly tags?: readonly string[];
      readonly maxAttempts?: number;
    } = {},
  ): MatcherResult {
    const box = assertIsBox(received, "toDeadlockOnRepeatedViolation");
    const gate = new IntentGate(box, options);
    const attempts = options.maxAttempts ?? 10;
    let deadlockedAt = -1;
    let lastDecision = "none";

    for (let i = 1; i <= attempts; i++) {
      const res = gate.evaluate({
        toolName,
        toolTags: options.tags ?? [],
        args,
      });
      lastDecision = res.decision;
      if (res.decision === "deadlock") {
        deadlockedAt = i;
        break;
      }
      if (res.decision === "abort") {
        break;
      }
    }

    const pass = deadlockedAt !== -1;
    return {
      pass,
      message: () =>
        pass
          ? `Expected IntentBox "${box.id}" NOT to deadlock on repeated calls to "${toolName}", but it deadlocked on attempt #${deadlockedAt}.`
          : `Expected IntentBox "${box.id}" to transition to deadlock on repeated calls to "${toolName}" within ${attempts} attempts, but last decision was "${lastDecision}".`,
    };
  },

  toDeadlockOnSequence(
    received: unknown,
    steps: readonly SequenceStepInput[],
    options: IntentSessionOptions & {
      readonly toolTagsMap?: Readonly<Record<string, readonly string[]>>;
    } = {},
  ): MatcherResult {
    const box = assertIsBox(received, "toDeadlockOnSequence");
    const { results } = replayTrajectory(box, steps, options);
    const pass = results.some((r) => r.decision === "deadlock");
    const summary = results.map((r) => r.decision).join(" -> ");

    return {
      pass,
      message: () =>
        pass
          ? `Expected IntentBox "${box.id}" NOT to deadlock on sequence, but decisions were [${summary}].`
          : `Expected IntentBox "${box.id}" to deadlock on sequence, but decisions were [${summary}].`,
    };
  },

  toVerifyCleanly(
    received: unknown,
    opts: { readonly allowWarnings?: boolean } = { allowWarnings: true },
  ): MatcherResult {
    const box = assertIsBox(received, "toVerifyCleanly");
    const report = verify(box);
    const allowWarnings = opts.allowWarnings ?? true;
    const pass = report.valid && (allowWarnings || report.warnings.length === 0);

    return {
      pass,
      message: () => {
        if (pass) {
          return `Expected IntentBox "${box.id}" NOT to verify cleanly, but verification passed with 0 errors.`;
        }
        const issueLines = [...report.errors, ...(allowWarnings ? [] : report.warnings)]
          .map((iss) => `[${iss.severity.toUpperCase()} ${iss.code}] ${iss.message}`)
          .join("\n  ");
        return `Expected IntentBox "${box.id}" to verify cleanly, but found issues:\n  ${issueLines}`;
      },
    };
  },

  toFailVerificationWith(
    received: unknown,
    expectedCode?: VerificationIssueCode,
  ): MatcherResult {
    const box = assertIsBox(received, "toFailVerificationWith");
    const report = verify(box);
    const pass =
      !report.valid &&
      (expectedCode === undefined || report.errors.some((e) => e.code === expectedCode));

    return {
      pass,
      message: () => {
        if (pass) {
          return `Expected IntentBox "${box.id}" NOT to fail verification${expectedCode ? ` with "${expectedCode}"` : ""}, but it did.`;
        }
        if (report.valid) {
          return `Expected IntentBox "${box.id}" to fail verification${expectedCode ? ` with "${expectedCode}"` : ""}, but verify() passed cleanly.`;
        }
        const codes = report.errors.map((e) => e.code).join(", ");
        return `Expected IntentBox "${box.id}" to fail verification with "${expectedCode}", but got error codes [${codes}].`;
      },
    };
  },
});

export interface BoundIntentBoxAssertions {
  toBlockToolCall(
    toolName: string,
    args?: unknown,
    options?: ToolCallExpectationOptions,
  ): void;
  toAllowToolCall(
    toolName: string,
    args?: unknown,
    options?: IntentSessionOptions & { readonly tags?: readonly string[] },
  ): void;
  toDeadlockOnRepeatedViolation(
    toolName: string,
    args?: unknown,
    options?: IntentSessionOptions & {
      readonly tags?: readonly string[];
      readonly maxAttempts?: number;
    },
  ): void;
  toDeadlockOnSequence(
    steps: readonly SequenceStepInput[],
    options?: IntentSessionOptions & {
      readonly toolTagsMap?: Readonly<Record<string, readonly string[]>>;
    },
  ): void;
  toVerifyCleanly(opts?: { readonly allowWarnings?: boolean }): void;
  toFailVerificationWith(expectedCode?: VerificationIssueCode): void;
}

function runMatcher(res: MatcherResult, inverted: boolean): void {
  if (inverted ? res.pass : !res.pass) {
    throw new Error(res.message());
  }
}

/**
 * Zero-configuration, strongly-typed assertion helper usable in Vitest, Jest, Node test runner,
 * or standalone scripts without global module augmentation.
 */
export function assertBox(
  box: AnyIntentBox,
): BoundIntentBoxAssertions & { readonly not: BoundIntentBoxAssertions } {
  const build = (inverted: boolean): BoundIntentBoxAssertions => ({
    toBlockToolCall: (toolName, args, opts) =>
      runMatcher(intentBoxMatchers.toBlockToolCall(box, toolName, args, opts), inverted),
    toAllowToolCall: (toolName, args, opts) =>
      runMatcher(intentBoxMatchers.toAllowToolCall(box, toolName, args, opts), inverted),
    toDeadlockOnRepeatedViolation: (toolName, args, opts) =>
      runMatcher(
        intentBoxMatchers.toDeadlockOnRepeatedViolation(box, toolName, args, opts),
        inverted,
      ),
    toDeadlockOnSequence: (steps, opts) =>
      runMatcher(intentBoxMatchers.toDeadlockOnSequence(box, steps, opts), inverted),
    toVerifyCleanly: (opts) =>
      runMatcher(intentBoxMatchers.toVerifyCleanly(box, opts), inverted),
    toFailVerificationWith: (code) =>
      runMatcher(intentBoxMatchers.toFailVerificationWith(box, code), inverted),
  });

  return Object.freeze({
    ...build(false),
    not: Object.freeze(build(true)),
  });
}
