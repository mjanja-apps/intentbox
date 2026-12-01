import type { AnyIntentBox } from "../ast/types.js";
import { IntentAbortError, IntentDeadlockError } from "../ast/types.js";
import {
  wrapTools,
  type ExecutableToolObj,
  type WrapToolsOptions,
} from "../runtime/adapter.js";
import { matchesGlob } from "../runtime/evaluator.js";
import type { GateEvaluationResult, IntentGate } from "../runtime/gate.js";

export type AiSdkToolMap = Record<string, ExecutableToolObj>;

export interface AiSdkStepInput {
  readonly stepNumber?: number;
  readonly messages?: ReadonlyArray<{ readonly role?: string; readonly content?: unknown }>;
  readonly [key: string]: unknown;
}

export interface AiSdkPreparedStep<T extends AiSdkToolMap> {
  readonly activeTools: Array<Extract<keyof T, string>>;
}

export interface GuardedAiSdkToolset<T extends AiSdkToolMap> {
  /** Guarded tool definitions ready for `generateText({ tools })` or `streamText({ tools })`. */
  readonly tools: T;
  /** Underlying stateful IntentGate / IntentSession. */
  readonly gate: IntentGate;
  /**
   * Step-lifecycle hook compatible with Vercel AI SDK `prepareStep` / `experimental_prepareStep`:
   * syncs latest user message context into the gate and prunes `activeTools` dynamically
   * whenever `allowedTools` or mid-session `when()` tripwires contract the box.
   */
  readonly prepareStep: (step: AiSdkStepInput) => AiSdkPreparedStep<T>;
  /** Evaluates `kind: "semantic"` rules targeting `"final_response"` against final LLM text. */
  readonly verifyOutput: (text: string) => Promise<GateEvaluationResult>;
}

function isToolPermittedInStep(box: AnyIntentBox, toolName: string): boolean {
  const ast = box.ast;
  if (
    ast.allowedTools !== undefined &&
    !ast.allowedTools.some((pat) => matchesGlob(pat, toolName))
  ) {
    return false;
  }
  for (const neg of ast.negatives) {
    if (
      neg.kind === "action" &&
      neg.where === undefined &&
      (neg.toolTags === undefined || neg.toolTags.length === 0) &&
      (neg.toolPattern === undefined || matchesGlob(neg.toolPattern, toolName))
    ) {
      return false;
    }
  }
  return true;
}

/**
 * First-class adapter for Vercel AI SDK (`ai` v4–v7) tool maps and multi-step agent loops.
 */
export function guardAiSdkTools<T extends AiSdkToolMap>(
  box: AnyIntentBox,
  tools: T,
  options: WrapToolsOptions<T> = {},
): GuardedAiSdkToolset<T> {
  const { tools: guardedTools, gate } = wrapTools(box, tools, options);
  const allToolNames = Object.keys(tools) as Array<Extract<keyof T, string>>;

  const prepareStep = (step: AiSdkStepInput): AiSdkPreparedStep<T> => {
    if (Array.isArray(step.messages)) {
      for (let i = step.messages.length - 1; i >= 0; i--) {
        const msg = step.messages[i];
        if (msg?.role === "user" && typeof msg.content === "string") {
          gate.updateContext({ lastUserMessage: msg.content });
          break;
        }
      }
    }

    const activeTools = allToolNames.filter((name) =>
      isToolPermittedInStep(gate.currentBox, name),
    );
    return { activeTools };
  };

  const verifyOutput = async (text: string): Promise<GateEvaluationResult> => {
    const res = await gate.verifyResponse(text);
    options.onAudit?.(res.event);
    if (res.decision === "abort") {
      throw new IntentAbortError(res.conflict);
    }
    if (res.decision === "deadlock") {
      throw new IntentDeadlockError(res.conflict);
    }
    return res;
  };

  return Object.freeze({
    tools: guardedTools,
    gate,
    prepareStep,
    verifyOutput,
  });
}
