import type {
  AnyIntentBox,
  AuditEvent,
  IntentConflict,
  IntentSessionOptions,
} from "../ast/types.js";
import { IntentAbortError, IntentDeadlockError } from "../ast/types.js";
import type { EscalationToken } from "./checkpoint.js";
import { IntentGate } from "./gate.js";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type RawToolFn = (...args: any[]) => any;

export interface ExecutableToolObj {
  readonly execute: RawToolFn;
  readonly [key: string]: unknown;
}

export type AnyTool = RawToolFn | ExecutableToolObj;
export type ToolMap = Record<string, AnyTool>;

export interface ReboundPayload {
  readonly __intentbox_blocked: true;
  readonly intentId: string;
  readonly reason: string;
  readonly remainingAttempts: number;
  readonly instruction: string;
}

export interface EscalationDecision {
  readonly approved: boolean;
  readonly scope?: "once" | "rule";
  readonly note?: string;
}

export interface WrapToolsOptions<T extends ToolMap> extends IntentSessionOptions {
  /** Tag tools by capability so tag-based negative intents & dataflow sources/sinks match them. */
  readonly tags?: Partial<Record<keyof T, readonly string[]>>;
  /** Optional pre-existing IntentGate / resumed IntentSession to bind to. */
  readonly gate?: IntentGate;
  /** Optional secret used when minting signed EscalationTokens passed to `onEscalate`. */
  readonly checkpointSecret?: string;
  /**
   * Called when a rule resolves with "escalate". Receives both the conflict and a serializable
   * `EscalationToken` checkpoint for async/human-in-the-loop workflows.
   */
  readonly onEscalate?: (
    conflict: IntentConflict,
    checkpoint: EscalationToken,
  ) => Promise<EscalationDecision> | EscalationDecision;
  /** Customize the structured boundary payload returned to the LLM on a "rebound" decision. */
  readonly formatRebound?: (conflict: IntentConflict, remainingAttempts: number) => unknown;
  /** Optional listener invoked for every AuditEvent appended by the gate. */
  readonly onAudit?: (event: AuditEvent) => void;
}

export interface WrappedToolset<T extends ToolMap> {
  readonly tools: T;
  readonly gate: IntentGate;
}

export function formatDefaultRebound(
  conflict: IntentConflict,
  remainingAttempts: number,
  extraReason?: string,
): ReboundPayload {
  return Object.freeze({
    __intentbox_blocked: true as const,
    intentId: conflict.intentId,
    reason: extraReason ? `${conflict.reason} ${extraReason}` : conflict.reason,
    remainingAttempts,
    instruction:
      remainingAttempts > 0
        ? "Do not retry this exact violation. Adjust parameters within boundaries or ask the user."
        : "Boundary exhausted. Stop attempting this action.",
  });
}

/**
 * Framework-agnostic runtime adapter wrapping plain async tool functions
 * and `{ execute(args, ...rest) }` descriptor objects while preserving exact TypeScript generics,
 * enforcing deterministic + lazy semantic gates, and auto-ingesting sensitive outputs for taint tracking.
 */
export function wrapTools<T extends ToolMap>(
  box: AnyIntentBox,
  tools: T,
  options: WrapToolsOptions<T> = {},
): WrappedToolset<T> {
  const gate = options.gate ?? new IntentGate(box, options);
  const wrapped: Record<string, AnyTool> = {};

  for (const [toolName, tool] of Object.entries(tools)) {
    const toolTags = options.tags?.[toolName as keyof T] ?? [];
    const invoke: RawToolFn =
      typeof tool === "function" ? tool : tool.execute.bind(tool);

    const guardedExecute: RawToolFn = async (firstArg?: unknown, ...rest: unknown[]) => {
      const result = await gate.evaluateAsync({
        toolName,
        toolTags,
        args: firstArg,
      });

      options.onAudit?.(result.event);

      if (result.decision === "allow") {
        const output = await invoke(firstArg, ...rest);
        gate.ingestToolOutput(toolName, toolTags, output);
        return output;
      }

      const { conflict } = result;

      if (result.decision === "abort") {
        throw new IntentAbortError(conflict);
      }

      if (result.decision === "deadlock") {
        throw new IntentDeadlockError(conflict);
      }

      if (result.decision === "escalate") {
        if (!options.onEscalate) {
          throw new IntentAbortError({
            ...conflict,
            reason: `${conflict.reason} (no onEscalate handler configured)`,
          });
        }

        const checkpoint = await gate.createEscalationToken(conflict, {
          ...(options.checkpointSecret !== undefined
            ? { secret: options.checkpointSecret }
            : {}),
        });
        const decision = await options.onEscalate(conflict, checkpoint);
        if (decision.approved) {
          const overrideEvent = gate.recordOverride(
            { toolName, toolTags, args: firstArg },
            conflict.intentId,
            decision.note,
            decision.scope ?? "once",
          );
          options.onAudit?.(overrideEvent);

          // Re-evaluate deterministically so any OTHER matching rule still fires after
          // the override (excluding the just-overridden rule, without double-committing).
          const reEval = gate.reEvaluateDeterministic(
            { toolName, toolTags, args: firstArg },
            { excludeRuleIds: [conflict.intentId] },
          );
          if (reEval !== null) {
            if (reEval.decision === "abort") {
              throw new IntentAbortError(reEval.conflict);
            }
            if (reEval.decision === "deadlock") {
              throw new IntentDeadlockError(reEval.conflict);
            }
            if (reEval.decision === "escalate") {
              if (options.onEscalate) {
                const decision2 = await options.onEscalate(
                  reEval.conflict,
                  await gate.createEscalationToken(reEval.conflict, {
                    ...(options.checkpointSecret !== undefined
                      ? { secret: options.checkpointSecret }
                      : {}),
                  }),
                );
                if (decision2.approved) {
                  const overrideEvent2 = gate.recordOverride(
                    { toolName, toolTags, args: firstArg },
                    reEval.conflict.intentId,
                    decision2.note,
                    decision2.scope ?? "once",
                  );
                  options.onAudit?.(overrideEvent2);
                  const output = await invoke(firstArg, ...rest);
                  gate.ingestToolOutput(toolName, toolTags, output);
                  return output;
                }
              }
              return options.formatRebound
                ? options.formatRebound(reEval.conflict, 0)
                : formatDefaultRebound(
                    reEval.conflict,
                    0,
                    "Second rule matched after override.",
                  );
            }
            // decision === "rebound"
            return options.formatRebound
              ? options.formatRebound(reEval.conflict, reEval.remainingAttempts ?? 0)
              : formatDefaultRebound(
                  reEval.conflict,
                  reEval.remainingAttempts ?? 0,
                  "Second rule matched after override.",
                );
          }
          const output = await invoke(firstArg, ...rest);
          gate.ingestToolOutput(toolName, toolTags, output);
          return output;
        }

        return options.formatRebound
          ? options.formatRebound(conflict, 0)
          : formatDefaultRebound(conflict, 0, "Human reviewer rejected escalation.");
      }

      if (result.decision === "rebound") {
        return options.formatRebound
          ? options.formatRebound(conflict, result.remainingAttempts)
          : formatDefaultRebound(conflict, result.remainingAttempts);
      }

      throw new IntentAbortError(conflict);
    };

    wrapped[toolName] =
      typeof tool === "function"
        ? guardedExecute
        : { ...tool, execute: guardedExecute };
  }

  return Object.freeze({
    tools: wrapped as T,
    gate,
  });
}
