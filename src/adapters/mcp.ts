import type {
  AnyIntentBox,
  AuditEvent,
  IntentConflict,
  IntentSessionOptions,
} from "../ast/types.js";
import { IntentAbortError, IntentDeadlockError } from "../ast/types.js";
import { formatDefaultRebound, type EscalationDecision } from "../runtime/adapter.js";
import type { EscalationToken } from "../runtime/checkpoint.js";
import { matchesGlob } from "../runtime/evaluator.js";
import { IntentGate } from "../runtime/gate.js";

export interface McpToolCallParams {
  readonly name: string;
  readonly arguments?: Record<string, unknown>;
  readonly [key: string]: unknown;
}

export interface McpToolCallResult {
  readonly content: ReadonlyArray<{ readonly type: string; readonly text?: string; readonly [key: string]: unknown }>;
  readonly isError?: boolean;
  readonly [key: string]: unknown;
}

export interface McpListToolsResult {
  readonly tools: ReadonlyArray<{ readonly name: string; readonly [key: string]: unknown }>;
  readonly [key: string]: unknown;
}

export interface McpClientLike {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  callTool(params: McpToolCallParams, ...rest: any[]): Promise<any>;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  listTools?(params?: any, ...rest: any[]): Promise<McpListToolsResult>;
}

export interface McpProxyOptions extends IntentSessionOptions {
  /** Map MCP tool names to capability tags (e.g. `{ read_secret: ["secrets"] }`). */
  readonly tags?: Readonly<Record<string, readonly string[]>>;
  /** Hide unconditionally forbidden or non-allowlisted tools from `client.listTools()`. Defaults to true. */
  readonly filterListTools?: boolean;
  /** Optional pre-existing IntentGate to share across multiple MCP clients/toolsets. */
  readonly gate?: IntentGate;
  readonly checkpointSecret?: string;
  readonly onEscalate?: (
    conflict: IntentConflict,
    checkpoint: EscalationToken,
  ) => Promise<EscalationDecision> | EscalationDecision;
  readonly onAudit?: (event: AuditEvent) => void;
}

function isToolDiscoverable(box: AnyIntentBox, toolName: string): boolean {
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

function reboundToMcpResult(conflict: IntentConflict, remainingAttempts: number, extra?: string): McpToolCallResult {
  const payload = formatDefaultRebound(conflict, remainingAttempts, extra);
  return {
    isError: true,
    content: [
      {
        type: "text",
        text: JSON.stringify(payload),
      },
    ],
  };
}

/**
 * Wraps any MCP client (`@modelcontextprotocol/client` v2 or `@modelcontextprotocol/sdk` v1.x)
 * with an IntentBox proxy that intercepts `callTool()` and optionally filters `listTools()`.
 */
export function wrapMcpClient<C extends McpClientLike>(
  box: AnyIntentBox,
  client: C,
  options: McpProxyOptions = {},
): { readonly client: C; readonly gate: IntentGate } {
  const gate = options.gate ?? new IntentGate(box, options);
  const filterTools = options.filterListTools ?? true;

  const proxy = new Proxy(client, {
    get(target, prop, receiver) {
      if (prop === "callTool") {
        return async (params: McpToolCallParams, ...rest: unknown[]) => {
          const toolName = params.name;
          const toolTags = options.tags?.[toolName] ?? [];
          const args = params.arguments ?? {};

          const evalRes = await gate.evaluateAsync({
            toolName,
            toolTags,
            args,
          });
          options.onAudit?.(evalRes.event);

          if (evalRes.decision === "allow") {
            const output = await target.callTool(params, ...rest);
            gate.ingestToolOutput(toolName, toolTags, output);
            return output;
          }

          const { conflict } = evalRes;
          if (evalRes.decision === "abort") {
            throw new IntentAbortError(conflict);
          }
          if (evalRes.decision === "deadlock") {
            throw new IntentDeadlockError(conflict);
          }
          if (evalRes.decision === "escalate") {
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
              const overrideEv = gate.recordOverride(
                { toolName, toolTags, args },
                conflict.intentId,
                decision.note,
                decision.scope ?? "once",
              );
              options.onAudit?.(overrideEv);

              // Re-evaluate deterministically so any OTHER matching rule still fires
              // after the override (without double-committing call-count/audit state).
              const reEval = gate.reEvaluateDeterministic(
                { toolName, toolTags, args },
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
                  return reboundToMcpResult(
                    reEval.conflict,
                    0,
                    "Second rule matched after override.",
                  );
                }
                // decision === "rebound"
                return reboundToMcpResult(
                  reEval.conflict,
                  reEval.remainingAttempts ?? 0,
                  "Second rule matched after override.",
                );
              }
              const output = await target.callTool(params, ...rest);
              gate.ingestToolOutput(toolName, toolTags, output);
              return output;
            }
            return reboundToMcpResult(conflict, 0, "Human reviewer rejected escalation.");
          }

          return reboundToMcpResult(conflict, evalRes.remainingAttempts);
        };
      }

      if (prop === "listTools" && filterTools && typeof target.listTools === "function") {
        return async (...listArgs: unknown[]) => {
          const res = await target.listTools!(...listArgs);
          return {
            ...res,
            tools: res.tools.filter((t) => isToolDiscoverable(gate.currentBox, t.name)),
          };
        };
      }

      const val = Reflect.get(target, prop, receiver);
      return typeof val === "function" ? val.bind(target) : val;
    },
  });

  return Object.freeze({ client: proxy, gate });
}

export interface McpCallRequestFrame {
  readonly params: McpToolCallParams;
  readonly [key: string]: unknown;
}

/**
 * Server-side MCP `tools/call` handler interceptor compatible with `@modelcontextprotocol/server` v2
 * and `@modelcontextprotocol/sdk` v1 `server.setRequestHandler(CallToolRequestSchema, ...)`.
 */
export function wrapMcpToolHandler<
  Req extends McpCallRequestFrame,
  Extra = unknown,
  Res extends McpToolCallResult = McpToolCallResult,
>(
  box: AnyIntentBox,
  handler: (request: Req, extra: Extra) => Promise<Res> | Res,
  options: McpProxyOptions = {},
): {
  readonly handler: (request: Req, extra: Extra) => Promise<Res | McpToolCallResult>;
  readonly gate: IntentGate;
} {
  const gate = options.gate ?? new IntentGate(box, options);

  const guardedHandler = async (
    request: Req,
    extra: Extra,
  ): Promise<Res | McpToolCallResult> => {
    const toolName = request.params.name;
    const toolTags = options.tags?.[toolName] ?? [];
    const args = request.params.arguments ?? {};

    const evalRes = await gate.evaluateAsync({
      toolName,
      toolTags,
      args,
    });
    options.onAudit?.(evalRes.event);

    if (evalRes.decision === "allow") {
      const output = await handler(request, extra);
      gate.ingestToolOutput(toolName, toolTags, output);
      return output;
    }

    const { conflict } = evalRes;
    if (evalRes.decision === "abort") {
      throw new IntentAbortError(conflict);
    }
    if (evalRes.decision === "deadlock") {
      throw new IntentDeadlockError(conflict);
    }
    if (evalRes.decision === "escalate") {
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
        const overrideEv = gate.recordOverride(
          { toolName, toolTags, args },
          conflict.intentId,
          decision.note,
          decision.scope ?? "once",
        );
        options.onAudit?.(overrideEv);

        // Re-evaluate deterministically so any OTHER matching rule still fires
        // after the override (without double-committing call-count/audit state).
        const reEval = gate.reEvaluateDeterministic({ toolName, toolTags, args });
        if (reEval !== null) {
          if (reEval.decision === "abort") {
            throw new IntentAbortError(reEval.conflict);
          }
          if (reEval.decision === "deadlock") {
            throw new IntentDeadlockError(reEval.conflict);
          }
          if (reEval.decision === "escalate") {
            return reboundToMcpResult(
              reEval.conflict,
              0,
              "Second rule matched after override.",
            );
          }
          // decision === "rebound"
          return reboundToMcpResult(
            reEval.conflict,
            reEval.remainingAttempts ?? 0,
            "Second rule matched after override.",
          );
        }
        const output = await handler(request, extra);
        gate.ingestToolOutput(toolName, toolTags, output);
        return output;
      }
      return reboundToMcpResult(conflict, 0, "Human reviewer rejected escalation.");
    }

    return reboundToMcpResult(conflict, evalRes.remainingAttempts);
  };

  return Object.freeze({ handler: guardedHandler, gate });
}
