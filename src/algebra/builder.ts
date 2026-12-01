import type {
  AnyIntentBox,
  BlockedWindow,
  DataFlowRuleInput,
  IntentBox,
  IntentBoxAST,
  IntentCaps,
  NarrowedIntentBox,
  NegativeIntentKind,
  NegativeIntentNode,
  NegativeRuleInput,
  OpaquePredicateFn,
  PositiveIntentNode,
  PositiveIntentOptions,
  PredicateAST,
  PreferenceNode,
  Resolution,
  SequenceRuleOptions,
  TripwireNode,
} from "../ast/types.js";
import { deepFreeze, hashValue, normalizeAST } from "../ast/canonical.js";
import { matchesGlob, validateDotPath } from "../runtime/evaluator.js";
import { extractOpaquePredicates } from "./predicate.js";

function isLiteralPattern(pattern: string): boolean {
  return !pattern.includes("*") && !pattern.includes("?");
}

function isSimplePrefixGlob(pattern: string): string | null {
  if (
    pattern.endsWith("*") &&
    !pattern.slice(0, -1).includes("*") &&
    !pattern.includes("?")
  ) {
    return pattern.slice(0, -1);
  }
  return null;
}

/**
 * Commutative & associative intersection of tool allowlists (supporting literal names and globs).
 */
export function intersectAllowlists(
  a: readonly string[] | undefined,
  b: readonly string[] | undefined,
): readonly string[] | undefined {
  if (a === undefined && b === undefined) {
    return undefined;
  }
  if (a === undefined) {
    return [...new Set(b)].sort();
  }
  if (b === undefined) {
    return [...new Set(a)].sort();
  }

  const result = new Set<string>();
  for (const pa of a) {
    for (const pb of b) {
      if (pa === pb) {
        result.add(pa);
        continue;
      }
      if (isLiteralPattern(pa) && matchesGlob(pb, pa)) {
        result.add(pa);
        continue;
      }
      if (isLiteralPattern(pb) && matchesGlob(pa, pb)) {
        result.add(pb);
        continue;
      }
      const prefA = isSimplePrefixGlob(pa);
      const prefB = isSimplePrefixGlob(pb);
      if (prefA !== null && pb.startsWith(prefA)) {
        result.add(pb);
      } else if (prefB !== null && pa.startsWith(prefB)) {
        result.add(pa);
      }
    }
  }
  return [...result].sort();
}

/**
 * Monotonic, commutative, and associative cap merge: numeric limits take Math.min;
 * blocked time windows union cleanly.
 */
export function mergeCaps(a: IntentCaps, b: IntentCaps): IntentCaps {
  const minDefined = (x: number | undefined, y: number | undefined): number | undefined => {
    if (x === undefined) return y;
    if (y === undefined) return x;
    return Math.min(x, y);
  };

  const maxToolCalls = minDefined(a.maxToolCalls, b.maxToolCalls);
  const maxCostUsd = minDefined(a.maxCostUsd, b.maxCostUsd);
  const ttlMs = minDefined(a.ttlMs, b.ttlMs);

  let blockedWindows: BlockedWindow[] | undefined;
  if (a.blockedWindows !== undefined || b.blockedWindows !== undefined) {
    const map = new Map<string, BlockedWindow>();
    for (const w of [...(a.blockedWindows ?? []), ...(b.blockedWindows ?? [])]) {
      map.set(hashValue(w), w);
    }
    blockedWindows = [...map.entries()]
      .sort(([ha], [hb]) => (ha < hb ? -1 : ha > hb ? 1 : 0))
      .map(([, w]) => w);
  }

  return deepFreeze({
    ...(maxToolCalls !== undefined ? { maxToolCalls } : {}),
    ...(maxCostUsd !== undefined ? { maxCostUsd } : {}),
    ...(ttlMs !== undefined ? { ttlMs } : {}),
    ...(blockedWindows !== undefined ? { blockedWindows } : {}),
  });
}

function inferNegativeKind(rule: NegativeRuleInput): NegativeIntentKind {
  if (rule.kind !== undefined) {
    return rule.kind;
  }
  if (rule.sequence !== undefined) {
    return "sequence";
  }
  if (rule.sourceTag !== undefined || rule.sinkTag !== undefined) {
    return "dataflow";
  }
  if (
    rule.statement !== undefined &&
    rule.tool === undefined &&
    rule.toolPattern === undefined &&
    rule.toolTags === undefined &&
    rule.where === undefined
  ) {
    return "semantic";
  }
  return "action";
}

function buildNegativeNode(
  id: string,
  rule: NegativeRuleInput,
  opaqueOut: Map<string, OpaquePredicateFn>,
): NegativeIntentNode {
  if (typeof id !== "string" || id.trim().length === 0) {
    throw new TypeError("Negative intent id must be a non-empty string.");
  }
  if (rule.tool !== undefined && rule.toolPattern !== undefined && rule.tool !== rule.toolPattern) {
    throw new TypeError(
      `Negative intent "${id}" specifies both 'tool' ("${rule.tool}") and 'toolPattern' ("${rule.toolPattern}") with different values.`,
    );
  }
  if (rule.correlatePath !== undefined) {
    validateDotPath(rule.correlatePath);
  }

  const toolPattern = rule.toolPattern ?? rule.tool;
  const kind = inferNegativeKind(rule);
  const resolution: Resolution = rule.resolution ?? "abort";
  const where =
    rule.where !== undefined ? extractOpaquePredicates(rule.where, opaqueOut) : undefined;
  const maxRebounds =
    rule.maxRebounds !== undefined
      ? rule.maxRebounds
      : resolution === "rebound"
        ? 2
        : undefined;

  return deepFreeze({
    id,
    kind,
    ...(rule.reason !== undefined ? { reason: rule.reason } : {}),
    ...(toolPattern !== undefined ? { toolPattern } : {}),
    ...(rule.toolTags !== undefined ? { toolTags: [...rule.toolTags] } : {}),
    ...(where !== undefined ? { where } : {}),
    ...(rule.sequence !== undefined ? { sequence: [...rule.sequence] } : {}),
    ...(rule.withinSteps !== undefined ? { withinSteps: rule.withinSteps } : {}),
    ...(rule.correlatePath !== undefined ? { correlatePath: rule.correlatePath } : {}),
    ...(rule.sourceTag !== undefined ? { sourceTag: rule.sourceTag } : {}),
    ...(rule.sinkTag !== undefined ? { sinkTag: rule.sinkTag } : {}),
    ...(rule.dataflowMode !== undefined ? { dataflowMode: rule.dataflowMode } : {}),
    ...(rule.statement !== undefined ? { statement: rule.statement } : {}),
    ...(rule.appliesTo !== undefined ? { appliesTo: [...rule.appliesTo] } : {}),
    resolution,
    ...(maxRebounds !== undefined ? { maxRebounds } : {}),
  });
}

function cloneOpaqueMap(
  source: ReadonlyMap<string, OpaquePredicateFn>,
): Map<string, OpaquePredicateFn> {
  return new Map(source);
}

function freezeOpaqueMap(
  map: Map<string, OpaquePredicateFn>,
): ReadonlyMap<string, OpaquePredicateFn> {
  return Object.freeze({
    get: (key: string) => map.get(key),
    has: (key: string) => map.has(key),
    get size() {
      return map.size;
    },
    entries: () => map.entries(),
    keys: () => map.keys(),
    values: () => map.values(),
    forEach: (
      cb: (
        value: OpaquePredicateFn,
        key: string,
        m: ReadonlyMap<string, OpaquePredicateFn>,
      ) => void,
      thisArg?: unknown,
    ) => {
      map.forEach((v, k) => cb.call(thisArg, v, k, map));
    },
    [Symbol.iterator]: () => map[Symbol.iterator](),
  });
}

function instantiateNarrowedBox(
  rawAst: IntentBoxAST,
  opaqueMap: Map<string, OpaquePredicateFn>,
): NarrowedIntentBox {
  const ast = normalizeAST(rawAst);
  const frozenOpaque = freezeOpaqueMap(new Map(opaqueMap));

  const box: NarrowedIntentBox = {
    id: ast.id,
    ast,
    opaquePredicates: frozenOpaque,

    allowTools(tools: readonly string[]): NarrowedIntentBox {
      const nextAllowed = intersectAllowlists(ast.allowedTools, tools);
      return instantiateNarrowedBox(
        {
          ...ast,
          ...(nextAllowed !== undefined ? { allowedTools: nextAllowed } : {}),
        },
        cloneOpaqueMap(opaqueMap),
      );
    },

    forbid(id: string, rule: NegativeRuleInput): NarrowedIntentBox {
      const nextOpaque = cloneOpaqueMap(opaqueMap);
      const node = buildNegativeNode(id, rule, nextOpaque);
      return instantiateNarrowedBox(
        {
          ...ast,
          negatives: [...ast.negatives, node],
        },
        nextOpaque,
      );
    },

    forbidTools(
      tools: readonly string[],
      opts?: { readonly id?: string; readonly resolution?: Resolution; readonly reason?: string },
    ): NarrowedIntentBox {
      const baseId = opts?.id ?? `forbid-tools-${tools.join(",")}`;
      let current: NarrowedIntentBox = box;
      for (const tool of tools) {
        const ruleId = tools.length === 1 ? baseId : `${baseId}:${tool}`;
        current = current.forbid(ruleId, {
          toolPattern: tool,
          ...(opts?.resolution !== undefined ? { resolution: opts.resolution } : {}),
          ...(opts?.reason !== undefined ? { reason: opts.reason } : {}),
        });
      }
      return current;
    },

    forbidSequence(
      id: string,
      sequence: readonly string[],
      opts?: SequenceRuleOptions,
    ): NarrowedIntentBox {
      return box.forbid(id, {
        kind: "sequence",
        sequence,
        ...(opts?.withinSteps !== undefined ? { withinSteps: opts.withinSteps } : {}),
        ...(opts?.correlatePath !== undefined ? { correlatePath: opts.correlatePath } : {}),
        ...(opts?.where !== undefined ? { where: opts.where } : {}),
        ...(opts?.resolution !== undefined ? { resolution: opts.resolution } : {}),
        ...(opts?.maxRebounds !== undefined ? { maxRebounds: opts.maxRebounds } : {}),
        ...(opts?.reason !== undefined ? { reason: opts.reason } : {}),
      });
    },

    forbidDataFlow(id: string, rule: DataFlowRuleInput): NarrowedIntentBox {
      if (typeof rule.sourceTag !== "string" || rule.sourceTag.trim().length === 0) {
        throw new TypeError(`forbidDataFlow("${id}") requires a non-empty sourceTag.`);
      }
      if (rule.sinkTag === undefined && rule.tool === undefined) {
        throw new TypeError(
          `forbidDataFlow("${id}") requires at least one of 'sinkTag' or 'tool'.`,
        );
      }
      return box.forbid(id, {
        kind: "dataflow",
        sourceTag: rule.sourceTag,
        ...(rule.sinkTag !== undefined ? { sinkTag: rule.sinkTag } : {}),
        ...(rule.tool !== undefined ? { toolPattern: rule.tool } : {}),
        ...(rule.mode !== undefined ? { dataflowMode: rule.mode } : {}),
        ...(rule.where !== undefined ? { where: rule.where } : {}),
        ...(rule.resolution !== undefined ? { resolution: rule.resolution } : {}),
        ...(rule.maxRebounds !== undefined ? { maxRebounds: rule.maxRebounds } : {}),
        ...(rule.reason !== undefined ? { reason: rule.reason } : {}),
      });
    },

    when(
      id: string,
      predicate: PredicateAST,
      narrowFn: (b: NarrowedIntentBox) => NarrowedIntentBox,
    ): NarrowedIntentBox {
      if (typeof id !== "string" || id.trim().length === 0) {
        throw new TypeError("Tripwire id must be a non-empty string.");
      }
      const nextOpaque = cloneOpaqueMap(opaqueMap);
      const cleanWhen = extractOpaquePredicates(predicate, nextOpaque);

      const emptyDelta = instantiateNarrowedBox(
        {
          version: "0.1",
          id: `${ast.id}:tripwire:${id}`,
          parentIds: [],
          positives: [],
          negatives: [],
          tripwires: [],
          caps: {},
          preferences: [],
        },
        nextOpaque,
      );
      const narrowed = narrowFn(emptyDelta);
      for (const [k, fn] of narrowed.opaquePredicates) {
        const existing = nextOpaque.get(k);
        if (existing !== undefined && existing !== fn) {
          throw new Error(`Conflicting opaque predicate "${k}" inside tripwire "${id}".`);
        }
        nextOpaque.set(k, fn);
      }

      const narrowSpec: Partial<IntentBoxAST> = {
        ...(narrowed.ast.allowedTools !== undefined
          ? { allowedTools: narrowed.ast.allowedTools }
          : {}),
        ...(narrowed.ast.negatives.length > 0 ? { negatives: narrowed.ast.negatives } : {}),
        ...(Object.keys(narrowed.ast.caps).length > 0 ? { caps: narrowed.ast.caps } : {}),
      };

      const tripwire: TripwireNode = deepFreeze({
        id,
        when: cleanWhen,
        narrow: narrowSpec,
      });

      return instantiateNarrowedBox(
        {
          ...ast,
          tripwires: [...ast.tripwires, tripwire],
        },
        nextOpaque,
      );
    },

    cap(caps: IntentCaps): NarrowedIntentBox {
      return instantiateNarrowedBox(
        {
          ...ast,
          caps: mergeCaps(ast.caps, caps),
        },
        cloneOpaqueMap(opaqueMap),
      );
    },

    ttl(ttlMs: number): NarrowedIntentBox {
      return box.cap({ ttlMs });
    },

    window(range: string, timezone = "UTC"): NarrowedIntentBox {
      return box.cap({ blockedWindows: [{ range, timezone }] });
    },

    prefer(
      id: string,
      statement: string,
      opts?: { readonly weight?: number },
    ): NarrowedIntentBox {
      const pref: PreferenceNode = deepFreeze({
        id,
        kind: "prefer",
        statement,
        weight: opts?.weight ?? 1,
      });
      return instantiateNarrowedBox(
        {
          ...ast,
          preferences: [...ast.preferences, pref],
        },
        cloneOpaqueMap(opaqueMap),
      );
    },

    avoid(
      id: string,
      statement: string,
      opts?: { readonly weight?: number },
    ): NarrowedIntentBox {
      const pref: PreferenceNode = deepFreeze({
        id,
        kind: "avoid",
        statement,
        weight: opts?.weight ?? 1,
      });
      return instantiateNarrowedBox(
        {
          ...ast,
          preferences: [...ast.preferences, pref],
        },
        cloneOpaqueMap(opaqueMap),
      );
    },

    fork(childId: string): NarrowedIntentBox {
      if (typeof childId !== "string" || childId.trim().length === 0) {
        throw new TypeError("fork(childId) requires a non-empty childId string.");
      }
      return instantiateNarrowedBox(
        {
          ...ast,
          id: childId,
          parentIds: [...new Set([...ast.parentIds, ast.id])].sort(),
        },
        cloneOpaqueMap(opaqueMap),
      );
    },

    toAST(): IntentBoxAST {
      return ast;
    },
  };

  return Object.freeze(box);
}

export function instantiateIntentBox(
  rawAst: IntentBoxAST,
  opaqueMap: Map<string, OpaquePredicateFn>,
): IntentBox {
  const narrowed = instantiateNarrowedBox(rawAst, opaqueMap);
  const { ast } = narrowed;

  const box: IntentBox = {
    id: ast.id,
    ast,
    opaquePredicates: narrowed.opaquePredicates,

    positive(goal: string, opts?: PositiveIntentOptions): IntentBox {
      if (typeof goal !== "string" || goal.trim().length === 0) {
        throw new TypeError("Positive intent goal must be a non-empty string.");
      }
      const nextOpaque = cloneOpaqueMap(opaqueMap);

      let cleanReqWhere: Record<string, PredicateAST> | undefined;
      const impliedTools = new Set<string>(opts?.requiredTools ?? []);
      if (opts?.requiredWhere !== undefined) {
        cleanReqWhere = {};
        for (const [toolKey, pred] of Object.entries(opts.requiredWhere)) {
          impliedTools.add(toolKey);
          cleanReqWhere[toolKey] = extractOpaquePredicates(pred, nextOpaque);
        }
      }

      const reqToolsArray = impliedTools.size > 0 ? [...impliedTools].sort() : undefined;
      const pos: PositiveIntentNode = deepFreeze({
        id: opts?.id ?? `pos-${ast.positives.length + 1}`,
        goal,
        ...(reqToolsArray !== undefined ? { requiredTools: reqToolsArray } : {}),
        ...(cleanReqWhere !== undefined ? { requiredWhere: cleanReqWhere } : {}),
      });
      return instantiateIntentBox(
        {
          ...ast,
          positives: [...ast.positives, pos],
        },
        nextOpaque,
      );
    },

    requireTool(...tools: string[]): IntentBox {
      if (tools.length === 0) {
        return box;
      }
      const pos: PositiveIntentNode = deepFreeze({
        id: `req-${tools.slice().sort().join(",")}`,
        goal: `Require tools: ${tools.join(", ")}`,
        requiredTools: [...new Set(tools)].sort(),
      });
      return instantiateIntentBox(
        {
          ...ast,
          positives: [...ast.positives, pos],
        },
        cloneOpaqueMap(opaqueMap),
      );
    },

    allowTools(tools: readonly string[]): IntentBox {
      const next = narrowed.allowTools(tools);
      return instantiateIntentBox(next.ast, cloneOpaqueMap(next.opaquePredicates));
    },

    forbid(id: string, rule: NegativeRuleInput): IntentBox {
      const next = narrowed.forbid(id, rule);
      return instantiateIntentBox(next.ast, cloneOpaqueMap(next.opaquePredicates));
    },

    forbidTools(
      tools: readonly string[],
      opts?: { readonly id?: string; readonly resolution?: Resolution; readonly reason?: string },
    ): IntentBox {
      const next = narrowed.forbidTools(tools, opts);
      return instantiateIntentBox(next.ast, cloneOpaqueMap(next.opaquePredicates));
    },

    forbidSequence(
      id: string,
      sequence: readonly string[],
      opts?: SequenceRuleOptions,
    ): IntentBox {
      const next = narrowed.forbidSequence(id, sequence, opts);
      return instantiateIntentBox(next.ast, cloneOpaqueMap(next.opaquePredicates));
    },

    forbidDataFlow(id: string, rule: DataFlowRuleInput): IntentBox {
      const next = narrowed.forbidDataFlow(id, rule);
      return instantiateIntentBox(next.ast, cloneOpaqueMap(next.opaquePredicates));
    },

    when(
      id: string,
      predicate: PredicateAST,
      narrowFn: (b: NarrowedIntentBox) => NarrowedIntentBox,
    ): IntentBox {
      const next = narrowed.when(id, predicate, narrowFn);
      return instantiateIntentBox(next.ast, cloneOpaqueMap(next.opaquePredicates));
    },

    cap(caps: IntentCaps): IntentBox {
      const next = narrowed.cap(caps);
      return instantiateIntentBox(next.ast, cloneOpaqueMap(next.opaquePredicates));
    },

    ttl(ttlMs: number): IntentBox {
      const next = narrowed.ttl(ttlMs);
      return instantiateIntentBox(next.ast, cloneOpaqueMap(next.opaquePredicates));
    },

    window(range: string, timezone = "UTC"): IntentBox {
      const next = narrowed.window(range, timezone);
      return instantiateIntentBox(next.ast, cloneOpaqueMap(next.opaquePredicates));
    },

    prefer(id: string, statement: string, opts?: { readonly weight?: number }): IntentBox {
      const next = narrowed.prefer(id, statement, opts);
      return instantiateIntentBox(next.ast, cloneOpaqueMap(next.opaquePredicates));
    },

    avoid(id: string, statement: string, opts?: { readonly weight?: number }): IntentBox {
      const next = narrowed.avoid(id, statement, opts);
      return instantiateIntentBox(next.ast, cloneOpaqueMap(next.opaquePredicates));
    },

    fork(childId: string): NarrowedIntentBox {
      return narrowed.fork(childId);
    },

    toAST(): IntentBoxAST {
      return ast;
    },
  };

  return Object.freeze(box);
}

/**
 * Creates an immutable root IntentBox with the given identifier.
 */
export function createIntentBox(id: string): IntentBox {
  if (typeof id !== "string" || id.trim().length === 0) {
    throw new TypeError("createIntentBox(id) requires a non-empty id string.");
  }
  return instantiateIntentBox(
    {
      version: "0.1",
      id,
      parentIds: [],
      positives: [],
      negatives: [],
      tripwires: [],
      caps: {},
      preferences: [],
    },
    new Map(),
  );
}

/** Ergonomic alias for createIntentBox(id). */
export const intentBox = createIntentBox;

/**
 * Rehydrates an immutable IntentBox instance from a validated IntentBoxAST
 * and an optional map of runtime opaque predicates.
 */
export function boxFromAST(
  ast: IntentBoxAST,
  opaquePredicates?: ReadonlyMap<string, OpaquePredicateFn>,
): AnyIntentBox {
  return instantiateIntentBox(ast, new Map(opaquePredicates));
}
