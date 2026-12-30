import type {
  EvalContext,
  OpaquePredicateFn,
  PredicateAST,
  ScalarValue,
} from "../ast/types.js";
import { OPAQUE_FN_SYMBOL } from "../ast/types.js";

export const FORBIDDEN_PATH_SEGMENTS = new Set(["__proto__", "prototype", "constructor"]);

/** Maximum input string length scanned during regex evaluation to mitigate ReDoS. */
export const MAX_REGEX_INPUT_LENGTH = 8_192;

/** Bounded cache of compiled RegExp objects to avoid recompilation on every call. */
const REGEX_CACHE = new Map<string, RegExp>();
const REGEX_CACHE_CAP = 256;

function getCachedRegExp(pattern: string, flags?: string): RegExp {
  const key = `${flags ?? ""}\0${pattern}`;
  let re = REGEX_CACHE.get(key);
  if (re !== undefined) {
    return re;
  }
  re = new RegExp(pattern, flags);
  if (REGEX_CACHE.size >= REGEX_CACHE_CAP) {
    const firstKey = REGEX_CACHE.keys().next().value;
    if (firstKey !== undefined) {
      REGEX_CACHE.delete(firstKey);
    }
  }
  REGEX_CACHE.set(key, re);
  return re;
}

/**
 * Validates a dot-separated path at build time or runtime, rejecting empty segments
 * and prototype-pollution vectors (__proto__, prototype, constructor).
 */
export function validateDotPath(path: string): readonly string[] {
  if (typeof path !== "string" || path.trim().length === 0) {
    throw new TypeError("Predicate path must be a non-empty string.");
  }
  const segments = path.split(".");
  for (const segment of segments) {
    if (segment.length === 0) {
      throw new TypeError(`Invalid predicate path "${path}": empty path segment.`);
    }
    if (FORBIDDEN_PATH_SEGMENTS.has(segment)) {
      throw new TypeError(
        `Unsafe predicate path "${path}": segment "${segment}" is forbidden to prevent prototype pollution.`,
      );
    }
  }
  return segments;
}

/**
 * Normalizes user paths so "amount" and "args.amount" resolve to the same canonical
 * path ("args.amount") while preserving "context.*" and "toolName".
 */
export function normalizeDotPath(path: string): string {
  const segments = validateDotPath(path);
  const root = segments[0];
  if (root === "args" || root === "context" || (root === "toolName" && segments.length === 1)) {
    return segments.join(".");
  }
  return `args.${segments.join(".")}`;
}

/**
 * Prototype-safe dot-path property walker using Object.hasOwn() exclusively.
 * Rejects __proto__, prototype, and constructor segments even on untrusted ASTs.
 */
export function resolveDotPath(ctx: EvalContext, rawPath: string): unknown {
  if (typeof rawPath !== "string" || rawPath.length === 0) {
    return undefined;
  }
  const segments = rawPath.split(".");
  for (const seg of segments) {
    if (seg.length === 0 || FORBIDDEN_PATH_SEGMENTS.has(seg)) {
      return undefined;
    }
  }

  const first = segments[0];
  if (first === undefined) {
    return undefined;
  }

  if (first === "toolName" && segments.length === 1) {
    return ctx.toolName;
  }

  let current: unknown;
  let startIndex: number;

  if (first === "args") {
    current = ctx.args;
    startIndex = 1;
  } else if (first === "context") {
    current = ctx.context;
    startIndex = 1;
  } else {
    current = ctx.args;
    startIndex = 0;
  }

  for (let i = startIndex; i < segments.length; i++) {
    const key = segments[i];
    if (key === undefined || current === null || typeof current !== "object") {
      return undefined;
    }
    if (!Object.hasOwn(current, key)) {
      return undefined;
    }
    current = (current as Record<string, unknown>)[key];
  }

  return current;
}

/**
 * Deterministic linear two-pointer wildcard glob matcher supporting '*' and '?'.
 * Uses zero regular expressions and is immune to catastrophic backtracking (ReDoS).
 */
export function matchesGlob(pattern: string, input: string): boolean {
  let pIdx = 0;
  let sIdx = 0;
  let starIdx = -1;
  let matchIdx = 0;

  while (sIdx < input.length) {
    const pChar = pattern[pIdx];
    if (pIdx < pattern.length && (pChar === "?" || pChar === input[sIdx])) {
      pIdx++;
      sIdx++;
    } else if (pIdx < pattern.length && pChar === "*") {
      starIdx = pIdx;
      matchIdx = sIdx;
      pIdx++;
    } else if (starIdx !== -1) {
      pIdx = starIdx + 1;
      matchIdx++;
      sIdx = matchIdx;
    } else {
      return false;
    }
  }

  while (pIdx < pattern.length && pattern[pIdx] === "*") {
    pIdx++;
  }

  return pIdx === pattern.length;
}

function compareScalars(
  op: "eq" | "neq" | "gt" | "gte" | "lt" | "lte",
  actual: unknown,
  expected: ScalarValue,
): boolean {
  switch (op) {
    case "eq":
      return actual === expected;
    case "neq":
      return actual !== expected;
    case "gt":
      return typeof actual === "number" && typeof expected === "number"
        ? actual > expected
        : typeof actual === "string" && typeof expected === "string"
          ? actual > expected
          : false;
    case "gte":
      return typeof actual === "number" && typeof expected === "number"
        ? actual >= expected
        : typeof actual === "string" && typeof expected === "string"
          ? actual >= expected
          : false;
    case "lt":
      return typeof actual === "number" && typeof expected === "number"
        ? actual < expected
        : typeof actual === "string" && typeof expected === "string"
          ? actual < expected
          : false;
    case "lte":
      return typeof actual === "number" && typeof expected === "number"
        ? actual <= expected
        : typeof actual === "string" && typeof expected === "string"
          ? actual <= expected
          : false;
  }
}

/**
 * Evaluates a PredicateAST deterministically against an EvalContext.
 */
export function evalPredicate(
  ast: PredicateAST,
  ctx: EvalContext,
  opaqueMap?: ReadonlyMap<string, OpaquePredicateFn>,
): boolean {
  switch (ast.op) {
    case "eq":
    case "neq":
    case "gt":
    case "gte":
    case "lt":
    case "lte": {
      const actual = resolveDotPath(ctx, ast.path);
      return compareScalars(ast.op, actual, ast.value);
    }

    case "in": {
      const actual = resolveDotPath(ctx, ast.path);
      return (
        (typeof actual === "string" || typeof actual === "number" || typeof actual === "boolean") &&
        ast.values.includes(actual)
      );
    }

    case "notIn": {
      const actual = resolveDotPath(ctx, ast.path);
      if (actual === undefined) {
        return true;
      }
      return !(
        (typeof actual === "string" || typeof actual === "number" || typeof actual === "boolean") &&
        ast.values.includes(actual)
      );
    }

    case "regex": {
      const actual = resolveDotPath(ctx, ast.path);
      if (typeof actual !== "string") {
        return false;
      }
      const bounded =
        actual.length > MAX_REGEX_INPUT_LENGTH ? actual.slice(0, MAX_REGEX_INPUT_LENGTH) : actual;
      const re = getCachedRegExp(ast.pattern, ast.flags);
      return re.test(bounded);
    }

    case "tainted": {
      if (!ctx.taintedLabels?.has(ast.label)) {
        return false;
      }
      if (ast.path === undefined) {
        return true;
      }
      const value = resolveDotPath(ctx, ast.path);
      if (value === undefined) {
        return false;
      }
      if (ctx.taintCheck !== undefined) {
        return ctx.taintCheck(ast.label, value);
      }
      return true;
    }

    case "and":
      return ast.clauses.every((clause) => evalPredicate(clause, ctx, opaqueMap));

    case "or":
      return ast.clauses.some((clause) => evalPredicate(clause, ctx, opaqueMap));

    case "not":
      return !evalPredicate(ast.clause, ctx, opaqueMap);

    case "opaque": {
      const fn = opaqueMap?.get(ast.id) ?? ast[OPAQUE_FN_SYMBOL];
      if (!fn) {
        throw new Error(
          `Opaque predicate "${ast.id}" is referenced in AST but no runtime function was provided.`,
        );
      }
      return Boolean(fn(ctx));
    }
  }
}
