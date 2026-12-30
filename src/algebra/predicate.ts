import type {
  OpaquePredicateFn,
  PredicateAST,
  ScalarValue,
} from "../ast/types.js";
import { OPAQUE_FN_SYMBOL } from "../ast/types.js";
import { deepFreeze } from "../ast/canonical.js";
import { validateDotPath } from "../runtime/evaluator.js";
import { hasNestedQuantifiers } from "../runtime/regex-safety.js";

/**
 * Walks a PredicateAST, collecting any embedded opaque JS closures into `targetMap`
 * and returning a pure, JSON-serializable PredicateAST stripped of symbol references.
 */
export function extractOpaquePredicates(
  ast: PredicateAST,
  targetMap: Map<string, OpaquePredicateFn>,
): PredicateAST {
  switch (ast.op) {
    case "opaque": {
      const fn = ast[OPAQUE_FN_SYMBOL];
      if (fn !== undefined) {
        const existing = targetMap.get(ast.id);
        if (existing !== undefined && existing !== fn) {
          throw new Error(
            `Conflicting opaque predicate functions registered under identical id "${ast.id}".`,
          );
        }
        targetMap.set(ast.id, fn);
      }
      return deepFreeze({
        op: "opaque" as const,
        id: ast.id,
        ...(ast.description !== undefined ? { description: ast.description } : {}),
      });
    }
    case "and":
    case "or":
      return deepFreeze({
        op: ast.op,
        clauses: ast.clauses.map((c) => extractOpaquePredicates(c, targetMap)),
      });
    case "not":
      return deepFreeze({
        op: "not" as const,
        clause: extractOpaquePredicates(ast.clause, targetMap),
      });
    default:
      return deepFreeze({ ...ast });
  }
}

/**
 * Fluent constructors for pure, JSON-serializable PredicateAST nodes (plus explicit p.opaque).
 */
export const p = Object.freeze({
  eq(path: string, value: ScalarValue): PredicateAST {
    validateDotPath(path);
    return deepFreeze({ op: "eq", path, value });
  },

  neq(path: string, value: ScalarValue): PredicateAST {
    validateDotPath(path);
    return deepFreeze({ op: "neq", path, value });
  },

  gt(path: string, value: number | string): PredicateAST {
    validateDotPath(path);
    return deepFreeze({ op: "gt", path, value });
  },

  gte(path: string, value: number | string): PredicateAST {
    validateDotPath(path);
    return deepFreeze({ op: "gte", path, value });
  },

  lt(path: string, value: number | string): PredicateAST {
    validateDotPath(path);
    return deepFreeze({ op: "lt", path, value });
  },

  lte(path: string, value: number | string): PredicateAST {
    validateDotPath(path);
    return deepFreeze({ op: "lte", path, value });
  },

  in(path: string, values: ReadonlyArray<string | number | boolean>): PredicateAST {
    validateDotPath(path);
    return deepFreeze({ op: "in", path, values: [...values] });
  },

  notIn(path: string, values: ReadonlyArray<string | number | boolean>): PredicateAST {
    validateDotPath(path);
    return deepFreeze({ op: "notIn", path, values: [...values] });
  },

  regex(path: string, pattern: string, flags?: string): PredicateAST {
    validateDotPath(path);
    if (pattern.length === 0) {
      throw new TypeError("Regex predicate pattern must be non-empty.");
    }
    // Validate RegExp syntax eagerly at build time
    new RegExp(pattern, flags);
    if (hasNestedQuantifiers(pattern)) {
      throw new TypeError(
        `Regex predicate pattern "${pattern}" contains repeating quantifier patterns vulnerable to ReDoS.`,
      );
    }
    return deepFreeze({
      op: "regex",
      path,
      pattern,
      ...(flags !== undefined ? { flags } : {}),
    });
  },

  tainted(label: string, path?: string): PredicateAST {
    if (typeof label !== "string" || label.trim().length === 0) {
      throw new TypeError("Taint label must be a non-empty string.");
    }
    if (path !== undefined) {
      validateDotPath(path);
    }
    return deepFreeze({
      op: "tainted",
      label,
      ...(path !== undefined ? { path } : {}),
    });
  },

  and(...clauses: PredicateAST[]): PredicateAST {
    if (clauses.length === 0) {
      throw new TypeError("p.and() requires at least one predicate clause.");
    }
    return { op: "and", clauses: [...clauses] };
  },

  or(...clauses: PredicateAST[]): PredicateAST {
    if (clauses.length === 0) {
      throw new TypeError("p.or() requires at least one predicate clause.");
    }
    return { op: "or", clauses: [...clauses] };
  },

  not(clause: PredicateAST): PredicateAST {
    return { op: "not", clause };
  },

  opaque(id: string, fn: OpaquePredicateFn, description?: string): PredicateAST {
    if (typeof id !== "string" || id.trim().length === 0) {
      throw new TypeError("Opaque predicate id must be a non-empty string.");
    }
    if (typeof fn !== "function") {
      throw new TypeError("Opaque predicate requires a function callback.");
    }
    const node: PredicateAST = {
      op: "opaque",
      id,
      ...(description !== undefined ? { description } : {}),
      [OPAQUE_FN_SYMBOL]: fn,
    };
    return Object.freeze(node);
  },
});
