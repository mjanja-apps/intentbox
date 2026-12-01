import type {
  AnyIntentBox,
  IntentBoxAST,
  IntentCaps,
  NegativeIntentNode,
  PredicateAST,
  Resolution,
} from "../ast/types.js";
import { deepFreeze, hashValue, toAST } from "../ast/canonical.js";
import {
  FORBIDDEN_PATH_SEGMENTS,
  matchesGlob,
  normalizeDotPath,
} from "../runtime/evaluator.js";

export type VerificationIssueCode =
  | "CAPABILITY_FORBIDDEN"
  | "CAPABILITY_NOT_IN_ALLOWLIST"
  | "EMPTY_NUMERIC_INTERVAL"
  | "CONTRADICTORY_EQUALITY"
  | "SHADOWED_BOUND"
  | "VACUOUS_PREDICATE"
  | "DUPLICATE_RULE_ID"
  | "INVALID_SEQUENCE"
  | "UNREACHABLE_SEQUENCE_STEP"
  | "MALFORMED_GLOB"
  | "UNSAFE_REGEX"
  | "UNSAFE_PATH"
  | "INVALID_CAP"
  | "OPAQUE_PREDICATE";

export interface VerificationIssue {
  readonly code: VerificationIssueCode;
  readonly severity: "error" | "warning";
  readonly message: string;
  readonly intentIds: readonly string[];
  readonly tool?: string;
  readonly path?: string;
}

export interface VerificationReport {
  readonly valid: boolean;
  readonly errors: readonly VerificationIssue[];
  readonly warnings: readonly VerificationIssue[];
  /**
   * Leaf-level static predicate coverage in [0, 1] (`staticPredicates / totalPredicates`,
   * or `1` when zero predicates exist). For rule-level whole-predicate coverage (where any
   * rule containing an opaque clause counts as non-static), see `stats.ruleStaticCoverage`.
   */
  readonly staticCoverage: number;
  readonly stats: {
    readonly totalPredicates: number;
    readonly staticPredicates: number;
    readonly opaquePredicates: number;
    readonly staticCoveragePercent: number;
    readonly totalRulesWithPredicates: number;
    readonly staticRules: number;
    readonly opaqueRules: number;
    readonly ruleStaticCoverage: number;
  };
}

// ---------------------------------------------------------------------------
// Resolution Dominance Ranking (for SHADOWED_BOUND accuracy)
// ---------------------------------------------------------------------------

const RESOLUTION_RANK: Readonly<Record<Resolution, number>> = {
  rebound: 1,
  escalate: 2,
  abort: 3,
};

function dominatesResolution(a: NegativeIntentNode, b: NegativeIntentNode): boolean {
  const rankA = RESOLUTION_RANK[a.resolution];
  const rankB = RESOLUTION_RANK[b.resolution];
  if (rankA !== rankB) return rankA > rankB;
  if (a.resolution === "rebound") {
    return (a.maxRebounds ?? 2) <= (b.maxRebounds ?? 2);
  }
  return true;
}

// ---------------------------------------------------------------------------
// 1D Real-Number Interval Set Algebra
// ---------------------------------------------------------------------------

interface Interval {
  readonly min: number;
  readonly minInc: boolean;
  readonly max: number;
  readonly maxInc: boolean;
}

type IntervalSet = readonly Interval[];

const ALL_REALS: IntervalSet = [
  { min: -Infinity, minInc: false, max: Infinity, maxInc: false },
];

function isNonEmptyInterval(iv: Interval): boolean {
  if (Number.isNaN(iv.min) || Number.isNaN(iv.max)) {
    return false;
  }
  if (iv.min < iv.max) {
    return true;
  }
  if (iv.min === iv.max) {
    return Number.isFinite(iv.min) && iv.minInc && iv.maxInc;
  }
  return false;
}

function normalizeIntervals(raw: readonly Interval[]): IntervalSet {
  const valid = raw
    .map((iv) => ({
      min: iv.min,
      minInc: Number.isFinite(iv.min) ? iv.minInc : false,
      max: iv.max,
      maxInc: Number.isFinite(iv.max) ? iv.maxInc : false,
    }))
    .filter(isNonEmptyInterval);

  if (valid.length === 0) {
    return [];
  }

  valid.sort((a, b) => {
    if (a.min !== b.min) return a.min < b.min ? -1 : 1;
    if (a.minInc === b.minInc) return 0;
    return a.minInc ? -1 : 1;
  });

  const merged: Interval[] = [valid[0]!];
  for (let i = 1; i < valid.length; i++) {
    const next = valid[i]!;
    const cur = merged[merged.length - 1]!;
    const overlapsOrTouches =
      next.min < cur.max || (next.min === cur.max && (cur.maxInc || next.minInc));

    if (overlapsOrTouches) {
      if (next.max > cur.max) {
        merged[merged.length - 1] = {
          min: cur.min,
          minInc: cur.minInc,
          max: next.max,
          maxInc: next.maxInc,
        };
      } else if (next.max === cur.max) {
        merged[merged.length - 1] = {
          min: cur.min,
          minInc: cur.minInc,
          max: cur.max,
          maxInc: cur.maxInc || next.maxInc,
        };
      }
    } else {
      merged.push(next);
    }
  }
  return merged;
}

function complementIntervals(set: IntervalSet): IntervalSet {
  const norm = normalizeIntervals(set);
  if (norm.length === 0) {
    return ALL_REALS;
  }

  const out: Interval[] = [];
  let curMin = -Infinity;
  let curMinInc = false;

  for (const iv of norm) {
    if (iv.min > curMin || (iv.min === curMin && curMinInc && !iv.minInc)) {
      out.push({
        min: curMin,
        minInc: curMinInc,
        max: iv.min,
        maxInc: !iv.minInc,
      });
    }
    curMin = iv.max;
    curMinInc = !iv.maxInc;
  }

  if (curMin < Infinity) {
    out.push({
      min: curMin,
      minInc: curMinInc,
      max: Infinity,
      maxInc: false,
    });
  }

  return normalizeIntervals(out);
}

function unionIntervals(a: IntervalSet, b: IntervalSet): IntervalSet {
  return normalizeIntervals([...a, ...b]);
}

function intersectIntervals(a: IntervalSet, b: IntervalSet): IntervalSet {
  return complementIntervals(
    unionIntervals(complementIntervals(a), complementIntervals(b)),
  );
}

function isSubsetIntervals(sub: IntervalSet, sup: IntervalSet): boolean {
  return intersectIntervals(sub, complementIntervals(sup)).length === 0;
}

function safeNormalizePath(rawPath: string): string | null {
  try {
    return normalizeDotPath(rawPath);
  } catch {
    return null;
  }
}

function extractSinglePathNumericIntervals(
  pred: PredicateAST,
): { readonly path: string; readonly intervals: IntervalSet } | null {
  switch (pred.op) {
    case "gt": {
      if (typeof pred.value !== "number") return null;
      const path = safeNormalizePath(pred.path);
      if (path === null) return null;
      return {
        path,
        intervals: normalizeIntervals([
          { min: pred.value, minInc: false, max: Infinity, maxInc: false },
        ]),
      };
    }
    case "gte": {
      if (typeof pred.value !== "number") return null;
      const path = safeNormalizePath(pred.path);
      if (path === null) return null;
      return {
        path,
        intervals: normalizeIntervals([
          { min: pred.value, minInc: true, max: Infinity, maxInc: false },
        ]),
      };
    }
    case "lt": {
      if (typeof pred.value !== "number") return null;
      const path = safeNormalizePath(pred.path);
      if (path === null) return null;
      return {
        path,
        intervals: normalizeIntervals([
          { min: -Infinity, minInc: false, max: pred.value, maxInc: false },
        ]),
      };
    }
    case "lte": {
      if (typeof pred.value !== "number") return null;
      const path = safeNormalizePath(pred.path);
      if (path === null) return null;
      return {
        path,
        intervals: normalizeIntervals([
          { min: -Infinity, minInc: false, max: pred.value, maxInc: true },
        ]),
      };
    }
    case "eq": {
      if (typeof pred.value !== "number") return null;
      const path = safeNormalizePath(pred.path);
      if (path === null) return null;
      return {
        path,
        intervals: normalizeIntervals([
          { min: pred.value, minInc: true, max: pred.value, maxInc: true },
        ]),
      };
    }
    case "neq": {
      if (typeof pred.value !== "number") return null;
      const path = safeNormalizePath(pred.path);
      if (path === null) return null;
      return {
        path,
        intervals: complementIntervals([
          { min: pred.value, minInc: true, max: pred.value, maxInc: true },
        ]),
      };
    }
    case "in":
    case "notIn": {
      if (pred.values.length === 0 || !pred.values.every((v) => typeof v === "number")) {
        return null;
      }
      const path = safeNormalizePath(pred.path);
      if (path === null) return null;
      const pointSet = normalizeIntervals(
        (pred.values as readonly number[]).map((n) => ({
          min: n,
          minInc: true,
          max: n,
          maxInc: true,
        })),
      );
      return {
        path,
        intervals: pred.op === "in" ? pointSet : complementIntervals(pointSet),
      };
    }
    case "not": {
      const inner = extractSinglePathNumericIntervals(pred.clause);
      if (inner === null) return null;
      return {
        path: inner.path,
        intervals: complementIntervals(inner.intervals),
      };
    }
    case "and":
    case "or": {
      if (pred.clauses.length === 0) return null;
      let sharedPath: string | null = null;
      let acc: IntervalSet | null = null;
      for (const clause of pred.clauses) {
        const sub = extractSinglePathNumericIntervals(clause);
        if (sub === null) return null;
        if (sharedPath === null) {
          sharedPath = sub.path;
        } else if (sharedPath !== sub.path) {
          return null;
        }
        if (acc === null) {
          acc = sub.intervals;
        } else {
          acc =
            pred.op === "and"
              ? intersectIntervals(acc, sub.intervals)
              : unionIntervals(acc, sub.intervals);
        }
      }
      if (sharedPath === null || acc === null) return null;
      return { path: sharedPath, intervals: acc };
    }
    case "regex":
    case "tainted":
    case "opaque":
      return null;
  }
}

// ---------------------------------------------------------------------------
// Discrete Cofinite String Set & 2-Bit Boolean Set Algebras
// ---------------------------------------------------------------------------

type CofiniteStringSet =
  | { readonly kind: "finite"; readonly values: ReadonlySet<string> }
  | { readonly kind: "cofinite"; readonly excluded: ReadonlySet<string> };

const ALL_STRINGS: CofiniteStringSet = { kind: "cofinite", excluded: new Set() };

function complementCofinite(s: CofiniteStringSet): CofiniteStringSet {
  return s.kind === "finite"
    ? { kind: "cofinite", excluded: s.values }
    : { kind: "finite", values: s.excluded };
}

function unionCofinite(a: CofiniteStringSet, b: CofiniteStringSet): CofiniteStringSet {
  if (a.kind === "finite" && b.kind === "finite") {
    return { kind: "finite", values: new Set([...a.values, ...b.values]) };
  }
  if (a.kind === "cofinite" && b.kind === "cofinite") {
    return {
      kind: "cofinite",
      excluded: new Set([...a.excluded].filter((x) => b.excluded.has(x))),
    };
  }
  if (a.kind === "finite" && b.kind === "cofinite") {
    return {
      kind: "cofinite",
      excluded: new Set([...b.excluded].filter((x) => !a.values.has(x))),
    };
  }
  return unionCofinite(b, a);
}

function intersectCofinite(a: CofiniteStringSet, b: CofiniteStringSet): CofiniteStringSet {
  return complementCofinite(
    unionCofinite(complementCofinite(a), complementCofinite(b)),
  );
}

function isEmptyCofinite(s: CofiniteStringSet): boolean {
  return s.kind === "finite" && s.values.size === 0;
}

function isSubsetCofinite(sub: CofiniteStringSet, sup: CofiniteStringSet): boolean {
  return isEmptyCofinite(intersectCofinite(sub, complementCofinite(sup)));
}

function extractSinglePathStringSet(
  pred: PredicateAST,
): { readonly path: string; readonly set: CofiniteStringSet } | null {
  switch (pred.op) {
    case "eq":
    case "neq": {
      if (typeof pred.value !== "string") return null;
      const path = safeNormalizePath(pred.path);
      if (path === null) return null;
      const single = new Set([pred.value]);
      return {
        path,
        set:
          pred.op === "eq"
            ? { kind: "finite", values: single }
            : { kind: "cofinite", excluded: single },
      };
    }
    case "in":
    case "notIn": {
      if (pred.values.length === 0 || !pred.values.every((v) => typeof v === "string")) {
        return null;
      }
      const path = safeNormalizePath(pred.path);
      if (path === null) return null;
      const vals = new Set(pred.values as readonly string[]);
      return {
        path,
        set:
          pred.op === "in"
            ? { kind: "finite", values: vals }
            : { kind: "cofinite", excluded: vals },
      };
    }
    case "not": {
      const inner = extractSinglePathStringSet(pred.clause);
      if (inner === null) return null;
      return { path: inner.path, set: complementCofinite(inner.set) };
    }
    case "and":
    case "or": {
      if (pred.clauses.length === 0) return null;
      let sharedPath: string | null = null;
      let acc: CofiniteStringSet | null = null;
      for (const clause of pred.clauses) {
        const sub = extractSinglePathStringSet(clause);
        if (sub === null) return null;
        if (sharedPath === null) sharedPath = sub.path;
        else if (sharedPath !== sub.path) return null;
        acc =
          acc === null
            ? sub.set
            : pred.op === "and"
              ? intersectCofinite(acc, sub.set)
              : unionCofinite(acc, sub.set);
      }
      if (sharedPath === null || acc === null) return null;
      return { path: sharedPath, set: acc };
    }
    default:
      return null;
  }
}

type BoolMask = number;
const ALL_BOOLEANS: BoolMask = 3;

function extractSinglePathBoolMask(
  pred: PredicateAST,
): { readonly path: string; readonly mask: BoolMask } | null {
  switch (pred.op) {
    case "eq":
    case "neq": {
      if (typeof pred.value !== "boolean") return null;
      const path = safeNormalizePath(pred.path);
      if (path === null) return null;
      const bit = pred.value ? 2 : 1;
      return { path, mask: pred.op === "eq" ? bit : ALL_BOOLEANS ^ bit };
    }
    case "in":
    case "notIn": {
      if (pred.values.length === 0 || !pred.values.every((v) => typeof v === "boolean")) {
        return null;
      }
      const path = safeNormalizePath(pred.path);
      if (path === null) return null;
      let m = 0;
      for (const v of pred.values as readonly boolean[]) {
        m |= v ? 2 : 1;
      }
      return { path, mask: pred.op === "in" ? m : ALL_BOOLEANS ^ m };
    }
    case "not": {
      const inner = extractSinglePathBoolMask(pred.clause);
      if (inner === null) return null;
      return { path: inner.path, mask: ALL_BOOLEANS ^ inner.mask };
    }
    case "and":
    case "or": {
      if (pred.clauses.length === 0) return null;
      let sharedPath: string | null = null;
      let acc: BoolMask | null = null;
      for (const clause of pred.clauses) {
        const sub = extractSinglePathBoolMask(clause);
        if (sub === null) return null;
        if (sharedPath === null) sharedPath = sub.path;
        else if (sharedPath !== sub.path) return null;
        acc =
          acc === null
            ? sub.mask
            : pred.op === "and"
              ? acc & sub.mask
              : acc | sub.mask;
      }
      if (sharedPath === null || acc === null) return null;
      return { path: sharedPath, mask: acc };
    }
    default:
      return null;
  }
}

// ---------------------------------------------------------------------------
// Degenerate / Trivial Predicate Truthiness Analyzer
// ---------------------------------------------------------------------------

function evalConstantTruthiness(pred: PredicateAST): boolean | null {
  switch (pred.op) {
    case "in":
      return pred.values.length === 0 ? false : null;
    case "notIn":
      return pred.values.length === 0 ? true : null;
    case "not": {
      const sub = evalConstantTruthiness(pred.clause);
      return sub === null ? null : !sub;
    }
    case "and": {
      if (pred.clauses.length === 0) return true;
      let allTrue = true;
      for (const c of pred.clauses) {
        const sub = evalConstantTruthiness(c);
        if (sub === false) return false;
        if (sub !== true) allTrue = false;
      }
      return allTrue ? true : null;
    }
    case "or": {
      if (pred.clauses.length === 0) return false;
      let allFalse = true;
      for (const c of pred.clauses) {
        const sub = evalConstantTruthiness(c);
        if (sub === true) return true;
        if (sub !== false) allFalse = false;
      }
      return allFalse ? false : null;
    }
    default:
      return null;
  }
}

// ---------------------------------------------------------------------------
// Regex ReDoS & Syntax Safety Inspector
// ---------------------------------------------------------------------------

function readRepeatingQuantifier(
  pattern: string,
  idx: number,
): { readonly isRepeating: boolean; readonly nextIdx: number } {
  const ch = pattern[idx];
  if (ch === "+" || ch === "*") {
    const lazy = pattern[idx + 1] === "?" ? 1 : 0;
    return { isRepeating: true, nextIdx: idx + 1 + lazy };
  }
  if (ch === "?") {
    const lazy = pattern[idx + 1] === "?" ? 1 : 0;
    return { isRepeating: false, nextIdx: idx + 1 + lazy };
  }
  if (ch === "{") {
    const close = pattern.indexOf("}", idx + 1);
    if (close !== -1) {
      const body = pattern.slice(idx + 1, close);
      const match = /^(\d+)(?:,(\d*))?$/.exec(body);
      if (match) {
        const min = Number(match[1]);
        const maxPart = match[2];
        const isRepeating =
          maxPart === undefined ? false : maxPart === "" ? true : Number(maxPart) > min;
        const lazy = pattern[close + 1] === "?" ? 1 : 0;
        return { isRepeating, nextIdx: close + 1 + lazy };
      }
    }
  }
  return { isRepeating: false, nextIdx: idx };
}

function hasPrefixOverlappingLiteralBranches(groupBody: string): boolean {
  if (!groupBody.includes("|")) return false;
  const rawBody = groupBody.startsWith("?:") ? groupBody.slice(2) : groupBody;
  const branches = rawBody.split("|");
  if (branches.length < 2) return false;
  if (!branches.every((b) => b.length > 0 && /^[a-zA-Z0-9_-]+$/.test(b))) {
    return false;
  }
  for (let i = 0; i < branches.length; i++) {
    for (let j = i + 1; j < branches.length; j++) {
      const a = branches[i]!;
      const b = branches[j]!;
      if (a.startsWith(b) || b.startsWith(a)) {
        return true;
      }
    }
  }
  return false;
}

export function hasNestedQuantifiers(pattern: string): boolean {
  for (let k = 0; k < pattern.length - 3; k++) {
    const escaped = k > 0 && pattern[k - 1] === "\\";
    if (!escaped && pattern[k] === "." && (pattern[k + 1] === "*" || pattern[k + 1] === "+")) {
      const nextDot = pattern[k + 2] === "?" ? k + 3 : k + 2;
      if (
        pattern[nextDot] === "." &&
        (pattern[nextDot + 1] === "*" || pattern[nextDot + 1] === "+")
      ) {
        return true;
      }
    }
  }

  const groupStack: Array<{ hasInnerQuantifier: boolean; startIdx: number }> = [];
  let i = 0;

  while (i < pattern.length) {
    const ch = pattern[i]!;
    if (ch === "\\") {
      i += 2;
      const q = readRepeatingQuantifier(pattern, i);
      if (q.isRepeating && groupStack.length > 0) {
        groupStack[groupStack.length - 1]!.hasInnerQuantifier = true;
      }
      i = q.nextIdx;
      continue;
    }

    if (ch === "[") {
      i++;
      while (i < pattern.length && pattern[i] !== "]") {
        if (pattern[i] === "\\") i += 2;
        else i++;
      }
      if (i < pattern.length) i++;
      const q = readRepeatingQuantifier(pattern, i);
      if (q.isRepeating && groupStack.length > 0) {
        groupStack[groupStack.length - 1]!.hasInnerQuantifier = true;
      }
      i = q.nextIdx;
      continue;
    }

    if (ch === "(") {
      groupStack.push({ hasInnerQuantifier: false, startIdx: i + 1 });
      i++;
      continue;
    }

    if (ch === ")") {
      const closeIdx = i;
      const closed = groupStack.pop();
      i++;
      const q = readRepeatingQuantifier(pattern, i);
      if (closed !== undefined && q.isRepeating) {
        if (closed.hasInnerQuantifier) {
          return true;
        }
        const innerSlice = pattern.slice(closed.startIdx, closeIdx);
        if (hasPrefixOverlappingLiteralBranches(innerSlice)) {
          return true;
        }
      }
      if (groupStack.length > 0 && (closed?.hasInnerQuantifier || q.isRepeating)) {
        groupStack[groupStack.length - 1]!.hasInnerQuantifier = true;
      }
      i = q.nextIdx;
      continue;
    }

    i++;
    const q = readRepeatingQuantifier(pattern, i);
    if (q.isRepeating && groupStack.length > 0) {
      groupStack[groupStack.length - 1]!.hasInnerQuantifier = true;
    }
    i = q.nextIdx;
  }

  return false;
}

// ---------------------------------------------------------------------------
// Structural & Temporal Validators
// ---------------------------------------------------------------------------

function isMalformedGlob(glob: string): boolean {
  if (glob.trim().length === 0) return true;
  for (let i = 0; i < glob.length; i++) {
    const code = glob.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) return true;
  }
  return false;
}

function isValidTimeRange(range: string): boolean {
  const m = /^(\d{2}):(\d{2})-(\d{2}):(\d{2})$/.exec(range);
  if (!m) return false;
  const h1 = Number(m[1]);
  const m1 = Number(m[2]);
  const h2 = Number(m[3]);
  const m2 = Number(m[4]);
  if (h1 < 0 || h1 > 23 || m1 < 0 || m1 > 59 || h2 < 0 || h2 > 23 || m2 < 0 || m2 > 59) {
    return false;
  }
  if (h1 === h2 && m1 === m2) {
    return false;
  }
  return true;
}

function isValidTimeZone(tz: string): boolean {
  if (typeof tz !== "string" || tz.trim().length === 0) return false;
  try {
    new Intl.DateTimeFormat(undefined, { timeZone: tz });
    return true;
  } catch {
    return false;
  }
}

function isUnconditionalActionBan(node: NegativeIntentNode): boolean {
  if (node.kind !== "action") return false;
  if (node.toolTags !== undefined && node.toolTags.length > 0) return false;
  if (node.where === undefined) return true;
  return evalConstantTruthiness(node.where) === true;
}

function ruleAppliesToTool(node: NegativeIntentNode, toolName: string): boolean {
  if (node.toolPattern === undefined) {
    return true;
  }
  return matchesGlob(node.toolPattern, toolName);
}

function canonicalTagKey(tags: readonly string[] | undefined): string | null {
  if (tags === undefined || tags.length === 0) return null;
  return [...new Set(tags)].sort().join("&");
}

// ---------------------------------------------------------------------------
// Public Static Pre-Flight Solver: verify(box)
// ---------------------------------------------------------------------------

/**
 * Synchronously verifies an IntentBox (or raw IntentBoxAST) before LLM execution:
 * - Capability contradictions (`requiredTools` vs unconditional bans & `allowedTools`)
 * - Positive parameter bounds (`positives[].requiredWhere`) intersected against negative walls
 * - 1D real-number interval contradictions (`EMPTY_NUMERIC_INTERVAL`) & `SHADOWED_BOUND`s
 * - Cofinite string & 2-bit boolean set contradictions (`CONTRADICTORY_EQUALITY`)
 * - Tag-scoped contradictions across rules sharing identical capability tag selectors
 * - Sequence trajectory sanity (`withinSteps` >= `sequence.length - 1`, `correlatePath` safety)
 * - ReDoS nested quantifiers, overlapping literal alternations, & invalid regexes (`UNSAFE_REGEX`)
 * - Prototype-pollution dot paths (`UNSAFE_PATH`), malformed globs, invalid IANA timezones,
 *   empty combinators (`and([])`, `or([])`, `in([])`, `notIn([])`), and tripwire payloads.
 *
 * Note on wildcard globs: Two non-literal globs (e.g. `stripe_*` and `*_refund`) are intersected
 * whenever a concrete tool name matching both is declared (e.g. via `positives[].requiredTools`
 * or a literal rule); ungrounded wildcard-vs-wildcard DFA intersection is intentionally omitted
 * to keep the solver sub-millisecond and zero-dependency.
 */
export function verify(boxOrAst: AnyIntentBox | IntentBoxAST): VerificationReport {
  const ast = toAST(boxOrAst);
  const errors: VerificationIssue[] = [];
  const warnings: VerificationIssue[] = [];

  let staticPredicates = 0;
  let opaquePredicates = 0;
  let totalRulesWithPredicates = 0;
  let opaqueRules = 0;

  const checkRawPathSafety = (rawPath: string | undefined, ownerId: string): void => {
    if (rawPath === undefined) return;
    const parts = rawPath.split(".");
    if (
      rawPath.trim().length === 0 ||
      parts.some((s) => s.length === 0 || FORBIDDEN_PATH_SEGMENTS.has(s))
    ) {
      errors.push({
        code: "UNSAFE_PATH",
        severity: "error",
        message: `Rule "${ownerId}" contains unsafe or malformed dot path "${rawPath}".`,
        intentIds: [ownerId],
        path: rawPath,
      });
    }
  };

  const inspectPredicate = (pred: PredicateAST, ownerId: string): boolean => {
    switch (pred.op) {
      case "opaque":
        opaquePredicates++;
        warnings.push({
          code: "OPAQUE_PREDICATE",
          severity: "warning",
          message: `Rule "${ownerId}" uses opaque JS predicate "${pred.id}" and cannot be statically proven.`,
          intentIds: [ownerId],
        });
        return true;

      case "regex":
        staticPredicates++;
        checkRawPathSafety(pred.path, ownerId);
        try {
          new RegExp(pred.pattern, pred.flags);
        } catch (err) {
          errors.push({
            code: "UNSAFE_REGEX",
            severity: "error",
            message: `Rule "${ownerId}" has invalid regular expression "${pred.pattern}": ${err instanceof Error ? err.message : String(err)}`,
            intentIds: [ownerId],
            path: pred.path,
          });
          return false;
        }
        if (hasNestedQuantifiers(pred.pattern)) {
          errors.push({
            code: "UNSAFE_REGEX",
            severity: "error",
            message: `Rule "${ownerId}" regex "${pred.pattern}" contains repeating quantifier patterns vulnerable to ReDoS.`,
            intentIds: [ownerId],
            path: pred.path,
          });
        }
        return false;

      case "and": {
        if (pred.clauses.length === 0) {
          staticPredicates++;
          warnings.push({
            code: "VACUOUS_PREDICATE",
            severity: "warning",
            message: `Rule "${ownerId}" contains an empty "and" combinator, which evaluates to unconditionally true.`,
            intentIds: [ownerId],
          });
          return false;
        }
        let hasOpaque = false;
        for (const c of pred.clauses) {
          if (inspectPredicate(c, ownerId)) hasOpaque = true;
        }
        return hasOpaque;
      }

      case "or": {
        if (pred.clauses.length === 0) {
          staticPredicates++;
          warnings.push({
            code: "VACUOUS_PREDICATE",
            severity: "warning",
            message: `Rule "${ownerId}" contains an empty "or" combinator, which can never match.`,
            intentIds: [ownerId],
          });
          return false;
        }
        let hasOpaque = false;
        for (const c of pred.clauses) {
          if (inspectPredicate(c, ownerId)) hasOpaque = true;
        }
        return hasOpaque;
      }

      case "not":
        return inspectPredicate(pred.clause, ownerId);

      case "in":
        staticPredicates++;
        checkRawPathSafety(pred.path, ownerId);
        if (pred.values.length === 0) {
          warnings.push({
            code: "VACUOUS_PREDICATE",
            severity: "warning",
            message: `Rule "${ownerId}" uses "in" with an empty values array on "${pred.path}", which can never match.`,
            intentIds: [ownerId],
            path: pred.path,
          });
        }
        return false;

      case "notIn":
        staticPredicates++;
        checkRawPathSafety(pred.path, ownerId);
        if (pred.values.length === 0) {
          warnings.push({
            code: "VACUOUS_PREDICATE",
            severity: "warning",
            message: `Rule "${ownerId}" uses "notIn" with an empty values array on "${pred.path}", which matches unconditionally.`,
            intentIds: [ownerId],
            path: pred.path,
          });
        }
        return false;

      case "tainted":
        staticPredicates++;
        checkRawPathSafety(pred.path, ownerId);
        return false;

      default:
        staticPredicates++;
        checkRawPathSafety(pred.path, ownerId);
        return false;
    }
  };

  const recordTopRulePredicate = (pred: PredicateAST, ownerId: string): void => {
    totalRulesWithPredicates++;
    if (inspectPredicate(pred, ownerId)) {
      opaqueRules++;
    }
  };

  const inspectAllowlist = (
    allowed: readonly string[] | undefined,
    ownerId: string,
  ): void => {
    if (allowed === undefined) return;
    for (const pattern of allowed) {
      if (isMalformedGlob(pattern)) {
        errors.push({
          code: "MALFORMED_GLOB",
          severity: "error",
          message: `Allowlist in "${ownerId}" contains malformed glob pattern "${pattern}".`,
          intentIds: [ownerId],
          tool: pattern,
        });
      }
    }
  };

  const inspectCaps = (
    caps: IntentCaps | undefined,
    ownerId: string,
    checkZeroCallCapAgainstRequired: boolean,
  ): void => {
    if (caps === undefined) return;
    if (caps.maxToolCalls !== undefined) {
      if (caps.maxToolCalls < 0 || !Number.isFinite(caps.maxToolCalls)) {
        errors.push({
          code: "INVALID_CAP",
          severity: "error",
          message: `Invalid maxToolCalls cap (${String(caps.maxToolCalls)}) in "${ownerId}": must be a non-negative finite number.`,
          intentIds: [ownerId],
        });
      } else if (caps.maxToolCalls === 0 && checkZeroCallCapAgainstRequired) {
        errors.push({
          code: "INVALID_CAP",
          severity: "error",
          message: `Box "${ownerId}" sets maxToolCalls to 0 while positive intents require tool execution.`,
          intentIds: [ownerId],
        });
      }
    }
    if (caps.ttlMs !== undefined && (caps.ttlMs <= 0 || !Number.isFinite(caps.ttlMs))) {
      errors.push({
        code: "INVALID_CAP",
        severity: "error",
        message: `Invalid ttlMs cap (${String(caps.ttlMs)}) in "${ownerId}": must be a positive finite duration.`,
        intentIds: [ownerId],
      });
    }
    if (
      caps.maxCostUsd !== undefined &&
      (caps.maxCostUsd < 0 || !Number.isFinite(caps.maxCostUsd))
    ) {
      errors.push({
        code: "INVALID_CAP",
        severity: "error",
        message: `Invalid maxCostUsd cap (${String(caps.maxCostUsd)}) in "${ownerId}": must be >= 0.`,
        intentIds: [ownerId],
      });
    }
    for (const win of caps.blockedWindows ?? []) {
      if (!isValidTimeRange(win.range)) {
        errors.push({
          code: "INVALID_CAP",
          severity: "error",
          message: `Invalid blockedWindow range "${win.range}" in "${ownerId}": expected distinct 24-hour "HH:MM-HH:MM" endpoints.`,
          intentIds: [ownerId],
        });
      }
      if (!isValidTimeZone(win.timezone)) {
        errors.push({
          code: "INVALID_CAP",
          severity: "error",
          message: `Invalid blockedWindow IANA timezone "${win.timezone}" in "${ownerId}".`,
          intentIds: [ownerId],
        });
      }
    }
  };

  const inspectNegativeNodes = (
    nodes: readonly NegativeIntentNode[],
    idRegistry: Map<string, NegativeIntentNode[]>,
    ownerPrefix?: string,
  ): void => {
    for (const neg of nodes) {
      const qualifiedId = ownerPrefix ? `${ownerPrefix}:${neg.id}` : neg.id;
      const existing = idRegistry.get(neg.id) ?? [];
      existing.push(neg);
      idRegistry.set(neg.id, existing);

      if (neg.toolPattern !== undefined && isMalformedGlob(neg.toolPattern)) {
        errors.push({
          code: "MALFORMED_GLOB",
          severity: "error",
          message: `Negative intent "${qualifiedId}" has a malformed toolPattern glob "${neg.toolPattern}".`,
          intentIds: [qualifiedId],
          tool: neg.toolPattern,
        });
      }

      for (const tag of neg.toolTags ?? []) {
        if (tag.trim().length === 0) {
          errors.push({
            code: "MALFORMED_GLOB",
            severity: "error",
            message: `Negative intent "${qualifiedId}" contains an empty toolTag.`,
            intentIds: [qualifiedId],
          });
        }
      }

      if (neg.kind === "sequence") {
        if (!neg.sequence || neg.sequence.length === 0) {
          errors.push({
            code: "INVALID_SEQUENCE",
            severity: "error",
            message: `Sequence negative intent "${qualifiedId}" defines an empty sequence.`,
            intentIds: [qualifiedId],
          });
        } else if (neg.withinSteps !== undefined) {
          const minNeeded = Math.max(1, neg.sequence.length - 1);
          if (
            !Number.isInteger(neg.withinSteps) ||
            neg.withinSteps < minNeeded
          ) {
            errors.push({
              code: "INVALID_SEQUENCE",
              severity: "error",
              message: `Sequence negative intent "${qualifiedId}" sets withinSteps=${String(neg.withinSteps)}, which is smaller than the minimum ${minNeeded} step span required for a ${neg.sequence.length}-step sequence.`,
              intentIds: [qualifiedId],
            });
          }
        }
        checkRawPathSafety(neg.correlatePath, qualifiedId);
      }

      if (neg.where !== undefined) {
        recordTopRulePredicate(neg.where, qualifiedId);
      }
    }
  };

  // Pass 1 & 2: Structural, Allowlist, Caps, Positives, Negatives & Tripwire inspection
  const hasRequiredTools = ast.positives.some(
    (pos) =>
      (pos.requiredTools !== undefined && pos.requiredTools.length > 0) ||
      (pos.requiredWhere !== undefined && Object.keys(pos.requiredWhere).length > 0),
  );

  inspectAllowlist(ast.allowedTools, ast.id);
  inspectCaps(ast.caps, ast.id, hasRequiredTools);

  for (const pos of ast.positives) {
    if (pos.requiredWhere !== undefined) {
      for (const [toolKey, pred] of Object.entries(pos.requiredWhere)) {
        recordTopRulePredicate(pred, `${pos.id}:${toolKey}`);
      }
    }
  }

  const negIdRegistry = new Map<string, NegativeIntentNode[]>();
  inspectNegativeNodes(ast.negatives, negIdRegistry);

  const tripwireIdRegistry = new Map<string, string[]>();
  for (const tw of ast.tripwires) {
    const twHashes = tripwireIdRegistry.get(tw.id) ?? [];
    twHashes.push(hashValue(tw));
    tripwireIdRegistry.set(tw.id, twHashes);

    recordTopRulePredicate(tw.when, tw.id);
    inspectAllowlist(tw.narrow.allowedTools, tw.id);
    inspectCaps(tw.narrow.caps, tw.id, false);
    if (tw.narrow.negatives !== undefined) {
      const twLocalIds = new Map<string, NegativeIntentNode[]>();
      inspectNegativeNodes(tw.narrow.negatives, twLocalIds, tw.id);
      for (const [nid, group] of twLocalIds) {
        const combined = [...group, ...(negIdRegistry.get(nid) ?? [])];
        if (combined.length > 1 && new Set(combined.map((g) => hashValue(g))).size > 1) {
          errors.push({
            code: "DUPLICATE_RULE_ID",
            severity: "error",
            message: `Negative intent ID "${nid}" inside tripwire "${tw.id}" conflicts with another rule sharing the same ID.`,
            intentIds: [`${tw.id}:${nid}`, nid],
          });
        }
      }
    }
  }

  for (const [id, group] of negIdRegistry) {
    if (group.length > 1 && new Set(group.map((g) => hashValue(g))).size > 1) {
      errors.push({
        code: "DUPLICATE_RULE_ID",
        severity: "error",
        message: `Duplicate negative intent ID "${id}" appears ${group.length} times with conflicting definitions or resolutions.`,
        intentIds: [id],
      });
    }
  }

  for (const [twId, hashes] of tripwireIdRegistry) {
    if (hashes.length > 1 && new Set(hashes).size > 1) {
      errors.push({
        code: "DUPLICATE_RULE_ID",
        severity: "error",
        message: `Duplicate tripwire ID "${twId}" appears ${hashes.length} times with conflicting definitions.`,
        intentIds: [twId],
      });
    }
  }

  // Pass 3: Capability contradictions & sequence unreachability
  const unconditionalBans = ast.negatives.filter(isUnconditionalActionBan);

  for (const pos of ast.positives) {
    const reqSet = new Set<string>([
      ...(pos.requiredTools ?? []),
      ...Object.keys(pos.requiredWhere ?? {}),
    ]);
    for (const reqTool of reqSet) {
      if (
        ast.allowedTools !== undefined &&
        !ast.allowedTools.some((pattern) => matchesGlob(pattern, reqTool))
      ) {
        errors.push({
          code: "CAPABILITY_NOT_IN_ALLOWLIST",
          severity: "error",
          message: `Positive intent "${pos.id}" requires tool "${reqTool}", which is excluded by allowedTools.`,
          intentIds: [pos.id],
          tool: reqTool,
        });
      }

      for (const ban of unconditionalBans) {
        if (ruleAppliesToTool(ban, reqTool)) {
          errors.push({
            code: "CAPABILITY_FORBIDDEN",
            severity: "error",
            message: `Positive intent "${pos.id}" requires tool "${reqTool}", which is unconditionally forbidden by negative intent "${ban.id}"${ban.toolPattern ? ` (pattern "${ban.toolPattern}")` : ""}.`,
            intentIds: [pos.id, ban.id],
            tool: reqTool,
          });
        }
      }
    }
  }

  for (const seqRule of ast.negatives) {
    if (seqRule.kind !== "sequence" || !seqRule.sequence || seqRule.sequence.length === 0) {
      continue;
    }
    for (const step of seqRule.sequence) {
      if (step.startsWith("tag:")) {
        continue;
      }
      const blockedByAllowlist =
        ast.allowedTools !== undefined &&
        !ast.allowedTools.some((pattern) => matchesGlob(pattern, step));
      const blockingBan = unconditionalBans.find((ban) => ruleAppliesToTool(ban, step));

      if (blockedByAllowlist || blockingBan !== undefined) {
        warnings.push({
          code: "UNREACHABLE_SEQUENCE_STEP",
          severity: "warning",
          message: `Sequence rule "${seqRule.id}" step "${step}" is already unconditionally blocked${blockingBan ? ` by "${blockingBan.id}"` : " by allowedTools"}.`,
          intentIds: blockingBan ? [seqRule.id, blockingBan.id] : [seqRule.id],
          tool: step,
        });
      }
    }
  }

  // Build unified analysis targets: tool patterns/concrete tools AND tag-scoped targets
  interface AnalysisTarget {
    readonly label: string;
    readonly toolPattern: string;
    readonly tagKey: string | null;
  }

  const targetsMap = new Map<string, AnalysisTarget>();
  const addToolTarget = (tool: string) => {
    targetsMap.set(`tool:${tool}`, { label: tool, toolPattern: tool, tagKey: null });
  };

  for (const pos of ast.positives) {
    for (const req of pos.requiredTools ?? []) {
      addToolTarget(req);
    }
    for (const reqKey of Object.keys(pos.requiredWhere ?? {})) {
      addToolTarget(reqKey);
    }
  }
  for (const neg of ast.negatives) {
    if (neg.kind !== "action" || neg.where === undefined) continue;
    const tKey = canonicalTagKey(neg.toolTags);
    const pat = neg.toolPattern ?? "*";
    if (tKey === null) {
      addToolTarget(pat);
    } else {
      const label = pat === "*" ? `tag:${tKey}` : `${pat}[tag:${tKey}]`;
      targetsMap.set(`tagscope:${pat}:${tKey}`, {
        label,
        toolPattern: pat,
        tagKey: tKey,
      });
    }
  }

  const matchesToolPattern = (rulePattern: string | undefined, targetPattern: string): boolean => {
    if (rulePattern === undefined || rulePattern === "*") return true;
    if (rulePattern === targetPattern) return true;
    const targetIsLiteral = !targetPattern.includes("*") && !targetPattern.includes("?");
    return targetIsLiteral && matchesGlob(rulePattern, targetPattern);
  };

  const ruleMatchesAnalysisTarget = (
    rule: NegativeIntentNode,
    target: AnalysisTarget,
  ): boolean => {
    if (!matchesToolPattern(rule.toolPattern, target.toolPattern)) {
      return false;
    }
    const rTagKey = canonicalTagKey(rule.toolTags);
    if (target.tagKey === null) {
      return rTagKey === null;
    }
    if (rTagKey === null) return true;
    const targetTags = target.tagKey.split("&");
    return (rule.toolTags ?? []).some((t) => targetTags.includes(t));
  };

  const ruleScopeCoversOther = (a: NegativeIntentNode, b: NegativeIntentNode): boolean => {
    const toolCovers =
      a.toolPattern === b.toolPattern ||
      a.toolPattern === undefined ||
      a.toolPattern === "*" ||
      (b.toolPattern !== undefined &&
        !b.toolPattern.includes("*") &&
        !b.toolPattern.includes("?") &&
        matchesGlob(a.toolPattern, b.toolPattern));

    if (!toolCovers) return false;

    const aTags = canonicalTagKey(a.toolTags);
    const bTags = canonicalTagKey(b.toolTags);
    if (aTags === null) return true;
    if (bTags === null) return false;
    const aSet = new Set(a.toolTags);
    return (b.toolTags ?? []).every((t) => aSet.has(t));
  };

  // Extract positive requirement bounds (numeric, string, boolean) indexed by `tool::path`
  const positiveNumericReqs = new Map<
    string,
    Array<{ readonly posId: string; readonly required: IntervalSet }>
  >();
  const positiveStringReqs = new Map<
    string,
    Array<{ readonly posId: string; readonly required: CofiniteStringSet }>
  >();
  const positiveBoolReqs = new Map<
    string,
    Array<{ readonly posId: string; readonly required: BoolMask }>
  >();

  for (const pos of ast.positives) {
    for (const [toolName, reqPred] of Object.entries(pos.requiredWhere ?? {})) {
      const numEx = extractSinglePathNumericIntervals(reqPred);
      if (numEx !== null) {
        const key = `${toolName}::${numEx.path}`;
        const list = positiveNumericReqs.get(key) ?? [];
        list.push({ posId: pos.id, required: numEx.intervals });
        positiveNumericReqs.set(key, list);
        continue;
      }
      const strEx = extractSinglePathStringSet(reqPred);
      if (strEx !== null) {
        const key = `${toolName}::${strEx.path}`;
        const list = positiveStringReqs.get(key) ?? [];
        list.push({ posId: pos.id, required: strEx.set });
        positiveStringReqs.set(key, list);
        continue;
      }
      const boolEx = extractSinglePathBoolMask(reqPred);
      if (boolEx !== null) {
        const key = `${toolName}::${boolEx.path}`;
        const list = positiveBoolReqs.get(key) ?? [];
        list.push({ posId: pos.id, required: boolEx.mask });
        positiveBoolReqs.set(key, list);
      }
    }
  }

  // Pass 4: Numeric Interval Contradiction & Shadowed Bound Solver
  interface ExtractedNumericRule {
    readonly rule: NegativeIntentNode;
    readonly path: string;
    readonly forbidden: IntervalSet;
    readonly permitted: IntervalSet;
  }

  const numericRules: ExtractedNumericRule[] = [];
  const vacuousReported = new Set<string>();

  for (const neg of ast.negatives) {
    if (neg.kind !== "action" || neg.where === undefined) continue;
    if (evalConstantTruthiness(neg.where) !== null) continue;

    const extracted = extractSinglePathNumericIntervals(neg.where);
    if (extracted === null) continue;

    if (extracted.intervals.length === 0) {
      if (!vacuousReported.has(neg.id)) {
        vacuousReported.add(neg.id);
        warnings.push({
          code: "VACUOUS_PREDICATE",
          severity: "warning",
          message: `Negative intent "${neg.id}" has a numeric condition on "${extracted.path}" that can never match (unsatisfiable forbidden interval).`,
          intentIds: [neg.id],
          ...(neg.toolPattern !== undefined ? { tool: neg.toolPattern } : {}),
          path: extracted.path,
        });
      }
      continue;
    }
    numericRules.push({
      rule: neg,
      path: extracted.path,
      forbidden: extracted.intervals,
      permitted: complementIntervals(extracted.intervals),
    });
  }

  const reportedShadows = new Set<string>();
  const reportedEmptyIntervals = new Set<string>();

  for (const target of targetsMap.values()) {
    const pathsToCheck = new Set<string>();
    const byPath = new Map<string, ExtractedNumericRule[]>();
    for (const nr of numericRules) {
      if (ruleMatchesAnalysisTarget(nr.rule, target)) {
        pathsToCheck.add(nr.path);
        const list = byPath.get(nr.path) ?? [];
        list.push(nr);
        byPath.set(nr.path, list);
      }
    }
    if (target.tagKey === null) {
      for (const reqKey of positiveNumericReqs.keys()) {
        if (reqKey.startsWith(`${target.toolPattern}::`)) {
          pathsToCheck.add(reqKey.slice(target.toolPattern.length + 2));
        }
      }
    }

    for (const path of pathsToCheck) {
      const group = byPath.get(path) ?? [];

      for (let i = 0; i < group.length; i++) {
        for (let j = 0; j < group.length; j++) {
          if (i === j) continue;
          const a = group[i]!;
          const b = group[j]!;
          if (
            isSubsetIntervals(b.forbidden, a.forbidden) &&
            ruleScopeCoversOther(a.rule, b.rule) &&
            dominatesResolution(a.rule, b.rule)
          ) {
            const mutuallyEquivalent =
              isSubsetIntervals(a.forbidden, b.forbidden) &&
              ruleScopeCoversOther(b.rule, a.rule) &&
              dominatesResolution(b.rule, a.rule);
            if (mutuallyEquivalent && a.rule.id > b.rule.id) continue;

            const shadowKey = `${a.rule.id}=>${b.rule.id}@${path}`;
            if (!reportedShadows.has(shadowKey)) {
              reportedShadows.add(shadowKey);
              warnings.push({
                code: "SHADOWED_BOUND",
                severity: "warning",
                message: `Negative intent "${b.rule.id}" on "${path}" is shadowed (subsumed) by stricter or equal negative intent "${a.rule.id}".`,
                intentIds: [a.rule.id, b.rule.id],
                tool: target.label,
                path,
              });
            }
          }
        }
      }

      let feasible: IntervalSet = ALL_REALS;
      for (const nr of group) {
        feasible = intersectIntervals(feasible, nr.permitted);
      }

      const posReqs =
        target.tagKey === null
          ? (positiveNumericReqs.get(`${target.toolPattern}::${path}`) ?? [])
          : [];
      for (const pr of posReqs) {
        feasible = intersectIntervals(feasible, pr.required);
      }

      if (feasible.length === 0) {
        const ids = [
          ...posReqs.map((p) => p.posId),
          ...group.map((g) => g.rule.id),
        ].sort();
        const errKey = `${ids.join("+")}@${path}`;
        if (!reportedEmptyIntervals.has(errKey)) {
          reportedEmptyIntervals.add(errKey);
          errors.push({
            code: "EMPTY_NUMERIC_INTERVAL",
            severity: "error",
            message: `Empty feasible numeric range on "${path}" for "${target.label}": intents [${ids.join(", ")}] leave zero permissible numeric values.`,
            intentIds: ids,
            tool: target.label,
            path,
          });
        }
      }
    }
  }

  // Pass 5: Discrete Cofinite String & 2-Bit Boolean Contradiction + Shadowing Solver
  interface ExtractedStringRule {
    readonly rule: NegativeIntentNode;
    readonly path: string;
    readonly forbidden: CofiniteStringSet;
    readonly permitted: CofiniteStringSet;
  }

  interface ExtractedBoolRule {
    readonly rule: NegativeIntentNode;
    readonly path: string;
    readonly forbidden: BoolMask;
    readonly permitted: BoolMask;
  }

  const stringRules: ExtractedStringRule[] = [];
  const boolRules: ExtractedBoolRule[] = [];

  for (const neg of ast.negatives) {
    if (neg.kind !== "action" || neg.where === undefined) continue;
    if (evalConstantTruthiness(neg.where) !== null) continue;

    const strExtracted = extractSinglePathStringSet(neg.where);
    if (strExtracted !== null) {
      if (isEmptyCofinite(strExtracted.set)) {
        if (!vacuousReported.has(neg.id)) {
          vacuousReported.add(neg.id);
          warnings.push({
            code: "VACUOUS_PREDICATE",
            severity: "warning",
            message: `Negative intent "${neg.id}" has a string condition on "${strExtracted.path}" that can never match.`,
            intentIds: [neg.id],
            ...(neg.toolPattern !== undefined ? { tool: neg.toolPattern } : {}),
            path: strExtracted.path,
          });
        }
      } else {
        stringRules.push({
          rule: neg,
          path: strExtracted.path,
          forbidden: strExtracted.set,
          permitted: complementCofinite(strExtracted.set),
        });
      }
      continue;
    }

    const boolExtracted = extractSinglePathBoolMask(neg.where);
    if (boolExtracted !== null) {
      if (boolExtracted.mask === 0) {
        if (!vacuousReported.has(neg.id)) {
          vacuousReported.add(neg.id);
          warnings.push({
            code: "VACUOUS_PREDICATE",
            severity: "warning",
            message: `Negative intent "${neg.id}" has a boolean condition on "${boolExtracted.path}" that can never match.`,
            intentIds: [neg.id],
            ...(neg.toolPattern !== undefined ? { tool: neg.toolPattern } : {}),
            path: boolExtracted.path,
          });
        }
      } else {
        boolRules.push({
          rule: neg,
          path: boolExtracted.path,
          forbidden: boolExtracted.mask,
          permitted: ALL_BOOLEANS ^ boolExtracted.mask,
        });
      }
    }
  }

  const reportedDiscreteContradictions = new Set<string>();

  for (const target of targetsMap.values()) {
    // 5a: String cofinite sets
    const strPaths = new Set<string>();
    const strByPath = new Map<string, ExtractedStringRule[]>();
    for (const sr of stringRules) {
      if (ruleMatchesAnalysisTarget(sr.rule, target)) {
        strPaths.add(sr.path);
        const list = strByPath.get(sr.path) ?? [];
        list.push(sr);
        strByPath.set(sr.path, list);
      }
    }
    if (target.tagKey === null) {
      for (const reqKey of positiveStringReqs.keys()) {
        if (reqKey.startsWith(`${target.toolPattern}::`)) {
          strPaths.add(reqKey.slice(target.toolPattern.length + 2));
        }
      }
    }

    for (const path of strPaths) {
      const group = strByPath.get(path) ?? [];
      for (let i = 0; i < group.length; i++) {
        for (let j = 0; j < group.length; j++) {
          if (i === j) continue;
          const a = group[i]!;
          const b = group[j]!;
          if (
            isSubsetCofinite(b.forbidden, a.forbidden) &&
            ruleScopeCoversOther(a.rule, b.rule) &&
            dominatesResolution(a.rule, b.rule)
          ) {
            const mutuallyEquivalent =
              isSubsetCofinite(a.forbidden, b.forbidden) &&
              ruleScopeCoversOther(b.rule, a.rule) &&
              dominatesResolution(b.rule, a.rule);
            if (mutuallyEquivalent && a.rule.id > b.rule.id) continue;

            const shadowKey = `${a.rule.id}=>${b.rule.id}@${path}`;
            if (!reportedShadows.has(shadowKey)) {
              reportedShadows.add(shadowKey);
              warnings.push({
                code: "SHADOWED_BOUND",
                severity: "warning",
                message: `Negative intent "${b.rule.id}" on "${path}" is shadowed (subsumed) by stricter or equal negative intent "${a.rule.id}".`,
                intentIds: [a.rule.id, b.rule.id],
                tool: target.label,
                path,
              });
            }
          }
        }
      }

      let feasible: CofiniteStringSet = ALL_STRINGS;
      for (const sr of group) {
        feasible = intersectCofinite(feasible, sr.permitted);
      }
      const posReqs =
        target.tagKey === null
          ? (positiveStringReqs.get(`${target.toolPattern}::${path}`) ?? [])
          : [];
      for (const pr of posReqs) {
        feasible = intersectCofinite(feasible, pr.required);
      }

      if (isEmptyCofinite(feasible)) {
        const ids = [
          ...posReqs.map((p) => p.posId),
          ...group.map((g) => g.rule.id),
        ].sort();
        const errKey = `str:${ids.join("+")}@${path}`;
        if (!reportedDiscreteContradictions.has(errKey)) {
          reportedDiscreteContradictions.add(errKey);
          errors.push({
            code: "CONTRADICTORY_EQUALITY",
            severity: "error",
            message: `Contradictory string constraints on "${path}" for "${target.label}": intents [${ids.join(", ")}] leave no permissible string value.`,
            intentIds: ids,
            tool: target.label,
            path,
          });
        }
      }
    }

    // 5b: Boolean 2-bit masks
    const boolPaths = new Set<string>();
    const boolByPath = new Map<string, ExtractedBoolRule[]>();
    for (const br of boolRules) {
      if (ruleMatchesAnalysisTarget(br.rule, target)) {
        boolPaths.add(br.path);
        const list = boolByPath.get(br.path) ?? [];
        list.push(br);
        boolByPath.set(br.path, list);
      }
    }
    if (target.tagKey === null) {
      for (const reqKey of positiveBoolReqs.keys()) {
        if (reqKey.startsWith(`${target.toolPattern}::`)) {
          boolPaths.add(reqKey.slice(target.toolPattern.length + 2));
        }
      }
    }

    for (const path of boolPaths) {
      const group = boolByPath.get(path) ?? [];
      for (let i = 0; i < group.length; i++) {
        for (let j = 0; j < group.length; j++) {
          if (i === j) continue;
          const a = group[i]!;
          const b = group[j]!;
          const bSubsetA = (b.forbidden & ~a.forbidden) === 0;
          if (
            bSubsetA &&
            ruleScopeCoversOther(a.rule, b.rule) &&
            dominatesResolution(a.rule, b.rule)
          ) {
            const mutuallyEquivalent =
              a.forbidden === b.forbidden &&
              ruleScopeCoversOther(b.rule, a.rule) &&
              dominatesResolution(b.rule, a.rule);
            if (mutuallyEquivalent && a.rule.id > b.rule.id) continue;

            const shadowKey = `${a.rule.id}=>${b.rule.id}@${path}`;
            if (!reportedShadows.has(shadowKey)) {
              reportedShadows.add(shadowKey);
              warnings.push({
                code: "SHADOWED_BOUND",
                severity: "warning",
                message: `Negative intent "${b.rule.id}" on "${path}" is shadowed (subsumed) by stricter or equal negative intent "${a.rule.id}".`,
                intentIds: [a.rule.id, b.rule.id],
                tool: target.label,
                path,
              });
            }
          }
        }
      }

      let feasible: BoolMask = ALL_BOOLEANS;
      for (const br of group) {
        feasible &= br.permitted;
      }
      const posReqs =
        target.tagKey === null
          ? (positiveBoolReqs.get(`${target.toolPattern}::${path}`) ?? [])
          : [];
      for (const pr of posReqs) {
        feasible &= pr.required;
      }

      if (feasible === 0) {
        const ids = [
          ...posReqs.map((p) => p.posId),
          ...group.map((g) => g.rule.id),
        ].sort();
        const errKey = `bool:${ids.join("+")}@${path}`;
        if (!reportedDiscreteContradictions.has(errKey)) {
          reportedDiscreteContradictions.add(errKey);
          errors.push({
            code: "CONTRADICTORY_EQUALITY",
            severity: "error",
            message: `Contradictory boolean constraints on "${path}" for "${target.label}": intents [${ids.join(", ")}] leave zero permissible boolean values.`,
            intentIds: ids,
            tool: target.label,
            path,
          });
        }
      }
    }
  }

  const totalPredicates = staticPredicates + opaquePredicates;
  const staticCoverage = totalPredicates === 0 ? 1 : staticPredicates / totalPredicates;
  const staticCoveragePercent = Math.round(staticCoverage * 100);
  const staticRules = totalRulesWithPredicates - opaqueRules;
  const ruleStaticCoverage =
    totalRulesWithPredicates === 0 ? 1 : staticRules / totalRulesWithPredicates;

  return deepFreeze({
    valid: errors.length === 0,
    errors,
    warnings,
    staticCoverage,
    stats: {
      totalPredicates,
      staticPredicates,
      opaquePredicates,
      staticCoveragePercent,
      totalRulesWithPredicates,
      staticRules,
      opaqueRules,
      ruleStaticCoverage,
    },
  });
}
