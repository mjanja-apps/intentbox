import type {
  AnyIntentBox,
  IntentBoxAST,
  NegativeIntentNode,
  Resolution,
  TripwireNode,
} from "./types.js";
import { matchesGlob } from "../runtime/evaluator.js";

const FNV_OFFSET_BASIS_64 = 0xcbf29ce484222325n;
const FNV_PRIME_64 = 0x100000001b3n;
const FNV_MASK_64 = 0xffffffffffffffffn;

const RESOLUTION_SEVERITY: Readonly<Record<Resolution, number>> = {
  rebound: 1,
  escalate: 2,
  abort: 3,
};

/**
 * Pure JS 64-bit FNV-1a hash returning a 16-character hex digest.
 * Runs identically across Node, Bun, Deno, Workers, and browsers without node:crypto.
 */
export function fnv1a64(input: string): string {
  let hash = FNV_OFFSET_BASIS_64;
  // Encode as UTF-8 bytes so the fingerprint is stable across languages (Rust,
  // Python, Go) that hash the raw UTF-8 octets of the canonical JSON.
  const bytes = typeof TextEncoder === "function" ? new TextEncoder().encode(input) : null;
  if (bytes !== null) {
    for (let i = 0; i < bytes.length; i++) {
      hash ^= BigInt(bytes[i]!);
      hash = (hash * FNV_PRIME_64) & FNV_MASK_64;
    }
    return hash.toString(16).padStart(16, "0");
  }
  for (let i = 0; i < input.length; i++) {
    const code = input.charCodeAt(i);
    const lo = BigInt(code & 0xff);
    const hi = BigInt((code >>> 8) & 0xff);
    hash ^= lo;
    hash = (hash * FNV_PRIME_64) & FNV_MASK_64;
    if (hi !== 0n) {
      hash ^= hi;
      hash = (hash * FNV_PRIME_64) & FNV_MASK_64;
    }
  }
  return hash.toString(16).padStart(16, "0");
}

/**
 * Recursively sorts plain-object keys lexicographically and strips undefined properties
 * to produce deterministic JSON representations.
 */
export function canonicalizeValue(value: unknown): unknown {
  if (value === null || typeof value !== "object") {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => canonicalizeValue(item));
  }
  const record = value as Record<string, unknown>;
  const sortedKeys = Object.keys(record).sort();
  const out: Record<string, unknown> = {};
  for (const key of sortedKeys) {
    const prop = record[key];
    if (prop !== undefined && typeof prop !== "function" && typeof prop !== "symbol") {
      out[key] = canonicalizeValue(prop);
    }
  }
  return out;
}

export function canonicalStringify(value: unknown): string {
  return JSON.stringify(canonicalizeValue(value));
}

export function hashValue(value: unknown): string {
  return fnv1a64(canonicalStringify(value));
}

/**
 * Produces a canonicalized, order-normalized copy of an IntentBoxAST so structurally
 * equivalent boxes produce identical serializations and hashes.
 */
export function normalizeAST(ast: IntentBoxAST): IntentBoxAST {
  const sortedParentIds = [...new Set(ast.parentIds)].sort();
  const sortedAllowed =
    ast.allowedTools !== undefined ? [...new Set(ast.allowedTools)].sort() : undefined;

  const sortByCanonicalHash = <T>(items: readonly T[]): T[] => {
    const seen = new Map<string, T>();
    for (const item of items) {
      seen.set(hashValue(item), item);
    }
    return [...seen.entries()]
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
      .map(([, item]) => canonicalizeValue(item) as T);
  };

  const normalizedWindows =
    ast.caps.blockedWindows !== undefined
      ? sortByCanonicalHash(ast.caps.blockedWindows)
      : undefined;

  const caps = {
    ...(ast.caps.maxToolCalls !== undefined ? { maxToolCalls: ast.caps.maxToolCalls } : {}),
    ...(ast.caps.maxCostUsd !== undefined ? { maxCostUsd: ast.caps.maxCostUsd } : {}),
    ...(ast.caps.ttlMs !== undefined ? { ttlMs: ast.caps.ttlMs } : {}),
    ...(normalizedWindows !== undefined ? { blockedWindows: normalizedWindows } : {}),
  };

  return deepFreeze({
    version: "0.1",
    id: ast.id,
    parentIds: sortedParentIds,
    ...(sortedAllowed !== undefined ? { allowedTools: sortedAllowed } : {}),
    positives: sortByCanonicalHash(ast.positives),
    negatives: sortByCanonicalHash(ast.negatives),
    tripwires: sortByCanonicalHash(ast.tripwires),
    caps,
    preferences: sortByCanonicalHash(ast.preferences),
  });
}

export function deepFreeze<T>(obj: T): T {
  if (obj === null || typeof obj !== "object") {
    return obj;
  }
  Object.freeze(obj);
  for (const key of Object.keys(obj as Record<string, unknown>)) {
    const val = (obj as Record<string, unknown>)[key];
    if (val !== null && typeof val === "object" && !Object.isFrozen(val)) {
      deepFreeze(val);
    }
  }
  return obj;
}

export function toAST(boxOrAst: AnyIntentBox | IntentBoxAST): IntentBoxAST {
  const raw = "toAST" in boxOrAst ? boxOrAst.toAST() : boxOrAst;
  return normalizeAST(raw);
}

export function serializeAST(boxOrAst: AnyIntentBox | IntentBoxAST): string {
  return canonicalStringify(toAST(boxOrAst));
}

export function fromAST(input: string | unknown): IntentBoxAST {
  const parsed: unknown = typeof input === "string" ? JSON.parse(input) : input;
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new TypeError("Invalid IntentBoxAST: expected a JSON object.");
  }
  const obj = parsed as Record<string, unknown>;
  if (obj["version"] !== "0.1") {
    throw new TypeError(`Unsupported IntentBoxAST version: ${String(obj["version"])}`);
  }
  if (typeof obj["id"] !== "string" || obj["id"].length === 0) {
    throw new TypeError("Invalid IntentBoxAST: 'id' must be a non-empty string.");
  }
  if (!Array.isArray(obj["parentIds"])) {
    throw new TypeError("Invalid IntentBoxAST: 'parentIds' must be an array.");
  }
  if (!Array.isArray(obj["positives"]) || !Array.isArray(obj["negatives"])) {
    throw new TypeError("Invalid IntentBoxAST: 'positives' and 'negatives' must be arrays.");
  }
  if (!Array.isArray(obj["tripwires"]) || !Array.isArray(obj["preferences"])) {
    throw new TypeError("Invalid IntentBoxAST: 'tripwires' and 'preferences' must be arrays.");
  }
  if (obj["caps"] === null || typeof obj["caps"] !== "object" || Array.isArray(obj["caps"])) {
    throw new TypeError("Invalid IntentBoxAST: 'caps' must be an object.");
  }
  return normalizeAST(obj as unknown as IntentBoxAST);
}

export function hashAST(ast: IntentBoxAST): string {
  return fnv1a64(canonicalStringify(normalizeAST(ast)));
}

export function hashBox(box: AnyIntentBox): string {
  return hashAST(box.ast);
}

function resolutionSeverity(r: Resolution): number {
  return RESOLUTION_SEVERITY[r];
}

/**
 * Compares two versions of the same negative intent node and returns a widening
 * reason string if `newNode` relaxes (or ambiguously changes) `oldNode`, or `null`
 * if the change is provably a tightening or a no-op. When static analysis cannot
 * prove tightening (e.g. arbitrary `where` predicate rewrites), the modification is
 * treated as potentially widened.
 */
function compareNegativeNodeWiden(
  oldNode: NegativeIntentNode,
  newNode: NegativeIntentNode,
): string | null {
  // Resolution weakening.
  if (
    resolutionSeverity(newNode.resolution) < resolutionSeverity(oldNode.resolution)
  ) {
    return `weakened resolution from "${oldNode.resolution}" to "${newNode.resolution}"`;
  }
  if (
    oldNode.resolution === "rebound" &&
    newNode.resolution === "rebound" &&
    (newNode.maxRebounds ?? 2) > (oldNode.maxRebounds ?? 2)
  ) {
    return `raised maxRebounds from ${oldNode.maxRebounds ?? 2} to ${newNode.maxRebounds ?? 2}`;
  }

  // `where` weakening: unconditional (no where) → conditional is tightening, not widening.
  // Conditional → unconditional is widening. Both present → can't prove tightening.
  if (oldNode.where !== undefined && newNode.where === undefined) {
    return `removed conditional predicate where (became unconditional ban)`;
  }
  if (oldNode.where !== undefined && newNode.where !== undefined) {
    return `modified where predicate (cannot prove tightening)`;
  }

  // toolPattern widening.
  if (oldNode.toolPattern !== undefined && newNode.toolPattern === undefined) {
    return `removed toolPattern restriction`;
  }
  if (
    oldNode.toolPattern !== undefined &&
    newNode.toolPattern !== undefined &&
    oldNode.toolPattern !== newNode.toolPattern
  ) {
    const oldIsWild = oldNode.toolPattern === "*";
    const newIsWild = newNode.toolPattern === "*";
    if (!oldIsWild && newIsWild) {
      return `widened toolPattern from "${oldNode.toolPattern}" to "*"`;
    }
    if (oldIsWild && !newIsWild) {
      return null; // wildcard → specific is narrowing, not widening
    }
    // Any other pattern rewrite: cannot prove tightening.
    return `changed toolPattern from "${oldNode.toolPattern}" to "${newNode.toolPattern}"`;
  }

  // toolTags: removing tags broadens which tools the rule applies to → widening.
  const oldTags = oldNode.toolTags ?? [];
  const newTags = newNode.toolTags ?? [];
  if (oldTags.length > 0 && newTags.length === 0) {
    return `removed toolTags (${oldTags.join(",")}), broadening rule scope`;
  }
  const oldTagSet = new Set(oldTags);
  const newTagSet = new Set(newTags);
  const removedTags = oldTags.filter((t) => !newTagSet.has(t));
  if (removedTags.length > 0) {
    return `removed toolTags (${removedTags.join(",")}), broadening rule scope`;
  }

  // dataflowMode: strict → value is weakening.
  if (
    oldNode.dataflowMode === "strict" &&
    newNode.dataflowMode === "value"
  ) {
    return `weakened dataflowMode from "strict" to "value"`;
  }
  if (oldNode.dataflowMode !== newNode.dataflowMode) {
    return `changed dataflowMode from "${String(
      oldNode.dataflowMode,
    )}" to "${String(newNode.dataflowMode)}"`;
  }

  // sequence: fewer steps = easier to trigger → widening.
  const oldSeq = oldNode.sequence ?? [];
  const newSeq = newNode.sequence ?? [];
  if (oldSeq.length > 0 && newSeq.length === 0) {
    return `emptied sequence`;
  }
  if (oldSeq.length > newSeq.length) {
    return `shortened sequence from ${oldSeq.length} to ${newSeq.length} steps`;
  }
  if (oldSeq.length !== newSeq.length) {
    return `modified sequence (cannot prove tightening)`;
  }

  // withinSteps: larger window = easier to trigger → widening.
  if (
    oldNode.withinSteps !== undefined &&
    newNode.withinSteps !== undefined &&
    newNode.withinSteps > oldNode.withinSteps
  ) {
    return `increased withinSteps from ${oldNode.withinSteps} to ${newNode.withinSteps}`;
  }
  if (
    oldNode.withinSteps === undefined &&
    newNode.withinSteps !== undefined
  ) {
    return `added withinSteps ${newNode.withinSteps} (tightening)`;
  }
  if (
    oldNode.withinSteps !== undefined &&
    newNode.withinSteps === undefined
  ) {
    return `removed withinSteps (unbounded sequence)`;
  }

  // correlatePath removal → widening.
  if (oldNode.correlatePath !== undefined && newNode.correlatePath === undefined) {
    return `removed correlatePath`;
  }

  // appliesTo (semantic) removal → widening.
  const oldApplies = oldNode.appliesTo ?? [];
  const newApplies = newNode.appliesTo ?? [];
  if (oldApplies.length > 0 && newApplies.length === 0) {
    return `removed appliesTo (${oldApplies.join(",")}), broadening semantic rule scope`;
  }
  const removedApplies = oldApplies.filter((t) => !newApplies.includes(t));
  if (removedApplies.length > 0) {
    return `removed appliesTo entries (${removedApplies.join(",")}), broadening semantic rule scope`;
  }

  // sourceTag / sinkTag changes → potentially widened.
  if (oldNode.sourceTag !== newNode.sourceTag) {
    return `changed sourceTag from "${String(
      oldNode.sourceTag,
    )}" to "${String(newNode.sourceTag)}"`;
  }
  if (oldNode.sinkTag !== newNode.sinkTag) {
    return `changed sinkTag from "${String(
      oldNode.sinkTag,
    )}" to "${String(newNode.sinkTag)}"`;
  }

  return null;
}

/**
 * Compares two versions of the same tripwire and returns a widening reason if
 * `newTripwire` relaxes `oldTripwire`, or `null` if provably tighter / equal.
 */
function compareTripwireWiden(
  oldTw: TripwireNode,
  newTw: TripwireNode,
): string | null {
  // `when` predicate weakening: unconditional (no where-like) → conditional... tripwires use `when`.
  // If `when` was removed entirely, the tripwire never fires → widening.
  if (oldTw.when !== undefined && newTw.when === undefined) {
    return "removed when predicate (tripwire no longer fires)";
  }
  if (oldTw.when !== undefined && newTw.when !== undefined) {
    // Arbitrary predicate rewrite: cannot prove tightening.
    return "modified when predicate (cannot prove tightening)";
  }

  // narrow.allowedTools removal → widening (tripwire no longer restricts tools).
  const oldAllowed = oldTw.narrow.allowedTools ?? [];
  const newAllowed = newTw.narrow.allowedTools ?? [];
  if (oldAllowed.length > 0 && newAllowed.length === 0) {
    return "removed narrow.allowedTools (tripwire no longer narrows tool scope)";
  }
  const removedAllowed = oldAllowed.filter((t) => !newAllowed.includes(t));
  if (removedAllowed.length > 0) {
    return `removed narrow.allowedTools entries (${removedAllowed.join(",")})`;
  }

  // narrow.negatives removal → widening.
  const oldNegs = oldTw.narrow.negatives ?? [];
  const newNegs = newTw.narrow.negatives ?? [];
  if (oldNegs.length > 0 && newNegs.length === 0) {
    return "removed narrow.negatives (tripwire no longer adds constraints)";
  }

  // narrow.caps relaxation → widening.
  const oldCaps = oldTw.narrow.caps ?? {};
  const newCaps = newTw.narrow.caps ?? {};
  for (const key of ["maxToolCalls", "maxCostUsd", "ttlMs"] as const) {
    const ov = oldCaps[key];
    const nv = newCaps[key];
    if (ov !== undefined && (nv === undefined || nv > ov)) {
      return `relaxed narrow cap "${key}" from ${String(ov)} to ${String(nv ?? "unlimited")}`;
    }
  }

  return null;
}

export interface IntentBoxDiff {
  readonly identical: boolean;
  readonly hashBefore: string;
  readonly hashAfter: string;
  readonly allowlistChanged: boolean;
  readonly addedNegatives: readonly string[];
  readonly removedNegatives: readonly string[];
  readonly modifiedNegatives: readonly string[];
  readonly changedCaps: readonly string[];
  /** True if `after` relaxes any negative intent, allowlist, or quantitative/temporal cap from `before`. */
  readonly privilegeWidened: boolean;
  readonly wideningReasons: readonly string[];
}

export function diffBoxes(
  before: AnyIntentBox | IntentBoxAST,
  after: AnyIntentBox | IntentBoxAST,
): IntentBoxDiff {
  const astA = toAST(before);
  const astB = toAST(after);
  const hashBefore = hashAST(astA);
  const hashAfter = hashAST(astB);

  const negNodeA = new Map<string, NegativeIntentNode>(astA.negatives.map((n) => [n.id, n]));
  const negNodeB = new Map<string, NegativeIntentNode>(astB.negatives.map((n) => [n.id, n]));

  const negHashA = new Map(astA.negatives.map((n) => [n.id, hashValue(n)]));
  const negHashB = new Map(astB.negatives.map((n) => [n.id, hashValue(n)]));

  const addedNegatives: string[] = [];
  const removedNegatives: string[] = [];
  const modifiedNegatives: string[] = [];
  const wideningReasons: string[] = [];

  for (const [id, hB] of negHashB) {
    const hA = negHashA.get(id);
    if (hA === undefined) {
      addedNegatives.push(id);
    } else if (hA !== hB) {
      modifiedNegatives.push(id);
      const oldNode = negNodeA.get(id)!;
      const newNode = negNodeB.get(id)!;
      const reason = compareNegativeNodeWiden(oldNode, newNode);
      if (reason !== null) {
        wideningReasons.push(`Negative intent "${id}" ${reason}`);
      }
    }
  }

  for (const id of negHashA.keys()) {
    if (!negHashB.has(id)) {
      removedNegatives.push(id);
      wideningReasons.push(`Negative intent "${id}" was removed.`);
    }
  }

  // Tripwire comparison: flag removed or modified tripwires unless provably stricter.
  const twMapA = new Map(astA.tripwires.map((t) => [t.id, t]));
  const twMapB = new Map(astB.tripwires.map((t) => [t.id, t]));
  for (const [id, twB] of twMapB) {
    const twA = twMapA.get(id);
    if (twA === undefined) {
      // New tripwire added — not a widening by itself.
      continue;
    }
    if (hashValue(twA) !== hashValue(twB)) {
      const reason = compareTripwireWiden(twA, twB);
      if (reason !== null) {
        wideningReasons.push(`Tripwire "${id}" ${reason}`);
      }
    }
  }
  for (const id of twMapA.keys()) {
    if (!twMapB.has(id)) {
      wideningReasons.push(`Tripwire "${id}" was removed (weakening session contractions).`);
    }
  }

  // Allowlist widening check
  if (astA.allowedTools !== undefined) {
    if (astB.allowedTools === undefined) {
      wideningReasons.push("Explicit allowedTools restriction was removed.");
    } else {
      for (const newTool of astB.allowedTools) {
        const coveredByBefore = astA.allowedTools.some(
          (oldPat) => oldPat === newTool || matchesGlob(oldPat, newTool),
        );
        if (!coveredByBefore) {
          wideningReasons.push(`Allowlist widened with new pattern "${newTool}".`);
        }
      }
    }
  }

  // Numeric & temporal cap widening checks
  const changedCaps: string[] = [];
  for (const key of ["maxToolCalls", "maxCostUsd", "ttlMs"] as const) {
    const valA = astA.caps[key];
    const valB = astB.caps[key];
    if (valA !== valB) {
      changedCaps.push(key);
      if (valA !== undefined && (valB === undefined || valB > valA)) {
        wideningReasons.push(
          `Cap "${key}" relaxed from ${String(valA)} to ${valB === undefined ? "unlimited" : String(valB)}.`,
        );
      }
    }
  }

  if (canonicalStringify(astA.caps.blockedWindows) !== canonicalStringify(astB.caps.blockedWindows)) {
    changedCaps.push("blockedWindows");
    const afterWinHashes = new Set((astB.caps.blockedWindows ?? []).map((w) => hashValue(w)));
    for (const oldWin of astA.caps.blockedWindows ?? []) {
      if (!afterWinHashes.has(hashValue(oldWin))) {
        wideningReasons.push(
          `Blocked operational window "${oldWin.range}" (${oldWin.timezone}) was removed.`,
        );
      }
    }
  }

  const allowlistChanged =
    canonicalStringify(astA.allowedTools) !== canonicalStringify(astB.allowedTools);

  return deepFreeze({
    identical: hashBefore === hashAfter,
    hashBefore,
    hashAfter,
    allowlistChanged,
    addedNegatives: addedNegatives.sort(),
    removedNegatives: removedNegatives.sort(),
    modifiedNegatives: modifiedNegatives.sort(),
    changedCaps,
    privilegeWidened: wideningReasons.length > 0,
    wideningReasons,
  });
}
