import type { IntentBoxAST, PredicateAST } from "./types.js";
import { deepFreeze } from "./canonical.js";
import { FORBIDDEN_PATH_SEGMENTS, validateDotPath } from "../runtime/evaluator.js";
import { hasNestedQuantifiers } from "../runtime/regex-safety.js";

/**
 * Formal Draft 2020-12 JSON Schema for IntentBoxAST v0.1 / v1.0 cross-language portability.
 * Enables Rust, Python, Go, and PHP runtimes to validate serialized IntentBoxes identically.
 */
export const INTENTBOX_AST_JSON_SCHEMA = deepFreeze({
  $schema: "https://json-schema.org/draft/2020-12/schema",
  $id: "https://intentbox.dev/schemas/v0.1/intentbox-ast.schema.json",
  title: "IntentBoxAST",
  description: "Portable Intermediate Representation for IntentBox operational boundaries.",
  type: "object",
  additionalProperties: false,
  required: [
    "version",
    "id",
    "parentIds",
    "positives",
    "negatives",
    "tripwires",
    "caps",
    "preferences",
  ],
  properties: {
    version: { const: "0.1" },
    id: { type: "string", minLength: 1 },
    parentIds: {
      type: "array",
      items: { type: "string", minLength: 1 },
    },
    allowedTools: {
      type: "array",
      items: { type: "string", minLength: 1 },
    },
    positives: {
      type: "array",
      items: { $ref: "#/$defs/PositiveIntentNode" },
    },
    negatives: {
      type: "array",
      items: { $ref: "#/$defs/NegativeIntentNode" },
    },
    tripwires: {
      type: "array",
      items: { $ref: "#/$defs/TripwireNode" },
    },
    caps: { $ref: "#/$defs/IntentCaps" },
    preferences: {
      type: "array",
      items: { $ref: "#/$defs/PreferenceNode" },
    },
  },
  $defs: {
    ScalarValue: {
      oneOf: [{ type: "number" }, { type: "string" }, { type: "boolean" }],
    },
    PredicateAST: {
      oneOf: [
        {
          type: "object",
          additionalProperties: false,
          required: ["op", "path", "value"],
          properties: {
            op: { enum: ["eq", "neq", "gt", "gte", "lt", "lte"] },
            path: { type: "string", minLength: 1 },
            value: { $ref: "#/$defs/ScalarValue" },
          },
        },
        {
          type: "object",
          additionalProperties: false,
          required: ["op", "path", "values"],
          properties: {
            op: { enum: ["in", "notIn"] },
            path: { type: "string", minLength: 1 },
            values: { type: "array", items: { $ref: "#/$defs/ScalarValue" } },
          },
        },
        {
          type: "object",
          additionalProperties: false,
          required: ["op", "path", "pattern"],
          properties: {
            op: { const: "regex" },
            path: { type: "string", minLength: 1 },
            pattern: { type: "string", minLength: 1 },
            flags: { type: "string" },
          },
        },
        {
          type: "object",
          additionalProperties: false,
          required: ["op", "label"],
          properties: {
            op: { const: "tainted" },
            path: { type: "string", minLength: 1 },
            label: { type: "string", minLength: 1 },
          },
        },
        {
          type: "object",
          additionalProperties: false,
          required: ["op", "clauses"],
          properties: {
            op: { enum: ["and", "or"] },
            clauses: { type: "array", items: { $ref: "#/$defs/PredicateAST" } },
          },
        },
        {
          type: "object",
          additionalProperties: false,
          required: ["op", "clause"],
          properties: {
            op: { const: "not" },
            clause: { $ref: "#/$defs/PredicateAST" },
          },
        },
        {
          type: "object",
          additionalProperties: false,
          required: ["op", "id"],
          properties: {
            op: { const: "opaque" },
            id: { type: "string", minLength: 1 },
            description: { type: "string" },
          },
        },
      ],
    },
    PositiveIntentNode: {
      type: "object",
      additionalProperties: false,
      required: ["id", "goal"],
      properties: {
        id: { type: "string", minLength: 1 },
        goal: { type: "string", minLength: 1 },
        requiredTools: {
          type: "array",
          items: { type: "string", minLength: 1 },
        },
        requiredWhere: {
          type: "object",
          additionalProperties: { $ref: "#/$defs/PredicateAST" },
        },
      },
    },
    NegativeIntentNode: {
      type: "object",
      additionalProperties: false,
      required: ["id", "kind", "resolution"],
      properties: {
        id: { type: "string", minLength: 1 },
        kind: { enum: ["action", "sequence", "dataflow", "semantic"] },
        reason: { type: "string" },
        toolPattern: { type: "string", minLength: 1 },
        toolTags: { type: "array", items: { type: "string", minLength: 1 } },
        where: { $ref: "#/$defs/PredicateAST" },
        sequence: { type: "array", items: { type: "string", minLength: 1 } },
        withinSteps: { type: "integer", minimum: 1 },
        correlatePath: { type: "string", minLength: 1 },
        sourceTag: { type: "string", minLength: 1 },
        sinkTag: { type: "string", minLength: 1 },
        dataflowMode: { enum: ["strict", "value"] },
        statement: { type: "string" },
        appliesTo: { type: "array", items: { type: "string", minLength: 1 } },
        resolution: { enum: ["abort", "escalate", "rebound"] },
        maxRebounds: { type: "integer", minimum: 0 },
      },
    },
    BlockedWindow: {
      type: "object",
      additionalProperties: false,
      required: ["range", "timezone"],
      properties: {
        range: { type: "string", pattern: "^\\d{2}:\\d{2}-\\d{2}:\\d{2}$" },
        timezone: { type: "string", minLength: 1 },
      },
    },
    IntentCaps: {
      type: "object",
      additionalProperties: false,
      properties: {
        maxToolCalls: { type: "number", minimum: 0 },
        maxCostUsd: { type: "number", minimum: 0 },
        ttlMs: { type: "number", exclusiveMinimum: 0 },
        blockedWindows: {
          type: "array",
          items: { $ref: "#/$defs/BlockedWindow" },
        },
      },
    },
    TripwireNode: {
      type: "object",
      additionalProperties: false,
      required: ["id", "when", "narrow"],
      properties: {
        id: { type: "string", minLength: 1 },
        when: { $ref: "#/$defs/PredicateAST" },
        narrow: {
          type: "object",
          properties: {
            allowedTools: { type: "array", items: { type: "string" } },
            negatives: { type: "array", items: { $ref: "#/$defs/NegativeIntentNode" } },
            caps: { $ref: "#/$defs/IntentCaps" },
          },
        },
      },
    },
    PreferenceNode: {
      type: "object",
      additionalProperties: false,
      required: ["id", "statement", "weight"],
      properties: {
        id: { type: "string", minLength: 1 },
        kind: { enum: ["prefer", "avoid"] },
        statement: { type: "string" },
        weight: { type: "number" },
      },
    },
  },
});

export interface SchemaValidationResult {
  readonly valid: boolean;
  readonly errors: readonly string[];
}

function isPlainObj(v: unknown): v is Record<string, unknown> {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

function isScalar(v: unknown): boolean {
  return (
    (typeof v === "number" && Number.isFinite(v)) ||
    typeof v === "string" ||
    typeof v === "boolean"
  );
}

const ROOT_ALLOWED_KEYS = new Set([
  "version",
  "id",
  "parentIds",
  "allowedTools",
  "positives",
  "negatives",
  "tripwires",
  "caps",
  "preferences",
]);

const POSITIVE_ALLOWED_KEYS = new Set(["id", "goal", "requiredTools", "requiredWhere"]);
const NEGATIVE_ALLOWED_KEYS = new Set([
  "id",
  "kind",
  "reason",
  "toolPattern",
  "toolTags",
  "where",
  "sequence",
  "withinSteps",
  "correlatePath",
  "sourceTag",
  "sinkTag",
  "dataflowMode",
  "statement",
  "appliesTo",
  "resolution",
  "maxRebounds",
]);
const TRIPWIRE_ALLOWED_KEYS = new Set(["id", "when", "narrow"]);
const NARROW_ALLOWED_KEYS = new Set(["allowedTools", "negatives", "caps"]);
const CAPS_ALLOWED_KEYS = new Set(["maxToolCalls", "maxCostUsd", "ttlMs", "blockedWindows"]);
const BLOCKED_WINDOW_ALLOWED_KEYS = new Set(["range", "timezone"]);
const PREFERENCE_ALLOWED_KEYS = new Set(["id", "kind", "statement", "weight"]);

const BLOCKED_WINDOW_RANGE_RE = /^\d{2}:\d{2}-\d{2}:\d{2}$/;

function rejectUnexpectedKeys(
  obj: Record<string, unknown>,
  allowed: ReadonlySet<string>,
  path: string,
  errors: string[],
): void {
  for (const key of Object.keys(obj)) {
    if (!allowed.has(key)) {
      errors.push(`${path}: unexpected key "${key}".`);
    }
  }
}

function isFiniteNumber(v: unknown): v is number {
  return typeof v === "number" && Number.isFinite(v);
}

function validateBlockedWindow(
  win: unknown,
  path: string,
  errors: string[],
): void {
  if (!isPlainObj(win)) {
    errors.push(`${path}: must be an object.`);
    return;
  }
  rejectUnexpectedKeys(win, BLOCKED_WINDOW_ALLOWED_KEYS, path, errors);
  if (typeof win["range"] !== "string" || !BLOCKED_WINDOW_RANGE_RE.test(win["range"])) {
    errors.push(
      `${path}.range: must be a 24-hour "HH:MM-HH:MM" string with distinct endpoints.`,
    );
  } else {
    const m = win["range"].match(/^(\d{2}):(\d{2})-(\d{2}):(\d{2})$/);
    if (m) {
      const h1 = Number(m[1]!);
      const min1 = Number(m[2]!);
      const h2 = Number(m[3]!);
      const min2 = Number(m[4]!);
      if (h1 > 23 || min1 > 59 || h2 > 23 || min2 > 59 || (h1 === h2 && min1 === min2)) {
        errors.push(
          `${path}.range: must have valid 24-hour endpoints (HH 0-23, MM 0-59) and be distinct.`,
        );
      }
    }
  }
  if (typeof win["timezone"] !== "string" || win["timezone"].length === 0) {
    errors.push(`${path}.timezone: must be a non-empty IANA timezone string.`);
  } else {
    try {
      new Intl.DateTimeFormat(undefined, { timeZone: win["timezone"] });
    } catch {
      errors.push(`${path}.timezone: invalid IANA timezone "${win["timezone"]}".`);
    }
  }
}

function validateCaps(caps: unknown, path: string, errors: string[]): void {
  if (!isPlainObj(caps)) {
    errors.push(`${path}: must be an object.`);
    return;
  }
  rejectUnexpectedKeys(caps, CAPS_ALLOWED_KEYS, path, errors);
  if (caps["maxToolCalls"] !== undefined) {
    if (!isFiniteNumber(caps["maxToolCalls"]) || caps["maxToolCalls"] < 0) {
      errors.push(
        `${path}.maxToolCalls: must be a non-negative finite number.`,
      );
    }
  }
  if (caps["maxCostUsd"] !== undefined) {
    if (!isFiniteNumber(caps["maxCostUsd"]) || caps["maxCostUsd"] < 0) {
      errors.push(`${path}.maxCostUsd: must be >= 0.`);
    }
  }
  if (caps["ttlMs"] !== undefined) {
    if (!isFiniteNumber(caps["ttlMs"]) || caps["ttlMs"] <= 0) {
      errors.push(`${path}.ttlMs: must be a positive finite duration.`);
    }
  }
  if (caps["blockedWindows"] !== undefined) {
    if (!Array.isArray(caps["blockedWindows"])) {
      errors.push(`${path}.blockedWindows: must be an array.`);
    } else {
      caps["blockedWindows"].forEach((win, idx) => {
        validateBlockedWindow(win, `${path}.blockedWindows[${idx}]`, errors);
      });
    }
  }
}

function validateDotPathSafe(pathValue: string, path: string, errors: string[]): void {
  try {
    validateDotPath(pathValue);
  } catch {
    errors.push(`${path}: unsafe or malformed dot path "${pathValue}".`);
  }
}

function validatePreference(
  pref: unknown,
  path: string,
  errors: string[],
): void {
  if (!isPlainObj(pref)) {
    errors.push(`${path}: must be an object.`);
    return;
  }
  rejectUnexpectedKeys(pref, PREFERENCE_ALLOWED_KEYS, path, errors);
  if (typeof pref["id"] !== "string" || pref["id"].length === 0) {
    errors.push(`${path}.id: must be a non-empty string.`);
  }
  if (
    pref["kind"] !== undefined &&
    !["prefer", "avoid"].includes(String(pref["kind"]))
  ) {
    errors.push(`${path}.kind: must be "prefer" or "avoid".`);
  }
  if (typeof pref["statement"] !== "string" || pref["statement"].length === 0) {
    errors.push(`${path}.statement: must be a non-empty string.`);
  }
  if (!isFiniteNumber(pref["weight"])) {
    errors.push(`${path}.weight: must be a finite number.`);
  }
}

/**
 * Validates a PredicateAST node, including dot-path safety (rejecting empty segments
 * and prototype-pollution vectors) and RegExp syntax for `regex` operators.
 */
function validatePredicateSchema(
  pred: unknown,
  path: string,
  errors: string[],
): void {
  if (!isPlainObj(pred) || typeof pred["op"] !== "string") {
    errors.push(`${path}: expected PredicateAST object with string 'op'.`);
    return;
  }
  const op = pred["op"];
  switch (op) {
    case "eq":
    case "neq":
    case "gt":
    case "gte":
    case "lt":
    case "lte": {
      if (typeof pred["path"] !== "string" || pred["path"].length === 0) {
        errors.push(`${path}.path: must be a non-empty string.`);
      } else {
        validateDotPathSafe(pred["path"], `${path}.path`, errors);
      }
      if (!isScalar(pred["value"])) {
        errors.push(`${path}.value: must be a finite number, string, or boolean.`);
      }
      rejectUnexpectedKeys(pred, new Set(["op", "path", "value"]), path, errors);
      break;
    }
    case "in":
    case "notIn": {
      if (typeof pred["path"] !== "string" || pred["path"].length === 0) {
        errors.push(`${path}.path: must be a non-empty string.`);
      } else {
        validateDotPathSafe(pred["path"], `${path}.path`, errors);
      }
      if (!Array.isArray(pred["values"]) || !pred["values"].every(isScalar)) {
        errors.push(`${path}.values: must be an array of scalars.`);
      }
      rejectUnexpectedKeys(pred, new Set(["op", "path", "values"]), path, errors);
      break;
    }
    case "regex": {
      if (typeof pred["path"] !== "string" || pred["path"].length === 0) {
        errors.push(`${path}.path: must be a non-empty string.`);
      } else {
        validateDotPathSafe(pred["path"], `${path}.path`, errors);
      }
      if (typeof pred["pattern"] !== "string" || pred["pattern"].length === 0) {
        errors.push(`${path}.pattern: must be a non-empty string.`);
      } else {
        try {
          new RegExp(pred["pattern"], typeof pred["flags"] === "string" ? pred["flags"] : undefined);
        } catch (err) {
          errors.push(
            `${path}.pattern: invalid regular expression "${
              pred["pattern"]
            }": ${err instanceof Error ? err.message : String(err)}`,
          );
        }
        if (hasNestedQuantifiers(pred["pattern"])) {
          errors.push(
            `${path}.pattern: regex "${pred["pattern"]}" contains repeating quantifier patterns vulnerable to ReDoS.`,
          );
        }
      }
      if (pred["flags"] !== undefined && typeof pred["flags"] !== "string") {
        errors.push(`${path}.flags: must be a string when present.`);
      }
      rejectUnexpectedKeys(
        pred,
        new Set(["op", "path", "pattern", "flags"]),
        path,
        errors,
      );
      break;
    }
    case "tainted": {
      if (typeof pred["label"] !== "string" || pred["label"].length === 0) {
        errors.push(`${path}.label: must be a non-empty string.`);
      }
      if (
        pred["path"] !== undefined &&
        (typeof pred["path"] !== "string" || pred["path"].length === 0)
      ) {
        errors.push(`${path}.path: must be a non-empty string when present.`);
      } else if (typeof pred["path"] === "string") {
        validateDotPathSafe(pred["path"], `${path}.path`, errors);
      }
      rejectUnexpectedKeys(pred, new Set(["op", "label", "path"]), path, errors);
      break;
    }
    case "and":
    case "or": {
      if (!Array.isArray(pred["clauses"])) {
        errors.push(`${path}.clauses: must be an array of PredicateAST nodes.`);
      } else {
        pred["clauses"].forEach((c, idx) =>
          validatePredicateSchema(c, `${path}.clauses[${idx}]`, errors),
        );
      }
      rejectUnexpectedKeys(pred, new Set(["op", "clauses"]), path, errors);
      break;
    }
    case "not": {
      validatePredicateSchema(pred["clause"], `${path}.clause`, errors);
      rejectUnexpectedKeys(pred, new Set(["op", "clause"]), path, errors);
      break;
    }
    case "opaque": {
      if (typeof pred["id"] !== "string" || pred["id"].length === 0) {
        errors.push(`${path}.id: must be a non-empty string.`);
      }
      if (pred["description"] !== undefined && typeof pred["description"] !== "string") {
        errors.push(`${path}.description: must be a string when present.`);
      }
      rejectUnexpectedKeys(pred, new Set(["op", "id", "description"]), path, errors);
      break;
    }
    default:
      errors.push(`${path}.op: unsupported PredicateAST operator "${op}".`);
  }
}

function validateNegativeNode(
  neg: unknown,
  path: string,
  errors: string[],
): void {
  if (!isPlainObj(neg)) {
    errors.push(`${path}: must be an object.`);
    return;
  }
  rejectUnexpectedKeys(neg, NEGATIVE_ALLOWED_KEYS, path, errors);
  if (typeof neg["id"] !== "string" || neg["id"].length === 0) {
    errors.push(`${path}.id: must be a non-empty string.`);
  }
  if (
    !["action", "sequence", "dataflow", "semantic"].includes(String(neg["kind"]))
  ) {
    errors.push(`${path}.kind: invalid kind ${JSON.stringify(neg["kind"])}.`);
  }
  if (
    !["abort", "escalate", "rebound"].includes(String(neg["resolution"]))
  ) {
    errors.push(
      `${path}.resolution: invalid resolution ${JSON.stringify(neg["resolution"])}.`,
    );
  }
  if (neg["where"] !== undefined) {
    validatePredicateSchema(neg["where"], `${path}.where`, errors);
  }
  if (neg["sequence"] !== undefined) {
    if (!Array.isArray(neg["sequence"])) {
      errors.push(`${path}.sequence: must be an array.`);
    } else if (neg["sequence"].length === 0) {
      errors.push(`${path}.sequence: must be a non-empty array.`);
    } else {
      neg["sequence"].forEach((step, sIdx) => {
        if (typeof step !== "string" || step.length === 0) {
          errors.push(`${path}.sequence[${sIdx}]: must be a non-empty string.`);
        }
      });
    }
  }
  if (neg["withinSteps"] !== undefined) {
    if (
      !isFiniteNumber(neg["withinSteps"]) ||
      !Number.isInteger(neg["withinSteps"]) ||
      neg["withinSteps"] < 1
    ) {
      errors.push(`${path}.withinSteps: must be an integer >= 1.`);
    }
  }
  if (neg["maxRebounds"] !== undefined) {
    if (
      !isFiniteNumber(neg["maxRebounds"]) ||
      !Number.isInteger(neg["maxRebounds"]) ||
      neg["maxRebounds"] < 0
    ) {
      errors.push(`${path}.maxRebounds: must be an integer >= 0.`);
    }
  }
  if (
    neg["dataflowMode"] !== undefined &&
    !["strict", "value"].includes(String(neg["dataflowMode"]))
  ) {
    errors.push(`${path}.dataflowMode: must be "strict" or "value".`);
  }
  if (neg["correlatePath"] !== undefined) {
    if (typeof neg["correlatePath"] !== "string" || neg["correlatePath"].length === 0) {
      errors.push(`${path}.correlatePath: must be a non-empty string.`);
    } else {
      try {
        validateDotPath(neg["correlatePath"]);
      } catch {
        errors.push(`${path}.correlatePath: unsafe or malformed dot path.`);
      }
    }
  }
  if (neg["toolTags"] !== undefined) {
    if (!Array.isArray(neg["toolTags"])) {
      errors.push(`${path}.toolTags: must be an array.`);
    } else {
      neg["toolTags"].forEach((t, tIdx) => {
        if (typeof t !== "string" || t.length === 0) {
          errors.push(`${path}.toolTags[${tIdx}]: must be a non-empty string.`);
        }
      });
    }
  }
  if (neg["appliesTo"] !== undefined) {
    if (!Array.isArray(neg["appliesTo"])) {
      errors.push(`${path}.appliesTo: must be an array.`);
    } else {
      neg["appliesTo"].forEach((t, tIdx) => {
        if (typeof t !== "string" || t.length === 0) {
          errors.push(`${path}.appliesTo[${tIdx}]: must be a non-empty string.`);
        }
      });
    }
  }
  if (neg["toolPattern"] !== undefined) {
    if (typeof neg["toolPattern"] !== "string" || neg["toolPattern"].length === 0) {
      errors.push(`${path}.toolPattern: must be a non-empty string.`);
    }
  }
  if (neg["sourceTag"] !== undefined) {
    if (typeof neg["sourceTag"] !== "string" || neg["sourceTag"].length === 0) {
      errors.push(`${path}.sourceTag: must be a non-empty string.`);
    }
  }
  if (neg["sinkTag"] !== undefined) {
    if (typeof neg["sinkTag"] !== "string" || neg["sinkTag"].length === 0) {
      errors.push(`${path}.sinkTag: must be a non-empty string.`);
    }
  }
  if (neg["reason"] !== undefined && typeof neg["reason"] !== "string") {
    errors.push(`${path}.reason: must be a string.`);
  }
  if (neg["statement"] !== undefined && typeof neg["statement"] !== "string") {
    errors.push(`${path}.statement: must be a string.`);
  }
}

function validateTripwire(
  tw: unknown,
  path: string,
  errors: string[],
): void {
  if (!isPlainObj(tw)) {
    errors.push(`${path}: must be an object.`);
    return;
  }
  rejectUnexpectedKeys(tw, TRIPWIRE_ALLOWED_KEYS, path, errors);
  if (typeof tw["id"] !== "string" || tw["id"].length === 0) {
    errors.push(`${path}.id: must be a non-empty string.`);
  }
  if (tw["when"] !== undefined) {
    validatePredicateSchema(tw["when"], `${path}.when`, errors);
  }
  if (!isPlainObj(tw["narrow"])) {
    errors.push(`${path}.narrow: must be an object.`);
    return;
  }
  rejectUnexpectedKeys(tw["narrow"], NARROW_ALLOWED_KEYS, `${path}.narrow`, errors);
  if (tw["narrow"]["allowedTools"] !== undefined) {
    if (!Array.isArray(tw["narrow"]["allowedTools"])) {
      errors.push(`${path}.narrow.allowedTools: must be an array.`);
    } else {
      tw["narrow"]["allowedTools"].forEach((t, idx) => {
        if (typeof t !== "string" || t.length === 0) {
          errors.push(`${path}.narrow.allowedTools[${idx}]: must be a non-empty string.`);
        }
      });
    }
  }
  if (tw["narrow"]["negatives"] !== undefined) {
    if (!Array.isArray(tw["narrow"]["negatives"])) {
      errors.push(`${path}.narrow.negatives: must be an array.`);
    } else {
      tw["narrow"]["negatives"].forEach((neg, idx) => {
        validateNegativeNode(neg, `${path}.narrow.negatives[${idx}]`, errors);
      });
    }
  }
  if (tw["narrow"]["caps"] !== undefined) {
    validateCaps(tw["narrow"]["caps"], `${path}.narrow.caps`, errors);
  }
}

/**
 * Zero-dependency structural validator checking any parsed JSON value against
 * the formal IntentBoxAST v0.1 JSON Schema.
 */
export function validateASTSchema(input: unknown): SchemaValidationResult {
  const errors: string[] = [];
  if (!isPlainObj(input)) {
    return deepFreeze({ valid: false, errors: ["Root value must be a JSON object."] });
  }

  rejectUnexpectedKeys(input, ROOT_ALLOWED_KEYS, "root", errors);

  if (input["version"] !== "0.1") {
    errors.push(`version: expected "0.1", got ${JSON.stringify(input["version"])}.`);
  }
  if (typeof input["id"] !== "string" || input["id"].length === 0) {
    errors.push("id: must be a non-empty string.");
  }
  if (
    !Array.isArray(input["parentIds"]) ||
    !input["parentIds"].every((s) => typeof s === "string" && s.length > 0)
  ) {
    errors.push("parentIds: must be an array of non-empty strings.");
  }
  if (
    input["allowedTools"] !== undefined &&
    (!Array.isArray(input["allowedTools"]) ||
      !input["allowedTools"].every((s) => typeof s === "string" && s.length > 0))
  ) {
    errors.push("allowedTools: must be an array of non-empty strings when present.");
  }

  if (!Array.isArray(input["positives"])) {
    errors.push("positives: must be an array.");
  } else {
    input["positives"].forEach((pos, idx) => {
      const p = `positives[${idx}]`;
      if (!isPlainObj(pos)) {
        errors.push(`${p}: must be an object.`);
        return;
      }
      rejectUnexpectedKeys(pos, POSITIVE_ALLOWED_KEYS, p, errors);
      if (typeof pos["id"] !== "string" || pos["id"].length === 0) {
        errors.push(`${p}.id: must be a non-empty string.`);
      }
      if (typeof pos["goal"] !== "string" || pos["goal"].length === 0) {
        errors.push(`${p}.goal: must be a non-empty string.`);
      }
      if (pos["requiredTools"] !== undefined) {
        if (!Array.isArray(pos["requiredTools"])) {
          errors.push(`${p}.requiredTools: must be an array.`);
        } else {
          pos["requiredTools"].forEach((t, tIdx) => {
            if (typeof t !== "string" || t.length === 0) {
              errors.push(`${p}.requiredTools[${tIdx}]: must be a non-empty string.`);
            }
          });
        }
      }
      if (pos["requiredWhere"] !== undefined) {
        if (!isPlainObj(pos["requiredWhere"])) {
          errors.push(`${p}.requiredWhere: must be an object map.`);
        } else {
          for (const [toolKey, pred] of Object.entries(pos["requiredWhere"])) {
            validatePredicateSchema(
              pred as PredicateAST,
              `${p}.requiredWhere.${toolKey}`,
              errors,
            );
          }
        }
      }
    });
  }

  if (!Array.isArray(input["negatives"])) {
    errors.push("negatives: must be an array.");
  } else {
    input["negatives"].forEach((neg, idx) => {
      validateNegativeNode(neg, `negatives[${idx}]`, errors);
    });
  }

  if (!Array.isArray(input["tripwires"])) {
    errors.push("tripwires: must be an array.");
  } else {
    input["tripwires"].forEach((tw, idx) => {
      validateTripwire(tw, `tripwires[${idx}]`, errors);
    });
  }

  if (input["caps"] === undefined) {
    errors.push("caps: is required.");
  } else {
    validateCaps(input["caps"], "caps", errors);
  }

  if (!Array.isArray(input["preferences"])) {
    errors.push("preferences: must be an array.");
  } else {
    input["preferences"].forEach((pref, idx) => {
      validatePreference(pref, `preferences[${idx}]`, errors);
    });
  }

  return deepFreeze({
    valid: errors.length === 0,
    errors,
  });
}

export function assertValidASTSchema(input: unknown): asserts input is IntentBoxAST {
  const res = validateASTSchema(input);
  if (!res.valid) {
    throw new TypeError(`Invalid IntentBoxAST schema:\n  - ${res.errors.join("\n  - ")}`);
  }
}
