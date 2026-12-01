import type { IntentBoxAST, PredicateAST } from "./types.js";
import { deepFreeze } from "./canonical.js";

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

function validatePredicateSchema(pred: unknown, path: string, errs: string[]): void {
  if (!isPlainObj(pred) || typeof pred["op"] !== "string") {
    errs.push(`${path}: expected PredicateAST object with string 'op'.`);
    return;
  }
  const op = pred["op"];
  switch (op) {
    case "eq":
    case "neq":
    case "gt":
    case "gte":
    case "lt":
    case "lte":
      if (typeof pred["path"] !== "string" || pred["path"].length === 0) {
        errs.push(`${path}.path: must be a non-empty string.`);
      }
      if (!isScalar(pred["value"])) {
        errs.push(`${path}.value: must be a finite number, string, or boolean.`);
      }
      break;
    case "in":
    case "notIn":
      if (typeof pred["path"] !== "string" || pred["path"].length === 0) {
        errs.push(`${path}.path: must be a non-empty string.`);
      }
      if (!Array.isArray(pred["values"]) || !pred["values"].every(isScalar)) {
        errs.push(`${path}.values: must be an array of scalars.`);
      }
      break;
    case "regex":
      if (typeof pred["path"] !== "string" || pred["path"].length === 0) {
        errs.push(`${path}.path: must be a non-empty string.`);
      }
      if (typeof pred["pattern"] !== "string" || pred["pattern"].length === 0) {
        errs.push(`${path}.pattern: must be a non-empty string.`);
      }
      if (pred["flags"] !== undefined && typeof pred["flags"] !== "string") {
        errs.push(`${path}.flags: must be a string when present.`);
      }
      break;
    case "tainted":
      if (typeof pred["label"] !== "string" || pred["label"].length === 0) {
        errs.push(`${path}.label: must be a non-empty string.`);
      }
      if (
        pred["path"] !== undefined &&
        (typeof pred["path"] !== "string" || pred["path"].length === 0)
      ) {
        errs.push(`${path}.path: must be a non-empty string when present.`);
      }
      break;
    case "and":
    case "or":
      if (!Array.isArray(pred["clauses"])) {
        errs.push(`${path}.clauses: must be an array of PredicateAST nodes.`);
      } else {
        pred["clauses"].forEach((c, idx) =>
          validatePredicateSchema(c, `${path}.clauses[${idx}]`, errs),
        );
      }
      break;
    case "not":
      validatePredicateSchema(pred["clause"], `${path}.clause`, errs);
      break;
    case "opaque":
      if (typeof pred["id"] !== "string" || pred["id"].length === 0) {
        errs.push(`${path}.id: must be a non-empty string.`);
      }
      break;
    default:
      errs.push(`${path}.op: unsupported PredicateAST operator "${op}".`);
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
      if (!isPlainObj(pos)) {
        errors.push(`positives[${idx}]: must be an object.`);
        return;
      }
      if (typeof pos["id"] !== "string" || pos["id"].length === 0) {
        errors.push(`positives[${idx}].id: must be a non-empty string.`);
      }
      if (typeof pos["goal"] !== "string" || pos["goal"].length === 0) {
        errors.push(`positives[${idx}].goal: must be a non-empty string.`);
      }
      if (pos["requiredWhere"] !== undefined) {
        if (!isPlainObj(pos["requiredWhere"])) {
          errors.push(`positives[${idx}].requiredWhere: must be an object map.`);
        } else {
          for (const [toolKey, pred] of Object.entries(pos["requiredWhere"])) {
            validatePredicateSchema(
              pred as PredicateAST,
              `positives[${idx}].requiredWhere.${toolKey}`,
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
      if (!isPlainObj(neg)) {
        errors.push(`negatives[${idx}]: must be an object.`);
        return;
      }
      if (typeof neg["id"] !== "string" || neg["id"].length === 0) {
        errors.push(`negatives[${idx}].id: must be a non-empty string.`);
      }
      if (!["action", "sequence", "dataflow", "semantic"].includes(String(neg["kind"]))) {
        errors.push(`negatives[${idx}].kind: invalid kind ${JSON.stringify(neg["kind"])}.`);
      }
      if (!["abort", "escalate", "rebound"].includes(String(neg["resolution"]))) {
        errors.push(
          `negatives[${idx}].resolution: invalid resolution ${JSON.stringify(neg["resolution"])}.`,
        );
      }
      if (neg["where"] !== undefined) {
        validatePredicateSchema(neg["where"], `negatives[${idx}].where`, errors);
      }
    });
  }

  if (!Array.isArray(input["tripwires"])) {
    errors.push("tripwires: must be an array.");
  } else {
    input["tripwires"].forEach((tw, idx) => {
      if (!isPlainObj(tw)) {
        errors.push(`tripwires[${idx}]: must be an object.`);
        return;
      }
      if (typeof tw["id"] !== "string" || tw["id"].length === 0) {
        errors.push(`tripwires[${idx}].id: must be a non-empty string.`);
      }
      validatePredicateSchema(tw["when"], `tripwires[${idx}].when`, errors);
      if (!isPlainObj(tw["narrow"])) {
        errors.push(`tripwires[${idx}].narrow: must be an object.`);
      }
    });
  }

  if (!isPlainObj(input["caps"])) {
    errors.push("caps: must be an object.");
  }

  if (!Array.isArray(input["preferences"])) {
    errors.push("preferences: must be an array.");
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
