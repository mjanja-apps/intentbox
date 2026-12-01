import type {
  AnyIntentBox,
  IntentBox,
  IntentCaps,
  NegativeIntentNode,
  OpaquePredicateFn,
  PositiveIntentNode,
  PreferenceNode,
  TripwireNode,
} from "../ast/types.js";
import { instantiateIntentBox, intersectAllowlists, mergeCaps } from "./builder.js";

const COMPOSED_PREFIX = "composed(";

function extractConstituentIds(box: AnyIntentBox): string[] {
  if (box.id.startsWith(COMPOSED_PREFIX) && box.id.endsWith(")") && box.ast.parentIds.length > 0) {
    return [...box.ast.parentIds];
  }
  return [box.id, ...box.ast.parentIds];
}

/**
 * Algebraically composes one or more IntentBoxes into a single immutable IntentBox.
 *
 * Satisfies:
 * - Commutativity: hashBox(compose(A, B)) === hashBox(compose(B, A))
 * - Associativity: hashBox(compose(compose(A, B), C)) === hashBox(compose(A, compose(B, C)))
 * - Negative Dominance: any negative intent in any input box remains enforced in the result
 * - Monotonicity: allowedTools and numeric caps strictly intersect (shrink)
 */
export function compose(...boxes: AnyIntentBox[]): IntentBox {
  if (boxes.length === 0) {
    throw new TypeError("compose() requires at least one IntentBox.");
  }

  const first = boxes[0]!;
  if (boxes.length === 1) {
    return instantiateIntentBox(first.ast, new Map(first.opaquePredicates));
  }

  const originIdSet = new Set<string>();
  let allowedTools: readonly string[] | undefined = undefined;
  const positives: PositiveIntentNode[] = [];
  const negatives: NegativeIntentNode[] = [];
  const tripwires: TripwireNode[] = [];
  const preferences: PreferenceNode[] = [];
  let caps: IntentCaps = {};
  const mergedOpaque = new Map<string, OpaquePredicateFn>();

  for (const box of boxes) {
    for (const cid of extractConstituentIds(box)) {
      originIdSet.add(cid);
    }

    allowedTools = intersectAllowlists(allowedTools, box.ast.allowedTools);
    positives.push(...box.ast.positives);
    negatives.push(...box.ast.negatives);
    tripwires.push(...box.ast.tripwires);
    preferences.push(...box.ast.preferences);
    caps = mergeCaps(caps, box.ast.caps);

    for (const [predId, fn] of box.opaquePredicates) {
      const existing = mergedOpaque.get(predId);
      if (existing !== undefined && existing !== fn) {
        throw new Error(
          `Conflicting opaque predicate closures registered under id "${predId}" during compose().`,
        );
      }
      mergedOpaque.set(predId, fn);
    }
  }

  const sortedOrigins = [...originIdSet].sort();
  // Idempotent identity: composing identical single-origin boxes preserves id & parentIds
  const allSameSingleId = boxes.every((b) => b.id === first.id);
  const composedId = allSameSingleId ? first.id : `${COMPOSED_PREFIX}${sortedOrigins.join("+")})`;
  const parentIds = allSameSingleId ? [...first.ast.parentIds] : sortedOrigins;

  return instantiateIntentBox(
    {
      version: "0.1",
      id: composedId,
      parentIds,
      ...(allowedTools !== undefined ? { allowedTools } : {}),
      positives,
      negatives,
      tripwires,
      caps,
      preferences,
    },
    mergedOpaque,
  );
}
