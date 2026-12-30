/**
 * Shared regex-safety utilities used by the predicate builder, static verifier,
 * JSON schema validator, and runtime evaluator. Centralizing here avoids circular
 * imports between `src/algebra/verify.ts`, `src/algebra/predicate.ts`,
 * `src/runtime/evaluator.ts`, and `src/ast/schema.ts`.
 */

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

/**
 * Detects backreferences (`\1`..`\9`) outside character classes. Backreferences
 * inside repeating groups can cause catastrophic backtracking in some engines.
 */
function hasBackreferences(pattern: string): boolean {
  let inClass = false;
  for (let i = 0; i < pattern.length; i++) {
    const ch = pattern[i];
    if (ch === "\\") {
      const next = pattern[i + 1];
      if (next !== undefined && next >= "1" && next <= "9" && !inClass) {
        return true;
      }
      i += 1; // skip escaped char
      continue;
    }
    if (ch === "[") {
      inClass = true;
    } else if (ch === "]") {
      inClass = false;
    }
  }
  return false;
}

/**
 * Returns true when `pattern` contains repeating quantifier patterns vulnerable
 * to ReDoS (nested quantifiers like `(a+)+`, overlapping literal alternations
 * like `(aaa|aaaa)+`, or backreferences like `(a)\1`).
 */
export function hasNestedQuantifiers(pattern: string): boolean {
  if (hasBackreferences(pattern)) {
    return true;
  }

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
