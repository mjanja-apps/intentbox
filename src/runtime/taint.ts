import type { TaintOptions } from "../ast/types.js";
import { deepFreeze, fnv1a64 } from "../ast/canonical.js";

const DEFAULT_SENSITIVE_KEY_RE =
  /(?:secret|token|password|passwd|api_?key|private_?key|credential|ssn|auth|bearer)/i;
const EMAIL_EXTRACTOR_RE = /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g;
const BASE64_CANDIDATE_RE = /[A-Za-z0-9+/_-]{12,}={0,2}/g;
const HEX_CANDIDATE_RE = /[0-9a-fA-F]{16,}/g;

/**
 * Built-in structured secret detectors (API keys, cloud tokens, JWTs, PEM headers,
 * and sensitive KEY=VALUE assignments) — all linear-time, ReDoS-safe patterns.
 */
const BUILTIN_SECRET_PATTERNS: readonly RegExp[] = [
  // Stripe / OpenAI / Anthropic style prefixed keys
  /\b(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{12,}\b/g,
  /\bsk-(?:proj-|ant-[a-z0-9]+-)?[A-Za-z0-9_-]{20,}\b/g,
  // AWS access key IDs
  /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
  // GitHub personal/OAuth/app tokens
  /\bgh[pousr]_[A-Za-z0-9_]{20,}\b/g,
  /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g,
  // Slack tokens
  /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g,
  // Google API keys
  /\bAIza[0-9A-Za-z_-]{35}\b/g,
  // JWTs (header.payload.signature)
  /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
  // PEM private key blocks (capture header + body snippet)
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]{16,128}/g,
];

const ENV_ASSIGNMENT_RE =
  /(?:^|[\r\n])\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*["']?([^\r\n"'#]{4,})["']?/g;

const COMMON_WORD_STOPLIST = new Set([
  "done",
  "true",
  "false",
  "null",
  "none",
  "error",
  "ok",
  "yes",
  "no",
  "pass",
  "fail",
  "empty",
]);

/**
 * Extracts structured secret/credential tokens from arbitrary text (API keys, JWTs,
 * cloud tokens, PEM headers, and `.env` assignments whose key name looks sensitive).
 */
export function detectSecrets(input: string): string[] {
  if (input.length === 0) return [];
  const found = new Set<string>();

  for (const pattern of BUILTIN_SECRET_PATTERNS) {
    pattern.lastIndex = 0;
    let match: RegExpExecArray | null;
    while ((match = pattern.exec(input)) !== null) {
      const value = match[0].trim();
      if (value.length >= 8) {
        found.add(value);
      }
      if (found.size >= MAX_INDEXED_TOKENS_PER_LABEL) {
        return [...found];
      }
    }
  }

  ENV_ASSIGNMENT_RE.lastIndex = 0;
  let envMatch: RegExpExecArray | null;
  while ((envMatch = ENV_ASSIGNMENT_RE.exec(input)) !== null) {
    const key = envMatch[1] ?? "";
    const val = (envMatch[2] ?? "").trim();
    if (val.length >= 8 && DEFAULT_SENSITIVE_KEY_RE.test(key)) {
      found.add(val);
      if (found.size >= MAX_INDEXED_TOKENS_PER_LABEL) {
        break;
      }
    }
  }

  return [...found];
}

/** Indexes smaller base64 body chunks of a matched PEM block so partial key leaks are detected. */
function indexPemBodyChunks(pemMatch: string, out: Set<string>): void {
  const bodyStart = pemMatch.indexOf("\n");
  const body = bodyStart === -1 ? "" : pemMatch.slice(bodyStart + 1);
  const lines = body.split(/\r?\n/).filter((l) => l.trim().length > 0);
  for (const line of lines) {
    const trimmed = line.trim();
    if (trimmed.length < 16) continue;
    // Slide a 32–48 char window across each body line to catch partial key slices.
    for (const len of [32, 40, 48]) {
      if (trimmed.length < len) continue;
      for (let i = 0; i + len <= trimmed.length; i += len / 2) {
        out.add(trimmed.slice(i, i + len));
      }
    }
  }
}

const MAX_SCAN_DEPTH = 8;
const MAX_INDEXED_TOKENS_PER_LABEL = 256;

export interface SerializedTaintState {
  readonly labels: readonly string[];
  /** Stored normalized substrings per taint label (plaintext). Only populated when
   *  `includeRawValues` is explicitly opted into (trusted in-memory snapshots). */
  readonly valuesByLabel: Readonly<Record<string, readonly string[]>>;
  /** Fingerprints (fnv1a64 of lowercase) per taint label. Always serialized so leaked
   *  values can be matched on resume without exposing plaintext strings. */
  readonly fingerprintsByLabel: Readonly<Record<string, readonly string[]>>;
  /** Count of noisy high-entropy tokens dropped due to per-label capacity pressure. */
  readonly droppedTokens: number;
}

export interface ExportTaintOptions {
  /** Include plaintext sensitive values in the serialized state. Defaults to false.
   *  Opt-in only for trusted in-memory `snapshot()` where the payload never crosses
   *  HTTP/queue boundaries. */
  readonly includeRawValues?: boolean;
}

/**
 * Computes Shannon entropy (in bits per character) of a string without external dependencies.
 */
export function shannonEntropy(input: string): number {
  if (input.length === 0) return 0;
  const counts = new Map<string, number>();
  for (let i = 0; i < input.length; i++) {
    const ch = input[i]!;
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  const len = input.length;
  for (const count of counts.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

/** Pure JS Base64 / Base64URL UTF-8 decoder (works identically in browsers, Workers, Deno, Bun, Node). */
function tryDecodeBase64Utf8(candidate: string): string | null {
  try {
    const normalized = candidate.replace(/-/g, "+").replace(/_/g, "/");
    const padLen = (4 - (normalized.length % 4)) % 4;
    const padded = normalized + "=".repeat(padLen);
    if (typeof globalThis.atob === "function") {
      const binary = globalThis.atob(padded);
      const bytes = new Uint8Array(binary.length);
      for (let i = 0; i < binary.length; i++) {
        bytes[i] = binary.charCodeAt(i);
      }
      return new TextDecoder("utf-8", { fatal: false }).decode(bytes);
    }
    return null;
  } catch {
    return null;
  }
}

function tryDecodeHexUtf8(candidate: string): string | null {
  if (candidate.length % 2 !== 0) return null;
  try {
    const bytes = new Uint8Array(candidate.length / 2);
    for (let i = 0; i < candidate.length; i += 2) {
      const byte = Number.parseInt(candidate.slice(i, i + 2), 16);
      if (Number.isNaN(byte)) return null;
      bytes[i / 2] = byte;
    }
    return new TextDecoder("utf-8", { fatal: false }).decode(bytes);
  } catch {
    return null;
  }
}

const MAX_DECODED_VARIANT_LEN = 200;

/**
 * Produces URL/Base64/Hex-decoded variants of `raw` with deduplicated segment scanning
 * and up to two decoding passes (e.g. URL → Base64). Results are length-bounded.
 */
function expandNormalizedVariants(raw: string): string[] {
  const variants = new Set<string>([raw, raw.toLowerCase()]);

  const addVariant = (candidate: string): void => {
    if (candidate.length === 0 || candidate.length > MAX_DECODED_VARIANT_LEN) return;
    variants.add(candidate);
    variants.add(candidate.toLowerCase());
  };

  // First pass: URL-decode the whole raw input.
  if (raw.includes("%")) {
    try {
      const urlDec = decodeURIComponent(raw);
      addVariant(urlDec);
      // Second pass: base64/hex-decode the URL-decoded result (double-encoded evasions).
      scanEncodedTokens(urlDec, addVariant);
    } catch {
      // Ignore malformed percent sequences.
    }
  }

  // Scan each unique segment once (deduplicated: raw is included as its own segment).
  const segments = new Set<string>([raw, ...raw.split(/[=&?\s,;:"'<>()[\]{}]+/)]);
  for (const seg of segments) {
    scanEncodedTokens(seg, addVariant);
  }

  return [...variants];
}

function scanEncodedTokens(seg: string, addVariant: (candidate: string) => void): void {
  const b64Matches = seg.match(BASE64_CANDIDATE_RE);
  if (b64Matches) {
    for (const m of b64Matches) {
      const dec = tryDecodeBase64Utf8(m);
      if (dec !== null && dec.length >= 4) {
        addVariant(dec);
      }
    }
  }

  const hexMatches = seg.match(HEX_CANDIDATE_RE);
  if (hexMatches) {
    for (const m of hexMatches) {
      const evenCandidate = m.length % 2 === 0 ? m : m.slice(0, -1);
      const dec = tryDecodeHexUtf8(evenCandidate);
      if (dec !== null && dec.length >= 4) {
        addVariant(dec);
      }
    }
  }
}

/**
 * Dual-Layer Taint Engine:
 * 1. Coarse session-level taint labels (`pii`, `secrets`, etc.)
 * 2. Value-level substring & token fingerprinting with automatic URL, Base64, and Hex
 *    evasion decoding on outbound tool arguments.
 *
 * Plaintext values are kept in-memory for active-session substring matching. Serialized
 * state exposes only fingerprints by default so checkpoints/tokens never leak plaintext
 * secrets. Structured secrets (detected by `detectSecrets`) occupy priority storage that
 * noisy high-entropy tokens can never evict.
 */
export class TaintTracker {
  private readonly labels = new Set<string>();
  /** In-memory plaintext values per label (active-session substring matching). */
  private readonly valuesByLabel = new Map<string, Set<string>>();
  /** Structured secrets per label (API keys, JWTs, PEM, ...). Protected from eviction. */
  private readonly structuredByLabel = new Map<string, Set<string>>();
  /** Fingerprints (fnv1a64 of lowercase) per label. Always serialized. */
  private readonly fingerprintsByLabel = new Map<string, Set<string>>();
  private readonly minTokenLength: number;
  private readonly minEntropy: number;
  private readonly sensitiveKeyRe: RegExp;
  /** Count of noisy tokens dropped due to per-label capacity pressure. */
  private droppedTokens = 0;

  constructor(initialLabels?: Iterable<string>, options: TaintOptions = {}) {
    this.minTokenLength = options.minTokenLength ?? 8;
    this.minEntropy = options.minEntropy ?? 3.0;
    this.sensitiveKeyRe =
      options.sensitiveKeyPattern !== undefined
        ? new RegExp(options.sensitiveKeyPattern, "i")
        : DEFAULT_SENSITIVE_KEY_RE;

    if (initialLabels !== undefined) {
      for (const lbl of initialLabels) {
        if (lbl.length > 0) this.labels.add(lbl);
      }
    }

    if (options.initialSecrets !== undefined) {
      for (const [label, secrets] of Object.entries(options.initialSecrets)) {
        for (const s of secrets) {
          this.registerSensitiveValue(label, s, { isStructured: true });
        }
      }
    }
  }

  public get activeLabels(): ReadonlySet<string> {
    return this.labels;
  }

  public hasLabel(label: string): boolean {
    return this.labels.has(label);
  }

  public addLabel(...newLabels: string[]): void {
    for (const lbl of newLabels) {
      if (lbl.length > 0) {
        this.labels.add(lbl);
      }
    }
  }

  /** Returns the count of noisy tokens dropped due to per-label capacity pressure. */
  public get droppedTokenCount(): number {
    return this.droppedTokens;
  }

  /**
   * Explicitly registers a sensitive value under `label` (e.g. an API key or PII token)
   * and marks `label` active on the session. Returns `true` only if the value was newly
   * added (not already present). Structured secrets use priority storage that noisy
   * high-entropy tokens cannot evict.
   */
  public registerSensitiveValue(
    label: string,
    value: string,
    options: { readonly isStructured?: boolean } = {},
  ): boolean {
    const trimmed = value.trim();
    if (label.length === 0 || trimmed.length < 4) {
      return false;
    }
    const key = trimmed.toLowerCase();
    const isStructured = options.isStructured === true;

    const valuesSet = this.valuesByLabel.get(label);
    let structuredSet = this.structuredByLabel.get(label);
    const alreadyPresent =
      (valuesSet?.has(key) ?? false) || (structuredSet?.has(key) ?? false);
    if (alreadyPresent) {
      return false;
    }

    this.labels.add(label);

    if (isStructured) {
      if (!structuredSet) {
        this.structuredByLabel.set(label, (structuredSet = new Set()));
      }
      structuredSet.add(key);
      // Structured secrets are priority: always retained even past capacity.
      if (!valuesSet) {
        this.valuesByLabel.set(label, new Set([key]));
      } else {
        valuesSet.add(key);
      }
      this.rebuildFingerprints(label);
      return true;
    }

    // Noisy / untyped value: subject to per-label capacity cap.
    const currentSize = valuesSet?.size ?? 0;
    if (currentSize >= MAX_INDEXED_TOKENS_PER_LABEL) {
      this.droppedTokens++;
      return false;
    }
    if (!valuesSet) {
      this.valuesByLabel.set(label, new Set([key]));
    } else {
      valuesSet.add(key);
    }
    this.rebuildFingerprints(label);
    return true;
  }

  private rebuildFingerprints(label: string): void {
    const values = this.valuesByLabel.get(label);
    if (!values) return;
    const fps = new Set<string>();
    for (const v of values) {
      fps.add(fnv1a64(v));
    }
    this.fingerprintsByLabel.set(label, fps);
  }

  /**
   * Ingests the return value of a tool tagged with `label`, extracting:
   * - Direct non-trivial string outputs (top-level, >= 8 chars, not a common word)
   * - String fields under sensitive object keys (`secret`, `token`, `password`, `apiKey`, `ssn`, ...)
   * - Embedded email addresses
   * - High-entropy token words (`length >= minTokenLength` and `entropy >= minEntropy`)
   * - Structured secrets (API keys, JWTs, PEM, sensitive `.env` values) → priority storage
   */
  public ingestSensitiveOutput(label: string, output: unknown): void {
    if (label.length === 0) return;
    this.labels.add(label);

    const walk = (val: unknown, keyHint: string | null, depth: number): void => {
      if (depth > MAX_SCAN_DEPTH || val === null || val === undefined) {
        return;
      }
      if (typeof val === "string") {
        const trimmed = val.trim();
        if (trimmed.length === 0) return;

        // If directly returned at top level or under a sensitive key, index whole string.
        const underSensitiveKey =
          keyHint !== null && this.sensitiveKeyRe.test(keyHint);
        if (
          (depth === 0 || underSensitiveKey) &&
          trimmed.length >= 8 &&
          !COMMON_WORD_STOPLIST.has(trimmed.toLowerCase())
        ) {
          this.registerSensitiveValue(label, trimmed, { isStructured: underSensitiveKey });
        }

        // Extract emails anywhere in string
        const emails = trimmed.match(EMAIL_EXTRACTOR_RE);
        if (emails) {
          for (const email of emails) {
            this.registerSensitiveValue(label, email, { isStructured: true });
          }
        }

        // Extract structured secret patterns (API keys, JWTs, PEM, sensitive .env values) → priority
        for (const secret of detectSecrets(trimmed)) {
          this.registerSensitiveValue(label, secret, { isStructured: true });
        }

        // Extract high-entropy tokens (noisy, subject to capacity cap)
        const tokens = trimmed.split(/[\s,;:"'<>()[\]{}]+/);
        for (const tok of tokens) {
          if (
            tok.length >= this.minTokenLength &&
            shannonEntropy(tok) >= this.minEntropy
          ) {
            this.registerSensitiveValue(label, tok);
          }
        }
        return;
      }

      if (Array.isArray(val)) {
        for (const item of val) {
          walk(item, keyHint, depth + 1);
        }
        return;
      }

      if (typeof val === "object") {
        for (const [k, v] of Object.entries(val as Record<string, unknown>)) {
          walk(v, k, depth + 1);
        }
      }
    };

    walk(output, null, 0);
  }

  /**
   * Scans arbitrary untagged tool output for structured secrets (API keys, JWTs,
   * cloud tokens, PEM keys, sensitive `.env` assignments). Only taints `label`
   * if one or more secrets are actually detected. Returns the count of *newly*
   * registered secrets.
   */
  public scanAndTaintSecrets(label: string, output: unknown): number {
    if (label.length === 0) return 0;
    let count = 0;

    const walk = (val: unknown, keyHint: string | null, depth: number): void => {
      if (depth > MAX_SCAN_DEPTH || val === null || val === undefined) {
        return;
      }
      if (typeof val === "string") {
        const trimmed = val.trim();
        if (trimmed.length === 0) return;

        if (
          keyHint !== null &&
          this.sensitiveKeyRe.test(keyHint) &&
          trimmed.length >= 8 &&
          !COMMON_WORD_STOPLIST.has(trimmed.toLowerCase())
        ) {
          if (this.registerSensitiveValue(label, trimmed, { isStructured: true })) {
            count++;
          }
        }

        const detected = detectSecrets(trimmed);
        for (const secret of detected) {
          if (this.registerSensitiveValue(label, secret, { isStructured: true })) {
            count++;
          }
        }
        return;
      }
      if (Array.isArray(val)) {
        for (const item of val) {
          walk(item, keyHint, depth + 1);
        }
        return;
      }
      if (typeof val === "object") {
        for (const [k, v] of Object.entries(val as Record<string, unknown>)) {
          walk(v, k, depth + 1);
        }
      }
    };

    walk(output, null, 0);
    return count;
  }

  /**
   * Scans outbound tool arguments for any value fingerprinted under `label`,
   * automatically decoding URL-encoded, Base64-encoded, and Hex-encoded evasions.
   * Matches against both plaintext values (substring) and fingerprints (exact).
   *
   * Resumed sessions (from `IntentGate.fromSnapshot()` / `IntentSession.resume()`)
   * restore fingerprints only by default (`exportState()` omits raw values to avoid
   * leaking secrets in checkpoints/tokens). In that mode:
   *   - Exact full-value matches (e.g. `args.body === "<secret>"`) are detected via
   *     fingerprint comparison and will still block.
   *   - Substring matches (e.g. `args.body === "prefix <secret> suffix"`) require
   *     plaintext values, so they will NOT fire after resume unless the snapshot was
   *     exported with `includeRawValues: true` from a trusted, encrypted store.
   */
  public containsTaintedValue(args: unknown, label: string): {
    readonly leaked: boolean;
    readonly fingerprint?: string;
  } {
    const sensitiveSet = this.valuesByLabel.get(label);
    const fingerprintSet = this.fingerprintsByLabel.get(label);
    if ((!sensitiveSet || sensitiveSet.size === 0) && (!fingerprintSet || fingerprintSet.size === 0)) {
      return { leaked: false };
    }

    let matchedFingerprint: string | undefined;

    const scan = (val: unknown, depth: number): boolean => {
      if (depth > MAX_SCAN_DEPTH || val === null || val === undefined) {
        return false;
      }
      if (typeof val === "string") {
        if (val.length === 0) return false;
        const variants = expandNormalizedVariants(val);
        for (const variant of variants) {
          const lower = variant.toLowerCase();
          // Substring match against plaintext values (active sessions).
          if (sensitiveSet) {
            for (const needle of sensitiveSet) {
              if (lower.includes(needle)) {
                matchedFingerprint = fnv1a64(needle);
                return true;
              }
            }
          }
          // Exact fingerprint match (resumed sessions with fingerprints only).
          if (fingerprintSet) {
            const fp = fnv1a64(lower);
            if (fingerprintSet.has(fp)) {
              matchedFingerprint = fp;
              return true;
            }
          }
        }
        return false;
      }
      if (Array.isArray(val)) {
        return val.some((item) => scan(item, depth + 1));
      }
      if (typeof val === "object") {
        return Object.values(val as Record<string, unknown>).some((v) =>
          scan(v, depth + 1),
        );
      }
      return false;
    };

    const leaked = scan(args, 0);
    return leaked && matchedFingerprint !== undefined
      ? { leaked: true, fingerprint: matchedFingerprint }
      : { leaked: false };
  }

  public exportState(options: ExportTaintOptions = {}): SerializedTaintState {
    const includeRaw = options.includeRawValues === true;
    const valuesByLabel: Record<string, readonly string[]> = {};
    const fingerprintsByLabel: Record<string, readonly string[]> = {};
    for (const [lbl, set] of this.valuesByLabel) {
      const arr = [...set].sort();
      if (includeRaw) {
        valuesByLabel[lbl] = arr;
      }
      fingerprintsByLabel[lbl] = arr.map((v) => fnv1a64(v));
    }
    // Also surface fingerprint-only labels (structured-only labels may have values
    // already captured above; ensure every label with fingerprints appears).
    for (const [lbl, fps] of this.fingerprintsByLabel) {
      if (!(lbl in fingerprintsByLabel)) {
        fingerprintsByLabel[lbl] = [...fps].sort();
      }
    }
    return deepFreeze({
      labels: [...this.labels].sort(),
      valuesByLabel,
      fingerprintsByLabel,
      droppedTokens: this.droppedTokens,
    });
  }

  public importState(state: SerializedTaintState): void {
    this.labels.clear();
    for (const l of state.labels) {
      this.labels.add(l);
    }
    this.valuesByLabel.clear();
    this.structuredByLabel.clear();
    this.fingerprintsByLabel.clear();
    this.droppedTokens = state.droppedTokens ?? 0;
    for (const [lbl, vals] of Object.entries(state.valuesByLabel)) {
      const set = new Set<string>();
      for (const v of vals) set.add(v);
      this.valuesByLabel.set(lbl, set);
      this.structuredByLabel.set(lbl, new Set(set));
    }
    for (const [lbl, fps] of Object.entries(state.fingerprintsByLabel)) {
      const set = new Set<string>();
      for (const f of fps) set.add(f);
      this.fingerprintsByLabel.set(lbl, set);
    }
  }
}
