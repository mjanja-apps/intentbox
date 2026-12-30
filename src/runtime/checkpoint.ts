import type {
  AuditEvent,
  IntentBoxAST,
  IntentConflict,
} from "../ast/types.js";
import { IntentCheckpointError } from "../ast/types.js";
export { IntentCheckpointError };
import { canonicalStringify, deepFreeze, fnv1a64, fromAST } from "../ast/canonical.js";
import type { SerializedTaintState } from "./taint.js";
import type { SerializedTrajectoryState } from "./trajectory.js";

export interface EscalationGateSnapshot {
  readonly startedAt: number;
  readonly callCount: number;
  readonly costUsd: number;
  readonly sessionContext: Readonly<Record<string, unknown>>;
  readonly firedTripwires: readonly string[];
  readonly whitelistedRules: readonly string[];
  readonly reboundCounts: Readonly<Record<string, number>>;
  readonly taintState: SerializedTaintState;
  readonly trajectoryState: SerializedTrajectoryState;
  readonly auditLedger: ReadonlyArray<AuditEvent>;
}

export interface EscalationSnapshot {
  readonly version: "0.1";
  readonly tokenId: string;
  readonly boxAst: IntentBoxAST;
  readonly conflict: IntentConflict;
  readonly gateState: EscalationGateSnapshot;
  readonly createdAt: number;
  readonly expiresAt?: number;
}

export interface EscalationToken {
  /** Canonical JSON string of EscalationSnapshot. */
  readonly payload: string;
  /** `"hmac-sha256:<hex>"` when signed with a secret, or `"fnv1a64:<hex>"` when unsigned. */
  readonly signature: string;
}

export interface CreateCheckpointOptions {
  /** HMAC-SHA256 signing secret recommended for multi-process / HTTP checkpoint transport. */
  readonly secret?: string;
  /** Optional expiration window (in ms) for the escalation token. */
  readonly ttlMs?: number;
  /**
   * Explicitly allow minting an unsigned (fnv1a64) token when the taint state
   * contains sensitive values. Without this, `createEscalationToken()` throws if
   * sensitive taint values are present and no `secret` is configured, to avoid
   * leaking plaintext secrets in an unsigned token payload.
   */
  readonly allowUnsignedWithSecrets?: boolean;
}

function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i]!.toString(16).padStart(2, "0");
  }
  return out;
}

function constantTimeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

async function computeHmacSha256Hex(secret: string, message: string): Promise<string> {
  if (!globalThis.crypto?.subtle) {
    throw new IntentCheckpointError(
      "Web Crypto API (crypto.subtle) is unavailable in this runtime for HMAC-SHA256 signing.",
    );
  }
  const encoder = new TextEncoder();
  const key = await globalThis.crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sigBuffer = await globalThis.crypto.subtle.sign(
    "HMAC",
    key,
    encoder.encode(message),
  );
  return bytesToHex(new Uint8Array(sigBuffer));
}

export async function signEscalationSnapshot(
  snapshot: EscalationSnapshot,
  options: CreateCheckpointOptions = {},
): Promise<EscalationToken> {
  const payload = canonicalStringify(snapshot);
  if (options.secret !== undefined) {
    if (options.secret.length === 0) {
      throw new IntentCheckpointError("Checkpoint signing secret must be non-empty.");
    }
    const mac = await computeHmacSha256Hex(options.secret, payload);
    return deepFreeze({
      payload,
      signature: `hmac-sha256:${mac}`,
    });
  }
  return deepFreeze({
    payload,
    signature: `fnv1a64:${fnv1a64(payload)}`,
  });
}

export async function verifyEscalationToken(
  token: EscalationToken,
  options: { readonly secret?: string; readonly now?: number } = {},
): Promise<EscalationSnapshot> {
  if (
    token === null ||
    typeof token !== "object" ||
    typeof token.payload !== "string" ||
    typeof token.signature !== "string"
  ) {
    throw new IntentCheckpointError("Malformed EscalationToken object.");
  }

  if (options.secret !== undefined) {
    if (!token.signature.startsWith("hmac-sha256:")) {
      throw new IntentCheckpointError(
        "EscalationToken is unsigned, but verification requires an HMAC-SHA256 secret.",
      );
    }
    const expected = `hmac-sha256:${await computeHmacSha256Hex(options.secret, token.payload)}`;
    if (!constantTimeEqual(token.signature, expected)) {
      throw new IntentCheckpointError(
        "EscalationToken HMAC-SHA256 signature mismatch (payload tampered or wrong secret).",
      );
    }
  } else {
    if (token.signature.startsWith("hmac-sha256:")) {
      throw new IntentCheckpointError(
        "EscalationToken is HMAC-signed; pass `secret` to verifyEscalationToken / resume().",
      );
    }
    const expected = `fnv1a64:${fnv1a64(token.payload)}`;
    if (!constantTimeEqual(token.signature, expected)) {
      throw new IntentCheckpointError(
        "EscalationToken integrity checksum mismatch (payload was modified).",
      );
    }
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(token.payload);
  } catch {
    throw new IntentCheckpointError("EscalationToken payload is not valid JSON.");
  }

  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new IntentCheckpointError("EscalationToken payload must be a JSON object.");
  }
  const obj = parsed as Record<string, unknown>;
  if (obj["version"] !== "0.1") {
    throw new IntentCheckpointError(
      `Unsupported EscalationSnapshot version: ${String(obj["version"])}.`,
    );
  }

  const now = options.now ?? Date.now();
  if (typeof obj["expiresAt"] === "number" && now > obj["expiresAt"]) {
    throw new IntentCheckpointError("EscalationToken has expired.");
  }

  const validatedBoxAst = fromAST(obj["boxAst"]);
  return deepFreeze({
    ...(obj as unknown as EscalationSnapshot),
    boxAst: validatedBoxAst,
  });
}
