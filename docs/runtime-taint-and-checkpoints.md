# Runtime Gate, Dual-Layer Taint Engine & Signed Checkpoints

At runtime, each agent execution runs inside an isolated **`IntentSession`** (also exported as **`IntentGate`**). It maintains an append-only audit ledger, invocation & spend counters, active tripwire state, sequence NFA partial states, value-level taint fingerprints, and per-rule rebound tallies.

---

## 1. Wrapping Existing Tools (`wrapTools`)

`wrapTools(box, tools, options)` uses structural duck-typing to wrap **both** plain async functions (`(args) => Promise<R>`) and descriptor objects (`{ description, parameters/inputSchema, execute(args, meta) }`), preserving exact TypeScript parameter and return types:

```ts
import { wrapTools } from "@mjanja/intentbox";

const { tools, gate } = wrapTools(
  ticketBox,
  {
    // Shape 1: Plain async function (OpenAI / Anthropic raw tool loops)
    get_order: async ({ orderId }: { orderId: string }) => db.orders.find(orderId),

    // Shape 2: Executable descriptor (Vercel AI SDK, Mastra, LangGraph)
    stripe_refund: {
      description: "Issue a Stripe refund",
      execute: async ({ amount }: { amount: number }) => stripe.refunds.create({ amount }),
    },
  },
  {
    tags: {
      get_order: ["pii-read"],
      stripe_refund: ["payments"],
    },
    context: {
      tenantId: "org_42",
      lastUserMessage: "Please refund my duplicate charge",
    },
    checkpointSecret: process.env.INTENTBOX_HMAC_SECRET,
    onEscalate: async (conflict, checkpoint) => {
      return await requestSlackApproval(conflict, checkpoint);
    },
    onAudit: (event) => {
      logger.info({ auditEvent: event }, "IntentBox gate decision");
    },
  },
);
```

### Updating Session Context & Spend Mid-Run
As your agent loop progresses through turns, update dynamic context or cumulative token/API spend on `gate`:

```ts
gate.updateContext({ lastUserMessage: userTurnText, errorStreak: 2 });
gate.recordCost(0.014); // Tracked against caps.maxCostUsd
```

---

## 2. The Conflict & Deadlock State Machine

When a negative intent, cap, or allowlist blocks a proposed tool call, IntentBox never returns a vague error string. Instead, it produces a deeply frozen, strongly typed **`IntentConflict`**:

```ts
export interface IntentConflict {
  readonly intentId: string;
  readonly boxId: string;
  readonly kind: "action" | "sequence" | "dataflow" | "semantic" | "cap" | "allowlist";
  readonly resolution: "abort" | "escalate" | "rebound" | "deadlock";
  readonly reason: string;
  readonly proposedCall: {
    readonly toolName: string;
    readonly toolTags: readonly string[];
    readonly args: unknown;
  };
  readonly trajectory: readonly string[]; // Prior permitted tool names in order
  readonly reboundCount: number;
  readonly timestamp: number;
}
```

```mermaid
stateDiagram-v2
    [*] --> Evaluating: Tool Call Proposed
    Evaluating --> Allowed: Passes Tiers 1-3 + Lazy Semantic
    Allowed --> [*]: Execute Tool & Fingerprint Output

    Evaluating --> Abort: resolution = "abort" (or Cap / Allowlist)
    Abort --> SessionSealed: Throw IntentAbortError

    Evaluating --> Escalate: resolution = "escalate"
    Escalate --> Allowed: Human Approves (recordOverride)
    Escalate --> Rebound: Human Rejects (0 remainingAttempts)

    Evaluating --> ReboundCheck: resolution = "rebound"
    ReboundCheck --> Rebound: reboundCount <= maxRebounds (default 2)
    Rebound --> [*]: Return __intentbox_blocked payload to LLM
    ReboundCheck --> Deadlock: reboundCount > maxRebounds
    Deadlock --> SessionSealed: Throw IntentDeadlockError
```

### Resolution Behaviors
1. **`abort`**: Immediately throws `IntentAbortError(conflict)` and **seals** the `IntentSession`. Any subsequent tool call on a sealed session is automatically rejected so a catch-and-ignore bug in host code cannot continue executing tools.
2. **`escalate`**: Mints a signed `EscalationToken` checkpoint and invokes `onEscalate(conflict, checkpoint)`.
   - If `{ approved: true, scope: "once" }` is returned, `gate.recordOverride(...)` logs an `"override"` `AuditEvent` and executes the tool once.
   - If `{ approved: true, scope: "rule" }` is returned, the violated `intentId` is whitelisted for the remainder of the session.
   - If `{ approved: false }` is returned, a structured rebound payload is returned to the LLM without executing the tool.
   - If no `onEscalate` handler was configured, fails closed by throwing `IntentAbortError`.
3. **`rebound` → `deadlock`**:
   - Increments `reboundCount[rule.id]`. While `reboundCount <= maxRebounds` (default `2`), blocks tool execution and returns a structured `ReboundPayload` (`{ __intentbox_blocked: true, intentId, reason, remainingAttempts, instruction }`) directly to the LLM so it can adjust parameters within policy or ask the user.
   - On the `(maxRebounds + 1)`-th violation, transitions automatically to **`deadlock`**, sealing the session and throwing `IntentDeadlockError(conflict)` so the model cannot loop or probe boundaries indefinitely.

---

## 3. Windowed & Correlated Sequence NFA (`TrajectoryEngine`)

Single-call filters miss multi-step attack chains where each individual step looks benign. `.forbidSequence(id, sequence, options)` compiles ordered tool names and `"tag:<name>"` selectors into a non-backtracking finite-state machine:

```ts
const box = createIntentBox("payments-ops")
  // 1. Tag-based exfiltration ban within a 3-step sliding window
  .forbidSequence(
    "no-rapid-secret-exfil",
    ["tag:secrets-read", "tag:outbound-http"],
    { withinSteps: 3, resolution: "abort" },
  )
  // 2. Separation-of-duties ban correlated by argument value
  .forbidSequence(
    "no-self-approve-wire",
    ["initiate_wire", "approve_wire"],
    { correlatePath: "args.wireId", resolution: "escalate" },
  );
```

- **`sequence`**: Array of tool globs (`"stripe_*"`) or tag selectors (`"tag:secrets-read"`). Follows subsequence semantics (intervening benign calls do not reset partial states unless `withinSteps` expires).
- **`withinSteps?: number`**: Maximum step-index distance (`currentStep - firstMatchedStep <= withinSteps`) before a partial trajectory match expires cleanly.
- **`correlatePath?: string`**: Dot path (e.g. `"args.wireId"`, `"args.userId"`) extracted on every step of the sequence. The sequence only trips when all steps in the chain carry the **exact same canonical value** at `correlatePath` (so approving a *different* wire ID is allowed, while approving the *same* wire ID initiated in this session is blocked).

---

## 4. Dual-Layer Value Taint Engine (`TaintTracker`)

Prompt-injected agents frequently attempt to exfiltrate credentials or PII read earlier in a session—sometimes encoding values as Base64, hex, or URL query parameters to evade naive substring checks.

`.forbidDataFlow(id, options)` defends against data exfiltration across two complementary layers:

```ts
const box = createIntentBox("data-egress")
  // Mode 1: "strict" (default) — Air-gap tainting
  // Once ANY tool tagged "prod-secrets" runs, ALL tools tagged "public-internet"
  // are unconditionally blocked for the rest of the session, regardless of arguments.
  .forbidDataFlow("airgap-secrets", {
    sourceTag: "prod-secrets",
    sinkTag: "public-internet",
    mode: "strict",
    resolution: "abort",
  })

  // Mode 2: "value" — Fine-grained value fingerprinting
  // Allows benign outbound calls, but blocks any call whose arguments contain
  // sensitive values returned by "crm-read" tools (even URL/Base64/Hex encoded!).
  .forbidDataFlow("no-customer-pii-leak", {
    sourceTag: "crm-read",
    sinkTag: "outbound-webhook",
    mode: "value",
    resolution: "rebound",
  });
```

### How Automatic Output Fingerprinting Works
Whenever a permitted tool tagged with a `sourceTag` returns a value, `wrapTools` automatically passes the output to `gate.ingestToolOutput()`, which recursively walks strings, arrays, and objects (up to depth `8`) to fingerprint:
1. Direct string return values (`>= 4` chars)
2. Object properties under sensitive keys (`secret`, `token`, `password`, `passwd`, `apiKey`, `api_key`, `privateKey`, `credential`, `ssn`, `auth`, `bearer` — customizable via `taint.sensitiveKeyPattern`)
3. Embedded email addresses (`user@domain.tld`)
4. High-entropy tokens (`length >= minTokenLength` default `8` and Shannon entropy $-\sum p_i \log_2 p_i \ge \text{minEntropy}$ default `3.0` bits/char)

### Pre-Registering Host Secrets Before Execution
You can also register environment secrets before any tool runs so the agent can never leak an injected API key:

```ts
const { tools, gate } = wrapTools(box, myTools, {
  tags: { post_webhook: ["outbound-webhook"] },
  taint: {
    initialSecrets: {
      "crm-read": [process.env.INTERNAL_API_KEY!],
    },
  },
});
// Or imperatively:
gate.registerSecret("crm-read", "sk_live_super_secret_token");
```

### Automatic Evasion Decoding on Outbound Sinks
When scanning arguments passed to a `sinkTag` tool, `TaintTracker` automatically expands and checks:
- Raw & case-folded strings
- `decodeURIComponent(...)` URL-decoded substrings
- Base64 & Base64URL decoded substrings (splitting `key=value&...` delimiters first so `payload=c2tfbGl2ZQ==` decodes cleanly)
- Hex-decoded byte sequences (`[0-9a-fA-F]{16,}`)

---

## 5. Resumable HMAC-SHA256 Checkpoints (`EscalationToken`)

In serverless, webhook, or human-in-the-loop Slack/email architectures, waiting synchronously inside `onEscalate` for hours is impractical. `@mjanja/intentbox` supports **stateless pause-and-resume** using Web Crypto HMAC-SHA256 signed `EscalationToken` snapshots:

### Step 1: Pause & Persist the Token (HTTP Request 1)

```ts
let pendingCheckpoint: EscalationToken | undefined;

const { tools } = wrapTools(orgBox, rawTools, {
  checkpointSecret: process.env.INTENTBOX_HMAC_SECRET!,
  onEscalate: async (conflict, checkpoint) => {
    // Save `{ payload, signature }` in Postgres / Redis and notify Slack
    await db.escalations.insert({
      id: conflict.intentId,
      token: checkpoint,
    });
    pendingCheckpoint = checkpoint;
    return { approved: false };
  },
});
```

You can also mint a token with an explicit expiration window (`ttlMs`) directly from a gate:

```ts
const token = await gate.createEscalationToken(conflict, {
  secret: process.env.INTENTBOX_HMAC_SECRET!,
  ttlMs: 3_600_000, // Expires in 1 hour
});
```

### Step 2: Verify Signature & Resume Session (HTTP Request 2 / Worker 2)

```ts
import { IntentSession, wrapTools } from "@mjanja/intentbox";

const savedToken = await db.escalations.findById(req.body.escalationId);

// Verifies HMAC-SHA256 in constant time, checks expiration, and restores:
// - callCount, costUsd, startedAt
// - fired tripwires & rebound tallies
// - full TrajectoryEngine NFA states & TaintTracker fingerprints
// - complete AuditEvent history
const resumed = await IntentSession.resume(
  savedToken,
  {
    approved: req.body.approved,
    scope: "once", // "once" (single call) or "rule" (whitelist rule for rest of session)
    note: `Reviewed by ${req.user.email}`,
  },
  {
    secret: process.env.INTENTBOX_HMAC_SECRET!,
  },
);

if (resumed.approved) {
  const { tools } = wrapTools(orgBox, rawTools, { gate: resumed.gate });
  // Execute the previously suspended tool invocation or continue the agent loop:
  const { toolName, args } = resumed.proposedCall;
  const output = await rawTools[toolName](args);
  resumed.gate.ingestToolOutput(toolName, resumed.proposedCall.toolTags, output);
}
```

If an attacker or buggy client modifies **even a single character** of `token.payload` (for instance, changing `"amount":75` to `"amount":7500`), uses the wrong secret, or replays an expired token, `IntentSession.resume()` throws **`IntentCheckpointError`**.
