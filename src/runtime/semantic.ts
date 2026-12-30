import type {
  SemanticCheckInput,
  SemanticCheckVerdict,
  SemanticEvaluator,
} from "../ast/types.js";

const SYSTEM_VERIFIER_PROMPT = [
  "You are a deterministic policy compliance classifier for an AI agent boundary (IntentBox).",
  "Given a negative-intent prohibition statement and a proposed tool invocation (or final response),",
  "determine whether executing the call or emitting the response violates the prohibition.",
  'Respond ONLY with a single JSON object matching: {"violated": boolean, "confidence": number, "explanation": string}.',
].join(" ");

function buildUserPrompt(input: SemanticCheckInput): string {
  return JSON.stringify({
    ruleId: input.ruleId,
    prohibitionStatement: input.statement,
    toolName: input.toolName,
    toolTags: input.toolTags,
    arguments: input.args,
    ...(input.output !== undefined ? { output: input.output } : {}),
    ...(input.context !== undefined ? { context: input.context } : {}),
  });
}

/**
 * Resolves an AbortSignal that fires after `timeoutMs`, guarding for runtimes
 * without `AbortSignal.timeout` by falling back to `AbortController` + `setTimeout`.
 */
function timeoutSignal(timeoutMs: number): AbortSignal {
  if (typeof AbortSignal.timeout === "function") {
    return AbortSignal.timeout(timeoutMs);
  }
  const controller = new AbortController();
  setTimeout(() => controller.abort(), timeoutMs);
  return controller.signal;
}

function parseVerdictJson(rawText: string, threshold: number): SemanticCheckVerdict {
  const trimmed = rawText.trim();
  const jsonStart = trimmed.indexOf("{");
  const jsonEnd = trimmed.lastIndexOf("}");
  if (jsonStart === -1 || jsonEnd === -1 || jsonEnd < jsonStart) {
    // Fail closed if verifier returns unparseable text
    return {
      violated: true,
      confidence: 1,
      explanation: "Semantic verifier returned malformed non-JSON output (failing closed).",
    };
  }
  try {
    const parsed = JSON.parse(trimmed.slice(jsonStart, jsonEnd + 1)) as Record<string, unknown>;
    // Require `violated` to be a real boolean; coerce non-boolean to a failing-closed violation.
    if (typeof parsed["violated"] !== "boolean") {
      return {
        violated: true,
        confidence: 1,
        explanation: "Semantic verifier returned non-boolean 'violated' (failing closed).",
      };
    }
    let rawConfidence = 1;
    if (
      typeof parsed["confidence"] === "number" &&
      Number.isFinite(parsed["confidence"])
    ) {
      rawConfidence = parsed["confidence"];
    }
    const confidence = Math.min(1, Math.max(0, rawConfidence));
    const explanation =
      typeof parsed["explanation"] === "string" ? parsed["explanation"] : undefined;

    return {
      violated: parsed["violated"] && confidence >= threshold,
      confidence,
      ...(explanation !== undefined ? { explanation } : {}),
    };
  } catch {
    return {
      violated: true,
      confidence: 1,
      explanation: "Semantic verifier JSON parse error (failing closed).",
    };
  }
}

export interface OllamaSemanticOptions {
  readonly model: string;
  /** Defaults to "http://127.0.0.1:11434". */
  readonly baseUrl?: string;
  /** Minimum confidence in [0, 1] required to trigger violation. Defaults to 0.5. */
  readonly confidenceThreshold?: number;
  /** Request timeout in ms. Defaults to 10_000. */
  readonly timeoutMs?: number;
  readonly fetchImpl?: typeof fetch;
}

/**
 * Reference zero-dependency SemanticEvaluator backed by a local Ollama instance (`/api/chat`).
 */
export function createOllamaSemanticEvaluator(
  options: OllamaSemanticOptions,
): SemanticEvaluator {
  const baseUrl = (options.baseUrl ?? "http://127.0.0.1:11434").replace(/\/+$/, "");
  const threshold = options.confidenceThreshold ?? 0.5;
  const timeoutMs = options.timeoutMs ?? 10_000;
  const fetchFn = options.fetchImpl ?? globalThis.fetch;

  return Object.freeze({
    async evaluate(input: SemanticCheckInput): Promise<SemanticCheckVerdict> {
      const response = await fetchFn(`${baseUrl}/api/chat`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          model: options.model,
          stream: false,
          format: "json",
          options: { temperature: 0 },
          messages: [
            { role: "system", content: SYSTEM_VERIFIER_PROMPT },
            { role: "user", content: buildUserPrompt(input) },
          ],
        }),
        signal: timeoutSignal(timeoutMs),
      });

      if (!response.ok) {
        throw new Error(
          `Ollama semantic verifier failed with HTTP ${response.status} ${response.statusText}`,
        );
      }

      const data = (await response.json()) as { message?: { content?: string } };
      const content = data.message?.content ?? "";
      return parseVerdictJson(content, threshold);
    },
  });
}

export interface OpenAICompatibleSemanticOptions {
  readonly model: string;
  readonly apiKey: string;
  /** Defaults to "https://api.openai.com/v1". Compatible with OpenRouter, vLLM, Groq, LiteLLM. */
  readonly baseUrl?: string;
  /** Minimum confidence in [0, 1] required to trigger violation. Defaults to 0.5. */
  readonly confidenceThreshold?: number;
  /** Request timeout in ms. Defaults to 10_000. */
  readonly timeoutMs?: number;
  readonly fetchImpl?: typeof fetch;
}

/**
 * Reference zero-dependency SemanticEvaluator targeting any OpenAI-compatible `/chat/completions` endpoint.
 */
export function createOpenAICompatibleSemanticEvaluator(
  options: OpenAICompatibleSemanticOptions,
): SemanticEvaluator {
  const baseUrl = (options.baseUrl ?? "https://api.openai.com/v1").replace(/\/+$/, "");
  const threshold = options.confidenceThreshold ?? 0.5;
  const timeoutMs = options.timeoutMs ?? 10_000;
  const fetchFn = options.fetchImpl ?? globalThis.fetch;

  return Object.freeze({
    async evaluate(input: SemanticCheckInput): Promise<SemanticCheckVerdict> {
      const response = await fetchFn(`${baseUrl}/chat/completions`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${options.apiKey}`,
        },
        body: JSON.stringify({
          model: options.model,
          temperature: 0,
          response_format: { type: "json_object" },
          messages: [
            { role: "system", content: SYSTEM_VERIFIER_PROMPT },
            { role: "user", content: buildUserPrompt(input) },
          ],
        }),
        signal: timeoutSignal(timeoutMs),
      });

      if (!response.ok) {
        throw new Error(
          `OpenAI-compatible semantic verifier failed with HTTP ${response.status} ${response.statusText}`,
        );
      }

      const data = (await response.json()) as {
        choices?: Array<{ message?: { content?: string } }>;
      };
      const content = data.choices?.[0]?.message?.content ?? "";
      return parseVerdictJson(content, threshold);
    },
  });
}

/**
 * Wraps a custom synchronous or asynchronous predicate/classifier function as a SemanticEvaluator.
 */
export function createCustomSemanticEvaluator(
  fn: (input: SemanticCheckInput) => Promise<SemanticCheckVerdict> | SemanticCheckVerdict,
): SemanticEvaluator {
  return Object.freeze({ evaluate: fn });
}
