import type { AuditEvent } from "../ast/types.js";
import { deepFreeze, fnv1a64 } from "../ast/canonical.js";

export type OtelAttributeValue =
  | { readonly stringValue: string }
  | { readonly intValue: string }
  | { readonly boolValue: boolean }
  | { readonly arrayValue: { readonly values: ReadonlyArray<{ readonly stringValue: string }> } };

export interface OtelKeyValue {
  readonly key: string;
  readonly value: OtelAttributeValue;
}

export interface OtelSpanEvent {
  readonly name: string;
  readonly timeUnixNano: string;
  readonly attributes: ReadonlyArray<OtelKeyValue>;
}

export interface IntentBoxOtelSpan {
  readonly traceId: string;
  readonly spanId: string;
  readonly parentSpanId?: string;
  readonly name: string;
  readonly kind: 1; // SPAN_KIND_INTERNAL in OTLP JSON
  readonly startTimeUnixNano: string;
  readonly endTimeUnixNano: string;
  readonly attributes: ReadonlyArray<OtelKeyValue>;
  readonly events: ReadonlyArray<OtelSpanEvent>;
  readonly status: {
    /** 1 = STATUS_CODE_OK, 2 = STATUS_CODE_ERROR */
    readonly code: 1 | 2;
    readonly message?: string;
  };
}

export interface OtlpTracesPayload {
  readonly resourceSpans: ReadonlyArray<{
    readonly resource: {
      readonly attributes: ReadonlyArray<OtelKeyValue>;
    };
    readonly scopeSpans: ReadonlyArray<{
      readonly scope: { readonly name: string; readonly version: string };
      readonly spans: ReadonlyArray<IntentBoxOtelSpan>;
    }>;
  }>;
}

export interface OtelAuditSinkOptions {
  /** 32-hex-char W3C traceId; auto-generated deterministically if omitted. */
  readonly traceId?: string;
  /** Optional 16-hex-char parent spanId. */
  readonly parentSpanId?: string;
  /** Service name recorded on OTLP resource attributes. Defaults to "intentbox-agent". */
  readonly serviceName?: string;
  /** Optional callback invoked immediately as each span is recorded. */
  readonly onSpan?: (span: IntentBoxOtelSpan) => void;
}

export interface OtelAuditSink {
  readonly traceId: string;
  readonly onAudit: (event: AuditEvent) => void;
  getSpans(): ReadonlyArray<IntentBoxOtelSpan>;
  toOtlpPayload(): OtlpTracesPayload;
}

function generate32HexId(seed: string): string {
  return fnv1a64(`hi:${seed}`) + fnv1a64(`lo:${seed}`);
}

/**
 * Structured OpenTelemetry audit sink converting IntentGate AuditEvents into OTLP/JSON spans
 * with first-class events for tripwire contractions, escalations, and deadlocks.
 */
export function createOtelAuditSink(options: OtelAuditSinkOptions = {}): OtelAuditSink {
  const traceId = options.traceId ?? generate32HexId(`trace:${Date.now()}`);
  const serviceName = options.serviceName ?? "intentbox-agent";
  const spans: IntentBoxOtelSpan[] = [];

  const onAudit = (event: AuditEvent): void => {
    const timeNano = (BigInt(event.timestamp) * 1_000_000n).toString();
    const spanId = fnv1a64(`${traceId}:${event.boxId}:${event.index}:${event.timestamp}`);

    const attributes: OtelKeyValue[] = [
      { key: "intentbox.box_id", value: { stringValue: event.boxId } },
      { key: "intentbox.audit_index", value: { intValue: String(event.index) } },
      { key: "intentbox.decision", value: { stringValue: event.decision } },
      { key: "gen_ai.tool.name", value: { stringValue: event.toolName } },
    ];

    if (event.toolTags.length > 0) {
      attributes.push({
        key: "intentbox.tool.tags",
        value: {
          arrayValue: {
            values: event.toolTags.map((t) => ({ stringValue: t })),
          },
        },
      });
    }
    if (event.intentId !== undefined) {
      attributes.push({ key: "intentbox.intent_id", value: { stringValue: event.intentId } });
    }
    if (event.taintedLabels !== undefined && event.taintedLabels.length > 0) {
      attributes.push({
        key: "intentbox.taint.labels",
        value: {
          arrayValue: {
            values: event.taintedLabels.map((l) => ({ stringValue: l })),
          },
        },
      });
    }

    const spanEvents: OtelSpanEvent[] = [];
    for (const twId of event.tripwiresFired ?? []) {
      spanEvents.push({
        name: "intentbox.tripwire.contracted",
        timeUnixNano: timeNano,
        attributes: [{ key: "intentbox.tripwire_id", value: { stringValue: twId } }],
      });
    }

    if (event.decision === "deadlock") {
      spanEvents.push({
        name: "intentbox.deadlock",
        timeUnixNano: timeNano,
        attributes:
          event.intentId !== undefined
            ? [{ key: "intentbox.intent_id", value: { stringValue: event.intentId } }]
            : [],
      });
    } else if (event.decision === "escalate" || event.decision === "override") {
      spanEvents.push({
        name: `intentbox.${event.decision}`,
        timeUnixNano: timeNano,
        attributes: [
          ...(event.intentId !== undefined
            ? [{ key: "intentbox.intent_id", value: { stringValue: event.intentId } }]
            : []),
          ...(event.note !== undefined
            ? [{ key: "intentbox.note", value: { stringValue: event.note } }]
            : []),
        ],
      });
    }

    const isError = event.decision === "abort" || event.decision === "deadlock";
    const span: IntentBoxOtelSpan = deepFreeze({
      traceId,
      spanId,
      ...(options.parentSpanId !== undefined ? { parentSpanId: options.parentSpanId } : {}),
      name: `intentbox.gate.${event.toolName}`,
      kind: 1 as const,
      startTimeUnixNano: timeNano,
      endTimeUnixNano: timeNano,
      attributes,
      events: spanEvents,
      status: isError
        ? {
            code: 2 as const,
            message: `Blocked by ${event.decision}${event.intentId ? ` (${event.intentId})` : ""}`,
          }
        : { code: 1 as const },
    });

    spans.push(span);
    options.onSpan?.(span);
  };

  return Object.freeze({
    traceId,
    onAudit,
    getSpans: () => Object.freeze([...spans]),
    toOtlpPayload: (): OtlpTracesPayload =>
      deepFreeze({
        resourceSpans: [
          {
            resource: {
              attributes: [{ key: "service.name", value: { stringValue: serviceName } }],
            },
            scopeSpans: [
              {
                scope: { name: "@mjanja/intentbox", version: "0.2.0" },
                spans: [...spans],
              },
            ],
          },
        ],
      }),
  });
}
