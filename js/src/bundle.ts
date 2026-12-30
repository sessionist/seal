// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Sessionist

// The bundle (format section 3): the span or log record as it stood, in OTLP's JSON encoding.
//
// Values are typed the way the OpenTelemetry JS OTLP exporter types them, in the same order of
// checks, so that an opened span equals what an unsealed export would have carried.

export const FORMAT_VERSION = 1;

export type Attributes = Record<string, unknown>;

export interface AnyValue {
  stringValue?: string;
  boolValue?: boolean;
  intValue?: string;
  doubleValue?: number | string;
  bytesValue?: string;
  arrayValue?: { values: AnyValue[] };
  kvlistValue?: { values: KeyValue[] };
}
export interface KeyValue {
  key: string;
  value: AnyValue;
}

export interface EventView {
  name: string;
  timeUnixNano: string | undefined;
  attributes: Attributes;
}
export interface LinkView {
  traceId: string;
  spanId: string;
  attributes: Attributes;
}
export interface SpanView {
  traceId: string;
  spanId: string;
  parentSpanId: string | undefined;
  name: string;
  /** The OTLP number: 1 internal, 2 server, 3 client, 4 producer, 5 consumer. */
  kind: number;
  startTimeUnixNano: string | undefined;
  endTimeUnixNano: string | undefined;
  attributes: Attributes;
  /** The OTLP number: 0 unset, 1 ok, 2 error. */
  statusCode: number;
  statusMessage: string | undefined;
  events: EventView[];
  links: LinkView[];
}
export interface LogView {
  traceId: string | undefined;
  spanId: string | undefined;
  timeUnixNano: string | undefined;
  observedTimeUnixNano: string | undefined;
  severityNumber: number | undefined;
  severityText: string | undefined;
  eventName: string | undefined;
  body: unknown;
  attributes: Attributes;
}

const ZERO_TRACE_ID = "0".repeat(32);
const ZERO_SPAN_ID = "0".repeat(16);

/** An OpenTelemetry HrTime, `[seconds, nanoseconds]`, as a decimal string of nanoseconds. */
export function nanos(time: unknown): string | undefined {
  if (!Array.isArray(time) || time.length !== 2) return undefined;
  const [seconds, rest] = time as [unknown, unknown];
  if (typeof seconds !== "number" || typeof rest !== "number") return undefined;
  return (BigInt(Math.trunc(seconds)) * 1_000_000_000n + BigInt(Math.trunc(rest))).toString();
}

export function anyValue(value: unknown): AnyValue {
  const type = typeof value;
  if (type === "string") return { stringValue: value as string };
  if (type === "number") {
    const number = value as number;
    // The exporter calls every whole number an integer. Past the range a JavaScript number holds
    // exactly, that is a double in all but name, and it is written as one here.
    if (Number.isSafeInteger(number)) return { intValue: number.toString() };
    if (Number.isNaN(number)) return { doubleValue: "NaN" };
    if (!Number.isFinite(number)) return { doubleValue: number > 0 ? "Infinity" : "-Infinity" };
    return { doubleValue: number };
  }
  if (type === "boolean") return { boolValue: value as boolean };
  if (value instanceof Uint8Array) return { bytesValue: Buffer.from(value).toString("base64") };
  if (Array.isArray(value)) return { arrayValue: { values: value.map(anyValue) } };
  if (type === "object" && value !== null) {
    return { kvlistValue: { values: Object.entries(value as object).map(([key, item]) => ({ key, value: anyValue(item) })) } };
  }
  return {};
}

export function attributes(values: Attributes | undefined): KeyValue[] {
  return Object.entries(values ?? {}).map(([key, value]) => ({ key, value: anyValue(value) }));
}

export function spanDocument(view: SpanView): Record<string, unknown> {
  const span: Record<string, unknown> = { traceId: view.traceId, spanId: view.spanId };
  if (view.parentSpanId) span["parentSpanId"] = view.parentSpanId;
  span["name"] = view.name;
  span["kind"] = view.kind;
  if (view.startTimeUnixNano !== undefined) span["startTimeUnixNano"] = view.startTimeUnixNano;
  if (view.endTimeUnixNano !== undefined) span["endTimeUnixNano"] = view.endTimeUnixNano;
  span["attributes"] = attributes(view.attributes);
  span["events"] = view.events.map((event) => {
    const item: Record<string, unknown> = {};
    if (event.timeUnixNano !== undefined) item["timeUnixNano"] = event.timeUnixNano;
    item["name"] = event.name;
    item["attributes"] = attributes(event.attributes);
    return item;
  });
  span["links"] = view.links.map((link) => ({ traceId: link.traceId, spanId: link.spanId, attributes: attributes(link.attributes) }));
  const status: Record<string, unknown> = { code: view.statusCode };
  if (view.statusMessage) status["message"] = view.statusMessage;
  span["status"] = status;
  return { v: FORMAT_VERSION, span };
}

export function logDocument(view: LogView): Record<string, unknown> {
  const record: Record<string, unknown> = {};
  if (view.timeUnixNano !== undefined && view.timeUnixNano !== "0") record["timeUnixNano"] = view.timeUnixNano;
  if (view.observedTimeUnixNano !== undefined && view.observedTimeUnixNano !== "0") record["observedTimeUnixNano"] = view.observedTimeUnixNano;
  if (view.severityNumber) record["severityNumber"] = view.severityNumber;
  if (view.severityText) record["severityText"] = view.severityText;
  if (view.eventName) record["eventName"] = view.eventName;
  if (view.body !== undefined && view.body !== null) record["body"] = anyValue(view.body);
  record["attributes"] = attributes(view.attributes);
  if (view.traceId && view.traceId !== ZERO_TRACE_ID) record["traceId"] = view.traceId;
  if (view.spanId && view.spanId !== ZERO_SPAN_ID) record["spanId"] = view.spanId;
  return { v: FORMAT_VERSION, logRecord: record };
}

/** One JSON document in UTF-8. */
export function toBytes(document: Record<string, unknown>): Buffer {
  return Buffer.from(JSON.stringify(document), "utf8");
}

export function spanInfo(traceId: string, spanId: string): Buffer {
  return Buffer.from(`sessionist.sealed/${FORMAT_VERSION} span ${traceId} ${spanId}`, "ascii");
}

export function logInfo(traceId: string | undefined, spanId: string | undefined): Buffer {
  return Buffer.from(`sessionist.sealed/${FORMAT_VERSION} log ${traceId || ZERO_TRACE_ID} ${spanId || ZERO_SPAN_ID}`, "ascii");
}
