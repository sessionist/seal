// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Sessionist

// Providers and readers for the tests, over three generations of the OpenTelemetry JS SDK that
// are installed side by side. A reader does in onEnd or onEmit what an exporter does when it is
// handed data: it serializes it there and then, so a change made afterwards cannot hide what
// went out.

import { generateKeyPairSync } from "node:crypto";
import { JsonLogsSerializer, JsonTraceSerializer } from "@opentelemetry/otlp-transformer";
import * as logs3 from "@opentelemetry/sdk-logs";
import * as trace3 from "@opentelemetry/sdk-trace";
import * as logs209 from "otel-logs-0.209";
import * as logs223 from "otel-logs-0.223";
import * as trace212 from "otel-trace-2.12";
import * as trace23 from "otel-trace-2.3";
import { type AnyValue, type KeyValue, logDocument, spanDocument } from "../src/bundle.js";
import { rawPublicKey } from "../src/hpke.js";
import { SealingLogRecordProcessor, SealingSpanProcessor } from "../src/processors.js";
import { type SealerOptions, readLog, readSpan } from "../src/sealer.js";
import { open } from "./open.js";

export interface Generation {
  name: string;
  trace: Record<string, any>;
  logs: Record<string, any>;
}

export const GENERATIONS: Generation[] = [
  { name: "sdk-trace-base 2.3.0, sdk-logs 0.209.0", trace: trace23, logs: logs209 },
  { name: "sdk-trace 2.12.2, sdk-logs 0.223.3", trace: trace212, logs: logs223 },
  { name: "sdk-trace 3.2.0, sdk-logs 3.2.0", trace: trace3, logs: logs3 },
];

const textForm = (prefix: string, raw: Buffer): string => prefix + raw.toString("base64url");

/** A key pair and a hashing secret, in raw bytes and in the format's text forms. */
export class Keys {
  readonly publicRaw: Buffer;
  readonly privateRaw: Buffer;
  readonly secretRaw: Buffer;
  readonly publicKey: string;
  readonly privateKey: string;
  readonly hashSecret: string;

  constructor(secretRaw: Buffer = Buffer.from(Array.from({ length: 32 }, (_, index) => index))) {
    const pair = generateKeyPairSync("x25519");
    this.publicRaw = rawPublicKey(pair.publicKey);
    this.privateRaw = Buffer.from(pair.privateKey.export({ format: "der", type: "pkcs8" }).subarray(-32));
    this.secretRaw = secretRaw;
    this.publicKey = textForm("sessionist_pk1_", this.publicRaw);
    this.privateKey = textForm("sessionist_sk1_", this.privateRaw);
    this.hashSecret = textForm("sessionist_hs1_", this.secretRaw);
  }
}

/** An OTLP JSON AnyValue as a plain value, for comparing in tests. */
export function plain(value: AnyValue): unknown {
  if (value.stringValue !== undefined) return value.stringValue;
  if (value.boolValue !== undefined) return value.boolValue;
  if (value.intValue !== undefined) return Number(value.intValue);
  if (value.doubleValue !== undefined) return Number(value.doubleValue);
  if (value.arrayValue !== undefined) return value.arrayValue.values.map(plain);
  if (value.kvlistValue !== undefined) return Object.fromEntries(value.kvlistValue.values.map((item) => [item.key, plain(item.value)]));
  if (value.bytesValue !== undefined) return value.bytesValue;
  return null;
}

export function attributeMap(items: KeyValue[]): Record<string, unknown> {
  return Object.fromEntries(items.map((item) => [item.key, plain(item.value)]));
}

const processorEnds = { forceFlush: () => Promise.resolve(), shutdown: () => Promise.resolve() };

export class SpanReader {
  wire = "";
  documents: Record<string, any>[] = [];
  spans: any[] = [];
  onStart(): void {}
  onEnd(span: any): void {
    this.wire += JSON.stringify({ attributes: span.attributes, events: span.events, links: span.links, status: span.status });
    try {
      this.wire += Buffer.from(JsonTraceSerializer.serializeRequest([span]) ?? []).toString("utf8");
    } catch {
      // a span of an older generation that this serializer does not take; the JSON above stands
    }
    this.spans.push(span);
    this.documents.push(spanDocument(readSpan(span))["span"] as Record<string, any>);
  }
  forceFlush = processorEnds.forceFlush;
  shutdown = processorEnds.shutdown;
  get document(): Record<string, any> {
    if (this.documents.length !== 1) throw new Error(`${this.documents.length} spans were read`);
    return this.documents[0]!;
  }
  get attributes(): Record<string, unknown> {
    return attributeMap(this.document["attributes"]);
  }
}

/** Notes each span as it stood before sealing. Listed ahead of the sealer, its ending hook runs first. */
export class SpanRecorder {
  documents: Record<string, any>[] = [];
  onStart(): void {}
  onEnding(span: any): void {
    this.documents.push(spanDocument(readSpan(span)));
  }
  onEnd(): void {}
  forceFlush = processorEnds.forceFlush;
  shutdown = processorEnds.shutdown;
}

export interface Tracing {
  provider: any;
  tracer: any;
  reader: SpanReader;
  recorder: SpanRecorder;
  original: () => Record<string, any>;
}

/** `before` and `more` are span processors listed ahead of everything and after everything. */
export function tracing(
  generation: Generation,
  options: SealerOptions = {},
  extra: { sealerFirst?: boolean; spanLimits?: object; before?: object[]; more?: object[] } = {},
): Tracing {
  const sdk = generation.trace;
  const Provider = sdk["TracerProvider"] ?? sdk["BasicTracerProvider"];
  const reader = new SpanReader();
  const recorder = new SpanRecorder();
  const sealer = new SealingSpanProcessor(options);
  const spanProcessors = [...(extra.before ?? []), recorder, ...(extra.sealerFirst ? [sealer, reader] : [reader, sealer]), ...(extra.more ?? [])];
  const provider = new Provider({ spanProcessors, sampler: new sdk["AlwaysOnSampler"](), ...(extra.spanLimits ? { spanLimits: extra.spanLimits } : {}) });
  return {
    provider,
    tracer: provider.getTracer("tests"),
    reader,
    recorder,
    original: () => {
      if (recorder.documents.length !== 1) throw new Error(`${recorder.documents.length} spans were recorded`);
      return recorder.documents[0]!;
    },
  };
}

export class LogReader {
  wire = "";
  documents: Record<string, any>[] = [];
  onEmit(record: any): void {
    this.wire += JSON.stringify({ body: record.body, attributes: record.attributes });
    try {
      this.wire += Buffer.from(JsonLogsSerializer.serializeRequest([record]) ?? []).toString("utf8");
    } catch {
      // as for spans
    }
    this.documents.push(logDocument(readLog(record))["logRecord"] as Record<string, any>);
  }
  forceFlush = processorEnds.forceFlush;
  shutdown = processorEnds.shutdown;
  get document(): Record<string, any> {
    if (this.documents.length !== 1) throw new Error(`${this.documents.length} log records were read`);
    return this.documents[0]!;
  }
  get attributes(): Record<string, unknown> {
    return attributeMap(this.document["attributes"]);
  }
}

export interface Logging {
  provider: any;
  logger: any;
  reader: LogReader;
  original: () => Record<string, any>;
}

export function logging(generation: Generation, options: SealerOptions = {}, extra: { sealerLast?: boolean; logRecordLimits?: object } = {}): Logging {
  const before: Record<string, any>[] = [];
  const recorder = { onEmit: (record: any) => void before.push(logDocument(readLog(record))), ...processorEnds };
  const reader = new LogReader();
  const sealer = new SealingLogRecordProcessor(options);
  const processors = [recorder, ...(extra.sealerLast ? [reader, sealer] : [sealer, reader])];
  const provider = new generation.logs["LoggerProvider"]({ processors, ...(extra.logRecordLimits ? { logRecordLimits: extra.logRecordLimits } : {}) });
  return {
    provider,
    logger: provider.getLogger("tests"),
    reader,
    original: () => {
      if (before.length !== 1) throw new Error(`${before.length} log records were recorded`);
      return before[0]!;
    },
  };
}

/** Opens what a sealer left on a span or log record. Throws when the value does not open. */
export function openBundle(attributes: Record<string, unknown>, kind: "span" | "log", traceId: string, spanId: string, privateRaw: Buffer): Record<string, any> {
  const info = Buffer.from(`sessionist.sealed/${String(attributes["sessionist.sealed.v"])} ${kind} ${traceId} ${spanId}`, "ascii");
  const plaintext = open(privateRaw, info, Buffer.from(String(attributes["sessionist.sealed"]), "base64"));
  if (plaintext.length !== attributes["sessionist.sealed.bytes"]) throw new Error("the bundle's length is not the one the span states");
  return JSON.parse(plaintext.toString("utf8")) as Record<string, any>;
}
