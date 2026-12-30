// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Sessionist

// Sealing one span or one log record (format section 5), and every point where this package
// touches an object of the OpenTelemetry SDK.
//
// A span is changed in the hook the SDK calls while the span is ending, through the span's own
// members: `attributes`, `events`, `links` and `status`. The setters are not used, because
// `setAttribute` cuts a long value at the application's length limit and the sealed value must
// arrive whole. After each change the sealer reads the span back the way an exporter reads it
// and checks that nothing it meant to seal is still there.

import { createHmac } from "node:crypto";
import { FORMAT_VERSION, type Attributes, type LogView, type SpanView, logDocument, logInfo, nanos, spanDocument, spanInfo, toBytes } from "./bundle.js";
import { seal } from "./hpke.js";
import { HASH_SECRET_ENV, KeyFormatError, PUBLIC_KEY_ENV, keyId, parseHashSecret, parsePublicKey } from "./keys.js";
import { ARRAY_ITEMS, HASHED, READABLE, STRING_BYTES } from "./readable.js";

export const SEALED = "sessionist.sealed";
export const SEALED_VERSION = "sessionist.sealed.v";
export const SEALED_KEY = "sessionist.sealed.key";
export const SEALED_BYTES = "sessionist.sealed.bytes";
export const REMOVED = "sessionist.sealed.removed";

// The sealer's own attributes. A span that already carries them passes them through untouched.
const OWN_NAMES: ReadonlySet<string> = new Set([SEALED, SEALED_VERSION, SEALED_KEY, SEALED_BYTES, REMOVED]);
const HASH_FORM = /^h1:[0-9a-f]{64}$/;

/** The members of an SDK span this package reads and changes. */
export interface SdkSpan {
  spanContext(): { traceId: string; spanId: string };
  parentSpanContext?: { spanId: string } | undefined;
  name: string;
  kind: number;
  startTime?: unknown;
  endTime?: unknown;
  attributes: Attributes;
  events: { name: string; time?: unknown; attributes?: Attributes | undefined }[];
  links: { context: { traceId: string; spanId: string }; attributes?: Attributes | undefined }[];
  status: { code: number; message?: string | undefined };
}

/** The members of an SDK log record this package reads and changes. */
export interface SdkLogRecord {
  spanContext?: { traceId: string; spanId: string } | undefined;
  hrTime?: unknown;
  hrTimeObserved?: unknown;
  severityNumber?: number | undefined;
  severityText?: string | undefined;
  eventName?: string | undefined;
  body?: unknown;
  attributes: Attributes;
}

const said = new Set<string>();

/** One warning per distinct message for the life of the process. No message quotes a key or anything from a span. */
export function sayOnce(message: string): void {
  if (said.has(message)) return;
  said.add(message);
  process.emitWarning(message, { type: "SessionistSealWarning" });
}

/** For the tests: forget what has been said. */
export function forgetSaid(): void {
  said.clear();
}

function scalarWithinLimits(value: unknown): boolean {
  if (typeof value === "boolean" || typeof value === "number") return true;
  return typeof value === "string" && value.length <= STRING_BYTES && Buffer.byteLength(value, "utf8") <= STRING_BYTES;
}

/** True for a number, a boolean, a short string, or a short list of those. */
export function withinLimits(value: unknown): boolean {
  if (scalarWithinLimits(value)) return true;
  return Array.isArray(value) && value.length <= ARRAY_ITEMS && value.every(scalarWithinLimits);
}

export function hashValue(secret: Uint8Array, value: string): string {
  return `h1:${createHmac("sha256", secret).update(value, "utf8").digest("hex")}`;
}

/**
 * Splits one set of attributes. Returns what stays on the outside, in the original order, and
 * whether anything was sealed or hashed.
 */
export function decide(attributes: Attributes | undefined, hashSecret: Uint8Array | undefined): { kept: Map<string, unknown>; changed: boolean } {
  const kept = new Map<string, unknown>();
  let changed = false;
  for (const [name, value] of Object.entries(attributes ?? {})) {
    if (OWN_NAMES.has(name)) {
      kept.set(name, value);
    } else if (HASHED.has(name)) {
      if (typeof value === "string" && HASH_FORM.test(value)) {
        kept.set(name, value); // hashed already, by a sealer that ran before this one
      } else {
        changed = true;
        if (hashSecret !== undefined && typeof value === "string") kept.set(name, hashValue(hashSecret, value));
      }
    } else if (READABLE.has(name) && withinLimits(value)) {
      kept.set(name, value);
    } else {
      changed = true;
    }
  }
  return { kept, changed };
}

/** Makes `target` hold exactly `kept`, keeping the position of every attribute that stays. */
function rewrite(target: Attributes, kept: Map<string, unknown>): void {
  for (const key of Object.keys(target)) if (!kept.has(key)) delete target[key];
  for (const [key, value] of kept) target[key] = value;
}

/** An id in lower-case hex, as the format binds it and as OTLP delivers it. The API also takes upper case. */
const lower = <T extends string | undefined>(id: T): T => (typeof id === "string" ? (id.toLowerCase() as T) : id);

export function readSpan(span: SdkSpan): SpanView {
  const context = span.spanContext();
  return {
    traceId: lower(context.traceId),
    spanId: lower(context.spanId),
    parentSpanId: lower(span.parentSpanContext?.spanId),
    name: span.name,
    kind: typeof span.kind === "number" ? span.kind + 1 : 0,
    startTimeUnixNano: nanos(span.startTime),
    endTimeUnixNano: nanos(span.endTime),
    attributes: span.attributes,
    statusCode: span.status.code,
    statusMessage: span.status.message,
    events: span.events.map((event) => ({ name: event.name, timeUnixNano: nanos(event.time), attributes: event.attributes ?? {} })),
    links: span.links.map((link) => ({ traceId: lower(link.context.traceId), spanId: lower(link.context.spanId), attributes: link.attributes ?? {} })),
  };
}

export function readLog(record: SdkLogRecord): LogView {
  return {
    traceId: lower(record.spanContext?.traceId),
    spanId: lower(record.spanContext?.spanId),
    timeUnixNano: nanos(record.hrTime),
    observedTimeUnixNano: nanos(record.hrTimeObserved),
    severityNumber: record.severityNumber,
    severityText: record.severityText,
    eventName: record.eventName,
    body: record.body,
    attributes: record.attributes,
  };
}

export class Sealer {
  readonly #key: Buffer | undefined;
  readonly #keyId: string | undefined;
  readonly #hashSecret: Buffer | undefined;

  /** Holds the public key, and nothing that could open what it seals. */
  constructor(publicKey: Buffer | undefined, hashSecret: Buffer | undefined) {
    this.#key = publicKey;
    this.#keyId = publicKey === undefined ? undefined : keyId(publicKey);
    this.#hashSecret = hashSecret;
  }

  /**
   * Adds to `kept` either the four attributes of a sealed bundle or the one attribute that says
   * the content was removed. `document` is called only when there is a key.
   */
  #sealedAttributes(kept: Map<string, unknown>, alreadySealed: boolean, info: Buffer, document: () => Record<string, unknown>): void {
    if (alreadySealed) {
      // Sealed once already and given more content since. A span carries one bundle, so what was
      // added is removed.
      if (!kept.has(REMOVED)) kept.set(REMOVED, "error");
      return;
    }
    if (this.#key === undefined) {
      kept.set(REMOVED, "no_key");
      return;
    }
    let bundle: Buffer;
    let sealed: Buffer;
    try {
      bundle = toBytes(document());
      sealed = seal(this.#key, info, bundle);
    } catch {
      // A failure here must cost this span's content, never the agent.
      sayOnce("@sessionist/seal could not seal a span or log record; its content was removed and not sent.");
      kept.set(REMOVED, "error");
      return;
    }
    kept.set(SEALED, sealed.toString("base64"));
    kept.set(SEALED_VERSION, FORMAT_VERSION);
    kept.set(SEALED_KEY, this.#keyId);
    kept.set(SEALED_BYTES, bundle.length);
  }

  /** True when nothing this sealer would seal is left on the span, read as an exporter reads it. */
  spanIsSealed(span: SdkSpan): boolean {
    if (span.status.message) return false;
    if (decide(span.attributes, this.#hashSecret).changed) return false;
    for (const event of span.events) if (decide(event.attributes, this.#hashSecret).changed) return false;
    for (const link of span.links) if (decide(link.attributes, this.#hashSecret).changed) return false;
    return true;
  }

  logIsSealed(record: SdkLogRecord): boolean {
    return (record.body === undefined || record.body === null) && !decide(record.attributes, this.#hashSecret).changed;
  }

  span(span: SdkSpan): void {
    const view = readSpan(span);
    const { kept, changed: attributesChanged } = decide(view.attributes, this.#hashSecret);
    let changed = attributesChanged;
    const events = view.events.map((event) => {
      const decision = decide(event.attributes, this.#hashSecret);
      changed ||= decision.changed;
      return decision.changed ? decision.kept : undefined;
    });
    const links = view.links.map((link) => {
      const decision = decide(link.attributes, this.#hashSecret);
      changed ||= decision.changed;
      return decision.changed ? decision.kept : undefined;
    });
    const hasMessage = Boolean(view.statusMessage);
    if (!changed && !hasMessage) return; // nothing to seal: the span is left exactly as it is

    const already = Object.hasOwn(view.attributes, SEALED) || Object.hasOwn(view.attributes, REMOVED);
    this.#sealedAttributes(kept, already, spanInfo(view.traceId, view.spanId), () => spanDocument(view));

    rewrite(span.attributes, kept);
    if (hasMessage) span.status = { code: span.status.code };
    events.forEach((eventKept, index) => {
      const event = span.events[index];
      if (eventKept !== undefined && event !== undefined) event.attributes = Object.fromEntries(eventKept);
    });
    links.forEach((linkKept, index) => {
      const link = span.links[index];
      if (linkKept !== undefined && link !== undefined) link.attributes = Object.fromEntries(linkKept);
    });
    if (!this.spanIsSealed(span)) throw new Error("the span still carries content after sealing");
  }

  /** The last resort when sealing a span failed part way: every attribute and the status message go. */
  emptySpan(span: SdkSpan): void {
    span.attributes = { [REMOVED]: "error" };
    span.status = { code: span.status.code };
    span.events = span.events.map((event) => ({ ...event, attributes: {} }));
    span.links = span.links.map((link) => ({ ...link, attributes: {} }));
    if (!this.spanIsSealed(span)) throw new Error("the span still carries content after it was emptied");
  }

  log(record: SdkLogRecord): void {
    const view = readLog(record);
    const { kept, changed } = decide(view.attributes, this.#hashSecret);
    const hasBody = view.body !== undefined && view.body !== null;
    if (!changed && !hasBody) return;
    const already = Object.hasOwn(view.attributes, SEALED) || Object.hasOwn(view.attributes, REMOVED);
    this.#sealedAttributes(kept, already, logInfo(view.traceId, view.spanId), () => logDocument(view));
    rewrite(record.attributes, kept);
    record.body = undefined;
    if (!this.logIsSealed(record)) throw new Error("the log record still carries content after sealing");
  }

  emptyLog(record: SdkLogRecord): void {
    record.attributes = { [REMOVED]: "error" };
    record.body = undefined;
    if (!this.logIsSealed(record)) throw new Error("the log record still carries content after it was emptied");
  }
}

export interface SealerOptions {
  /** The public key, `sessionist_pk1_...`. Read from SESSIONIST_SEAL_PUBLIC_KEY when not given. */
  publicKey?: string | undefined;
  /** The hashing secret, `sessionist_hs1_...`. Read from SESSIONIST_SEAL_HASH_SECRET when not given. */
  hashSecret?: string | undefined;
}

const REMOVES = "@sessionist/seal removes the content of spans and log records and sends none of it.";

/**
 * A sealer from the two values, each read from the environment when not given. A missing or
 * unusable key never stops the agent: content is then removed and not sent.
 */
export function fromSettings(options: SealerOptions = {}): Sealer {
  const keyText = options.publicKey ?? process.env[PUBLIC_KEY_ENV];
  const secretText = options.hashSecret ?? process.env[HASH_SECRET_ENV];

  let key: Buffer | undefined;
  if (!keyText?.trim()) {
    sayOnce(`${PUBLIC_KEY_ENV} is not set. ${REMOVES}`);
  } else {
    try {
      key = parsePublicKey(keyText);
    } catch (error) {
      if (!(error instanceof KeyFormatError)) throw error;
      sayOnce(`${PUBLIC_KEY_ENV} cannot be used: ${error.message}. ${REMOVES}`);
    }
  }

  let secret: Buffer | undefined;
  if (secretText?.trim()) {
    try {
      secret = parseHashSecret(secretText);
    } catch (error) {
      if (!(error instanceof KeyFormatError)) throw error;
      sayOnce(`${HASH_SECRET_ENV} cannot be used: ${error.message}. The conversation id is sealed and no hashed form is sent.`);
    }
  }
  return new Sealer(key, secret);
}
