// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Sessionist

import { createHash, createHmac } from "node:crypto";
import { readFileSync, readdirSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { ROOT_CONTEXT, trace } from "@opentelemetry/api";
import { JsonLogsSerializer } from "@opentelemetry/otlp-transformer";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { type KeyValue, attributes as encodeAttributes, logInfo, nanos, spanInfo, toBytes } from "../src/bundle.js";
import { KeyFormatError, keyId, parseHashSecret, parsePublicKey } from "../src/keys.js";
import { SealingLogRecordProcessor, SealingSpanProcessor } from "../src/processors.js";
import { ARRAY_ITEMS, HASHED, READABLE, REVISION, STRING_BYTES } from "../src/readable.js";
import { Sealer, decide, forgetSaid } from "../src/sealer.js";
import { MARK, SelfTestError, TESTED_SDK_VERSIONS, ensureSelfTest, findHostModules, forgetSelfTest, runSelfTest } from "../src/selftest.js";
import { GENERATIONS, type Generation, Keys, type Tracing, attributeMap, logging, openBundle, tracing } from "./helpers.js";

const MESSAGES = '[{"role":"user","parts":[{"type":"text","content":"SECRET héllo 你好"}]}]';
const OWN = ["sessionist.sealed", "sessionist.sealed.v", "sessionist.sealed.key", "sessionist.sealed.bytes"];
const OTHER = { traceId: "1".repeat(32), spanId: "2".repeat(16), traceFlags: 1 };
const ZERO_TRACE = "0".repeat(32);
const ZERO_SPAN = "0".repeat(16);

let warnings: ReturnType<typeof vi.spyOn>;
const said = (): string[] => warnings.mock.calls.map((call: unknown[]) => String(call[0]));

beforeEach(() => {
  forgetSaid();
  delete process.env["SESSIONIST_SEAL_PUBLIC_KEY"];
  delete process.env["SESSIONIST_SEAL_HASH_SECRET"];
  warnings = vi.spyOn(process, "emitWarning").mockImplementation(() => {});
});
afterEach(() => {
  vi.restoreAllMocks();
});

function chatSpan(setup: Tracing, extra: Record<string, unknown> = {}): void {
  const span = setup.tracer.startSpan("chat m-1", {
    kind: 2,
    root: true,
    attributes: {
      "gen_ai.operation.name": "chat",
      "gen_ai.request.model": "m-1",
      "gen_ai.usage.input_tokens": 42,
      "gen_ai.request.temperature": 0.5,
      "gen_ai.request.stream": true,
      "gen_ai.response.finish_reasons": ["stop"],
      "gen_ai.input.messages": MESSAGES,
      "app.customer": "SECRET-customer",
      "gen_ai.conversation.id": "conv-SECRET",
      ...extra,
    },
    links: [{ context: OTHER, attributes: { "gen_ai.request.model": "m-1", note: "SECRET-link" } }],
  });
  span.addEvent("exception", { "exception.type": "TimeoutError", "exception.message": "SECRET-event" });
  span.setStatus({ code: 2, message: "SECRET-status" });
  span.end();
}

function openSpan(setup: Tracing, keys: Keys): Record<string, any> {
  const document = setup.reader.document;
  return openBundle(setup.reader.attributes, "span", document["traceId"], document["spanId"], keys.privateRaw);
}

const hashOf = (keys: Keys, value: string): string => `h1:${createHmac("sha256", keys.secretRaw).update(value, "utf8").digest("hex")}`;

describe.each(GENERATIONS)("spans on $name", (generation: Generation) => {
  it("content does not reach a processor listed ahead of the sealer", () => {
    const keys = new Keys();
    const setup = tracing(generation, { publicKey: keys.publicKey });
    chatSpan(setup);
    const document = setup.reader.document;
    expect(setup.reader.wire).not.toContain("SECRET");
    expect(document["attributes"].map((item: KeyValue) => item.key)).toEqual([
      "gen_ai.operation.name",
      "gen_ai.request.model",
      "gen_ai.usage.input_tokens",
      "gen_ai.request.temperature",
      "gen_ai.request.stream",
      "gen_ai.response.finish_reasons",
      ...OWN,
    ]);
    const outside = setup.reader.attributes;
    expect(outside["gen_ai.usage.input_tokens"]).toBe(42);
    expect(outside["sessionist.sealed.v"]).toBe(1);
    expect(outside["sessionist.sealed.key"]).toBe(createHash("sha256").update(keys.publicRaw).digest("hex").slice(0, 16));
    expect(document["status"]).toEqual({ code: 2 });
    expect(document["events"].map((event: any) => [event.name, attributeMap(event.attributes)])).toEqual([["exception", { "exception.type": "TimeoutError" }]]);
    expect(document["links"].map((link: any) => attributeMap(link.attributes))).toEqual([{ "gen_ai.request.model": "m-1" }]);
    expect(setup.reader.spans[0].droppedAttributesCount).toBe(0);
  });

  it("opens to the span as it stood, with its structure unchanged outside", () => {
    const keys = new Keys();
    const setup = tracing(generation, { publicKey: keys.publicKey });
    chatSpan(setup);
    const bundle = openSpan(setup, keys);
    expect(bundle).toEqual(setup.original());
    const inside = attributeMap(bundle["span"].attributes);
    expect(bundle["v"]).toBe(1);
    expect(inside["gen_ai.input.messages"]).toBe(MESSAGES);
    expect(inside["gen_ai.conversation.id"]).toBe("conv-SECRET");
    expect(bundle["span"].status).toEqual({ code: 2, message: "SECRET-status" });
    expect(attributeMap(bundle["span"].links[0].attributes)).toEqual({ "gen_ai.request.model": "m-1", note: "SECRET-link" });
    const sealed = setup.reader.document;
    for (const member of ["traceId", "spanId", "name", "kind", "startTimeUnixNano", "endTimeUnixNano"]) expect(sealed[member]).toEqual(bundle["span"][member]);
    expect(sealed["kind"]).toBe(3);
    expect(sealed["endTimeUnixNano"]).toMatch(/^\d{19}$/);
  });

  it("works wherever the sealer is listed", () => {
    const keys = new Keys();
    const setup = tracing(generation, { publicKey: keys.publicKey }, { sealerFirst: true });
    chatSpan(setup);
    expect(setup.reader.wire).not.toContain("SECRET");
    expect(openSpan(setup, keys)).toEqual(setup.original());
  });

  it("does not open on another span, as another kind, or with another key", () => {
    const keys = new Keys();
    const setup = tracing(generation, { publicKey: keys.publicKey });
    chatSpan(setup);
    const { traceId, spanId } = setup.reader.document as { traceId: string; spanId: string };
    expect(() => openBundle(setup.reader.attributes, "span", traceId, OTHER.spanId, keys.privateRaw)).toThrow();
    expect(() => openBundle(setup.reader.attributes, "log", traceId, spanId, keys.privateRaw)).toThrow();
    expect(() => openBundle(setup.reader.attributes, "span", traceId, spanId, new Keys().privateRaw)).toThrow();
  });

  it("hashes the conversation id when the secret is set, and seals it otherwise", () => {
    const keys = new Keys();
    const hashed = tracing(generation, { publicKey: keys.publicKey, hashSecret: keys.hashSecret });
    chatSpan(hashed);
    expect(hashed.reader.attributes["gen_ai.conversation.id"]).toBe(hashOf(keys, "conv-SECRET"));
    expect(hashed.reader.wire).not.toContain("conv-SECRET");
    expect(attributeMap(openSpan(hashed, keys)["span"].attributes)["gen_ai.conversation.id"]).toBe("conv-SECRET");

    const without = tracing(generation, { publicKey: keys.publicKey });
    chatSpan(without);
    expect(without.reader.attributes).not.toHaveProperty(["gen_ai.conversation.id"]);

    const number = tracing(generation, { publicKey: keys.publicKey, hashSecret: keys.hashSecret });
    chatSpan(number, { "gen_ai.conversation.id": 12345 });
    expect(number.reader.attributes).not.toHaveProperty(["gen_ai.conversation.id"]);
  });

  it("leaves a span with nothing to seal exactly as it is", () => {
    const keys = new Keys();
    const setup = tracing(generation, { publicKey: keys.publicKey });
    const span = setup.tracer.startSpan("embeddings m-1", { root: true, attributes: { "gen_ai.operation.name": "embeddings", "gen_ai.usage.input_tokens": 3 } });
    span.addEvent("retry", { "error.type": "timeout" });
    span.setStatus({ code: 1 });
    span.end();
    expect(setup.reader.document).toEqual(setup.original()["span"]);
  });

  it("seals a status message alone, and content on an event alone", () => {
    const keys = new Keys();
    const status = tracing(generation, { publicKey: keys.publicKey });
    const first = status.tracer.startSpan("chat", { root: true, attributes: { "gen_ai.operation.name": "chat" } });
    first.setStatus({ code: 2, message: "SECRET-status" });
    first.end();
    expect(status.reader.wire).not.toContain("SECRET");
    expect(openSpan(status, keys)["span"].status).toEqual({ code: 2, message: "SECRET-status" });

    const event = tracing(generation, { publicKey: keys.publicKey });
    const second = event.tracer.startSpan("chat", { root: true, attributes: { "gen_ai.operation.name": "chat" } });
    second.addEvent("gen_ai.evaluation.result", { "gen_ai.evaluation.score.value": 0.9, "gen_ai.evaluation.explanation": "SECRET-why" });
    second.end();
    expect(event.reader.wire).not.toContain("SECRET");
    expect(attributeMap(event.reader.document["events"][0].attributes)).toEqual({ "gen_ai.evaluation.score.value": 0.9 });
    expect(openSpan(event, keys)).toEqual(event.original());
  });

  it("seals a long value under a readable name", () => {
    const keys = new Keys();
    const setup = tracing(generation, { publicKey: keys.publicKey });
    setup.tracer
      .startSpan("chat", {
        root: true,
        attributes: {
          "gen_ai.request.model": "m".repeat(256),
          "gen_ai.response.model": "m".repeat(257),
          "gen_ai.agent.name": "你".repeat(86),
          "gen_ai.tool.name": "你".repeat(85),
          "gen_ai.response.finish_reasons": Array.from({ length: 16 }, () => "stop"),
          "gen_ai.request.encoding_formats": Array.from({ length: 17 }, () => "float"),
        },
      })
      .end();
    expect(Object.keys(setup.reader.attributes).filter((name) => !OWN.includes(name)).sort()).toEqual(["gen_ai.request.model", "gen_ai.response.finish_reasons", "gen_ai.tool.name"]);
    expect(openSpan(setup, keys)).toEqual(setup.original());
  });

  it("is not cut by the application's attribute length limit", () => {
    const keys = new Keys();
    const setup = tracing(generation, { publicKey: keys.publicKey }, { spanLimits: { attributeValueLengthLimit: 64 } });
    chatSpan(setup);
    expect(String(setup.reader.attributes["sessionist.sealed"]).length).toBeGreaterThan(64);
    expect(openSpan(setup, keys)).toEqual(setup.original());
  });

  it("with no key removes content, says so once, and keeps the agent running", () => {
    const setup = tracing(generation);
    chatSpan(setup);
    chatSpan(setup);
    expect(setup.reader.wire).not.toContain("SECRET");
    const outside = attributeMap(setup.reader.documents[0]!["attributes"]);
    expect(outside["sessionist.sealed.removed"]).toBe("no_key");
    expect(outside).not.toHaveProperty(["sessionist.sealed"]);
    expect(outside["gen_ai.request.model"]).toBe("m-1");
    expect(said().filter((message) => message.includes("SESSIONIST_SEAL_PUBLIC_KEY is not set"))).toHaveLength(1);
  });

  it("treats a key it cannot use as no key, and never repeats the key", () => {
    const keys = new Keys();
    for (const [value, says] of [
      ["not-a-key", "must start with sessionist_pk1_"],
      ["sessionist_pk1_AAAA", "must hold 32 bytes"],
      [keys.privateKey, "private key"],
    ] as const) {
      forgetSaid();
      const setup = tracing(generation, { publicKey: value });
      chatSpan(setup);
      expect(setup.reader.wire).not.toContain("SECRET");
      expect(setup.reader.attributes["sessionist.sealed.removed"]).toBe("no_key");
      expect(said().join("\n")).toContain(says);
    }
    expect(said().join("\n")).not.toContain(keys.privateKey.slice(15));
  });

  it("reads the key and the secret from the environment", () => {
    const keys = new Keys();
    process.env["SESSIONIST_SEAL_PUBLIC_KEY"] = keys.publicKey;
    process.env["SESSIONIST_SEAL_HASH_SECRET"] = keys.hashSecret;
    const setup = tracing(generation);
    chatSpan(setup);
    expect(setup.reader.attributes["gen_ai.conversation.id"]).toBe(hashOf(keys, "conv-SECRET"));
    expect(openSpan(setup, keys)).toEqual(setup.original());
  });

  it("removes the content when sealing fails, and does not throw", () => {
    // 32 zero bytes: a well-formed key whose shared point is all zeros, which HPKE rejects.
    const setup = tracing(generation, { publicKey: `sessionist_pk1_${"A".repeat(43)}` });
    expect(() => chatSpan(setup)).not.toThrow();
    expect(setup.reader.wire).not.toContain("SECRET");
    expect(setup.reader.attributes["sessionist.sealed.removed"]).toBe("error");
    expect(setup.reader.attributes["gen_ai.request.model"]).toBe("m-1");
  });

  it("empties the span when changing it fails part way, and does not throw", () => {
    const keys = new Keys();
    const setup = tracing(generation, { publicKey: keys.publicKey });
    vi.spyOn(Sealer.prototype, "span").mockImplementation(() => {
      throw new Error("the SDK changed");
    });
    expect(() => chatSpan(setup)).not.toThrow();
    expect(setup.reader.wire).not.toContain("SECRET");
    expect(setup.reader.attributes).toEqual({ "sessionist.sealed.removed": "error" });
    expect(setup.reader.document["events"].map((event: any) => event.attributes)).toEqual([[]]);
  });

  it("a second sealer leaves a sealed span alone and does not hash the conversation id again", () => {
    const keys = new Keys();
    const options = { publicKey: keys.publicKey, hashSecret: keys.hashSecret };
    const setup = tracing(generation, options, { more: [new SealingSpanProcessor(options)] });
    chatSpan(setup);
    expect(setup.reader.attributes["gen_ai.conversation.id"]).toBe(hashOf(keys, "conv-SECRET"));
    expect(setup.reader.attributes).not.toHaveProperty(["sessionist.sealed.removed"]);
    expect(openSpan(setup, keys)).toEqual(setup.original());
  });

  // A processor whose ending hook runs after the sealer's when it is listed after the sealer.
  const adding = (): object => ({
    onStart() {},
    onEnding(span: any) {
      span.setAttribute("app.note", "SECRET-late");
      span.setAttribute("gen_ai.response.model", "m-1");
      span.addEvent("late", { note: "SECRET-late-event", "error.type": "Late" });
      span.setStatus({ code: 2, message: "SECRET-late-status" });
    },
    onEnd() {},
    forceFlush: () => Promise.resolve(),
    shutdown: () => Promise.resolve(),
  });

  it.each([{ sealerFirst: false }, { sealerFirst: true }])(
    "content a processor listed after the sealer adds while the span is ending reaches no reader (sealer first: $sealerFirst)",
    ({ sealerFirst }) => {
      const keys = new Keys();
      const setup = tracing(generation, { publicKey: keys.publicKey }, { sealerFirst, more: [adding()] });
      chatSpan(setup);
      expect(setup.reader.wire).not.toContain("SECRET");
      // What was sealed still opens to the span as it stood when it was sealed.
      expect(openSpan(setup, keys)).toEqual(setup.original());
      const outside = setup.reader.attributes;
      // A span carries one bundle: what was added afterwards is removed and the span says so.
      expect(outside["sessionist.sealed.removed"]).toBe("error");
      expect(outside).not.toHaveProperty(["app.note"]);
      // What was added under a readable name stays.
      expect(outside["gen_ai.response.model"]).toBe("m-1");
      const events = setup.reader.document["events"].map((event: any) => [event.name, attributeMap(event.attributes)]);
      expect(events).toEqual([
        ["exception", { "exception.type": "TimeoutError" }],
        ["late", { "error.type": "Late" }],
      ]);
      expect(setup.reader.document["status"]).toEqual({ code: 2 });
      expect(said().filter((line) => line.includes("List the sealer last"))).toHaveLength(1);
    },
  );

  it("listed last, seals what the other processors add while the span is ending", () => {
    const keys = new Keys();
    const setup = tracing(generation, { publicKey: keys.publicKey }, { before: [adding()] });
    chatSpan(setup);
    expect(setup.reader.wire).not.toContain("SECRET");
    const bundle = openSpan(setup, keys);
    expect(bundle).toEqual(setup.original());
    expect(attributeMap(bundle["span"].attributes)["app.note"]).toBe("SECRET-late");
    expect(bundle["span"].status).toEqual({ code: 2, message: "SECRET-late-status" });
    expect(setup.reader.attributes).not.toHaveProperty(["sessionist.sealed.removed"]);
    expect(said().join("\n")).not.toContain("List the sealer last");
  });

  it("seals in full a span that had nothing to seal until a later processor added content", () => {
    const keys = new Keys();
    const setup = tracing(generation, { publicKey: keys.publicKey }, { more: [adding()] });
    setup.tracer.startSpan("plain", { root: true, attributes: { "gen_ai.request.model": "m-1" } }).end();
    expect(setup.reader.wire).not.toContain("SECRET");
    const outside = setup.reader.attributes;
    expect(outside).toHaveProperty(["sessionist.sealed"]);
    const bundle = openSpan(setup, keys);
    // The first thing added was sealed, with the span as it then stood.
    expect(attributeMap(bundle["span"].attributes)).toEqual({ "gen_ai.request.model": "m-1", "app.note": "SECRET-late" });
  });

  it("names the parent of a child span in the bundle", () => {
    const keys = new Keys();
    const setup = tracing(generation, { publicKey: keys.publicKey });
    const parent = setup.tracer.startSpan("invoke_agent support", { root: true });
    const child = setup.tracer.startSpan("chat", { attributes: { "gen_ai.input.messages": MESSAGES } }, trace.setSpan(ROOT_CONTEXT, parent));
    child.end();
    parent.end();
    const sealed = setup.reader.documents[0]!;
    const bundle = openBundle(attributeMap(sealed["attributes"]), "span", sealed["traceId"], sealed["spanId"], keys.privateRaw);
    expect(bundle["span"].parentSpanId).toBe(parent.spanContext().spanId);
    expect(setup.reader.documents[1]).not.toHaveProperty("parentSpanId");
  });
});

describe.each(GENERATIONS)("log records on $name", (generation: Generation) => {
  const details = (extra: Record<string, unknown> = {}): Record<string, unknown> => ({
    body: "SECRET-body",
    severityNumber: 9,
    severityText: "INFO",
    eventName: "gen_ai.client.inference.operation.details",
    attributes: { "gen_ai.operation.name": "chat", "gen_ai.request.model": "m-1", "gen_ai.input.messages": "SECRET-messages", "gen_ai.conversation.id": "conv-SECRET" },
    ...extra,
  });

  it("seals a log record, which opens to what it was", () => {
    const keys = new Keys();
    const setup = logging(generation, { publicKey: keys.publicKey });
    setup.logger.emit(details());
    const document = setup.reader.document;
    expect(setup.reader.wire).not.toContain("SECRET");
    expect(document).not.toHaveProperty("body");
    expect(document["severityNumber"]).toBe(9);
    expect(Object.keys(setup.reader.attributes).sort()).toEqual(["gen_ai.operation.name", "gen_ai.request.model", ...OWN].sort());
    const bundle = openBundle(setup.reader.attributes, "log", ZERO_TRACE, ZERO_SPAN, keys.privateRaw);
    expect(bundle).toEqual(setup.original());
    expect(bundle["logRecord"].body).toEqual({ stringValue: "SECRET-body" });
    expect(bundle["logRecord"]).not.toHaveProperty("traceId");
  });

  it("binds a log record inside a span to that span", () => {
    const keys = new Keys();
    const setup = logging(generation, { publicKey: keys.publicKey });
    const here = { traceId: "5b8efff798038103d269b633813fc60c", spanId: "eee19b7ec3c1b174", traceFlags: 1 };
    setup.logger.emit(details({ context: trace.setSpanContext(ROOT_CONTEXT, here) }));
    expect([setup.reader.document["traceId"], setup.reader.document["spanId"]]).toEqual([here.traceId, here.spanId]);
    const bundle = openBundle(setup.reader.attributes, "log", here.traceId, here.spanId, keys.privateRaw);
    expect(bundle).toEqual(setup.original());
    expect(() => openBundle(setup.reader.attributes, "log", ZERO_TRACE, ZERO_SPAN, keys.privateRaw)).toThrow();
    expect(() => openBundle(setup.reader.attributes, "span", here.traceId, here.spanId, keys.privateRaw)).toThrow();
  });

  it("seals a structured body whole, and hashes the conversation id", () => {
    const keys = new Keys();
    const setup = logging(generation, { publicKey: keys.publicKey, hashSecret: keys.hashSecret });
    setup.logger.emit(details({ body: { role: "user", parts: ["SECRET-part", 3, true, 1.5] } }));
    expect(setup.reader.wire).not.toContain("SECRET");
    expect(setup.reader.attributes["gen_ai.conversation.id"]).toBe(hashOf(keys, "conv-SECRET"));
    const bundle = openBundle(setup.reader.attributes, "log", ZERO_TRACE, ZERO_SPAN, keys.privateRaw);
    expect(bundle).toEqual(setup.original());
    expect(bundle["logRecord"].body.kvlistValue.values[1].value.arrayValue.values).toEqual([{ stringValue: "SECRET-part" }, { intValue: "3" }, { boolValue: true }, { doubleValue: 1.5 }]);
  });

  it("leaves a log record with nothing to seal as it is", () => {
    const keys = new Keys();
    const setup = logging(generation, { publicKey: keys.publicKey });
    setup.logger.emit({ eventName: "gen_ai.evaluation.result", attributes: { "gen_ai.evaluation.name": "relevance", "gen_ai.evaluation.score.value": 0.9 } });
    expect(setup.reader.document).toEqual(setup.original()["logRecord"]);
  });

  it("with no key removes the content of a log record", () => {
    const setup = logging(generation);
    setup.logger.emit(details());
    expect(setup.reader.wire).not.toContain("SECRET");
    expect(setup.reader.document).not.toHaveProperty("body");
    expect(setup.reader.attributes).toEqual({ "gen_ai.operation.name": "chat", "gen_ai.request.model": "m-1", "sessionist.sealed.removed": "no_key" });
  });

  it("is not cut by the application's log attribute length limit", () => {
    const keys = new Keys();
    const setup = logging(generation, { publicKey: keys.publicKey }, { logRecordLimits: { attributeValueLengthLimit: 32 } });
    setup.logger.emit(details());
    expect(String(setup.reader.attributes["sessionist.sealed"]).length).toBeGreaterThan(32);
    expect(openBundle(setup.reader.attributes, "log", ZERO_TRACE, ZERO_SPAN, keys.privateRaw)["logRecord"].body).toEqual({ stringValue: "SECRET-body" });
  });

  it("is too late when listed after a processor that exports, which is why it goes first", () => {
    const keys = new Keys();
    const setup = logging(generation, { publicKey: keys.publicKey }, { sealerLast: true });
    setup.logger.emit(details());
    expect(setup.reader.wire).toContain("SECRET-body");
  });

  it("empties the log record when sealing it fails part way", () => {
    const keys = new Keys();
    const setup = logging(generation, { publicKey: keys.publicKey });
    vi.spyOn(Sealer.prototype, "log").mockImplementation(() => {
      throw new Error("the SDK changed");
    });
    expect(() => setup.logger.emit(details())).not.toThrow();
    expect(setup.reader.wire).not.toContain("SECRET");
    expect(setup.reader.attributes).toEqual({ "sessionist.sealed.removed": "error" });
  });
});

describe("an SDK without the ending hook", () => {
  const fakeSpan = (): any => ({
    spanContext: () => ({ traceId: "5b8efff798038103d269b633813fc60c", spanId: "eee19b7ec3c1b174" }),
    name: "chat",
    kind: 2,
    startTime: [1544712660, 0],
    endTime: [1544712661, 5],
    attributes: { "gen_ai.request.model": "m-1", "gen_ai.input.messages": "SECRET" },
    events: [],
    links: [],
    status: { code: 0 },
  });

  it("seals in onEnd a span it never saw ending, and says which version is needed", () => {
    const keys = new Keys();
    const processor = new SealingSpanProcessor({ publicKey: keys.publicKey });
    const span = fakeSpan();
    processor.onEnd(span);
    expect(JSON.stringify(span)).not.toContain("SECRET");
    expect(Object.keys(span.attributes)).toEqual(["gen_ai.request.model", ...OWN]);
    expect(openBundle(span.attributes, "span", "5b8efff798038103d269b633813fc60c", "eee19b7ec3c1b174", keys.privateRaw)["span"].endTimeUnixNano).toBe("1544712661000000005");
    expect(said().join("\n")).toContain("2.3.0 or later is required");
  });

  it("does nothing in onEnd for a span it sealed while ending", () => {
    const keys = new Keys();
    const processor = new SealingSpanProcessor({ publicKey: keys.publicKey });
    const span = fakeSpan();
    processor.onEnding(span);
    const before = JSON.stringify(span);
    processor.onEnd(span);
    expect(JSON.stringify(span)).toBe(before);
    expect(said().join("\n")).not.toContain("onEnding");
    expect(said().join("\n")).not.toContain("List the sealer last");
  });

  it("removes in onEnd what was put on a sealed span without going through its methods", () => {
    const keys = new Keys();
    const processor = new SealingSpanProcessor({ publicKey: keys.publicKey });
    const span = fakeSpan();
    processor.onEnding(span);
    const sealed = span.attributes["sessionist.sealed"];
    span.attributes["app.note"] = "SECRET-late";
    span.status = { code: 2, message: "SECRET-late-status" };
    processor.onEnd(span);
    expect(JSON.stringify(span)).not.toContain("SECRET");
    expect(span.attributes["sessionist.sealed"]).toBe(sealed);
    expect(span.attributes["sessionist.sealed.removed"]).toBe("error");
    expect(said().join("\n")).toContain("List the sealer last");
  });

  it("binds the ids in lower case, as OTLP delivers them, whatever case the span context holds", () => {
    const keys = new Keys();
    const processor = new SealingSpanProcessor({ publicKey: keys.publicKey });
    const span = fakeSpan();
    span.spanContext = () => ({ traceId: "5B8EFFF798038103D269B633813FC60C", spanId: "EEE19B7EC3C1B174" });
    span.parentSpanContext = { spanId: "AAAAAAAAAAAAAAAA" };
    span.links = [{ context: { traceId: "ABCDEFABCDEFABCDEFABCDEFABCDEFAB", spanId: "ABCDEFABCDEFABCD" }, attributes: { note: "SECRET" } }];
    processor.onEnding(span);
    const bundle = openBundle(span.attributes, "span", "5b8efff798038103d269b633813fc60c", "eee19b7ec3c1b174", keys.privateRaw);
    expect([bundle["span"].traceId, bundle["span"].spanId, bundle["span"].parentSpanId]).toEqual(["5b8efff798038103d269b633813fc60c", "eee19b7ec3c1b174", "aaaaaaaaaaaaaaaa"]);
    expect([bundle["span"].links[0].traceId, bundle["span"].links[0].spanId]).toEqual(["abcdefabcdefabcdefabcdefabcdefab", "abcdefabcdefabcd"]);
  });
});

describe("the self-test", () => {
  const hosts = (generation: Generation) => ({
    trace: [{ label: `tracing of ${generation.name}`, exports: generation.trace }],
    logs: [{ label: `logging of ${generation.name}`, exports: generation.logs }],
  });

  it.each(GENERATIONS)("passes on $name", (generation: Generation) => {
    const { trace: traceHosts, logs: logHosts } = hosts(generation);
    expect(() => runSelfTest(traceHosts, logHosts)).not.toThrow();
  });

  it.each(GENERATIONS)("fails on $name when a span is not changed", (generation: Generation) => {
    vi.spyOn(Sealer.prototype, "span").mockImplementation(() => {});
    const { trace: traceHosts } = hosts(generation);
    let caught: unknown;
    try {
      runSelfTest(traceHosts, []);
    } catch (error) {
      caught = error;
    }
    expect(caught).toBeInstanceOf(SelfTestError);
    const message = String((caught as Error).message);
    expect(message).toContain("still readable");
    expect(message).toContain(generation.name);
    expect(message).toContain("did not start");
    expect(message).toContain(TESTED_SDK_VERSIONS);
    expect(message).not.toContain(MARK);
  });

  it.each(GENERATIONS)("fails on $name when the SDK never calls the ending hook", (generation: GenerationWithProvider) => {
    const Real = generation.trace["TracerProvider"] ?? generation.trace["BasicTracerProvider"];
    class WithoutHook extends Real {
      constructor(config: { spanProcessors: any[] }) {
        super({
          ...config,
          spanProcessors: config.spanProcessors.map((processor) => ({
            onStart: () => {},
            onEnd: (span: unknown) => processor.onEnd(span),
            forceFlush: () => Promise.resolve(),
            shutdown: () => Promise.resolve(),
          })),
        });
      }
    }
    const host = { label: generation.name, exports: { ...generation.trace, TracerProvider: WithoutHook, BasicTracerProvider: WithoutHook } };
    expect(() => runSelfTest([host], [])).toThrow(/still readable/);
  });

  it.each(GENERATIONS)("fails on $name when a log record is not changed", (generation: Generation) => {
    vi.spyOn(Sealer.prototype, "log").mockImplementation(() => {});
    expect(() => runSelfTest([], hosts(generation).logs)).toThrow(/log record was still readable/);
  });

  it("fails when the sealed value is cut", () => {
    const cut = { ...GENERATIONS[2]!.trace };
    const Real = cut["TracerProvider"];
    cut["TracerProvider"] = class extends Real {
      constructor(config: { spanProcessors: any[] }) {
        const [reader, sealer] = config.spanProcessors;
        const cutter = {
          onStart: () => {},
          onEnding: (span: any) => {
            sealer.onEnding(span);
            span.attributes["sessionist.sealed"] = String(span.attributes["sessionist.sealed"]).slice(0, 32);
          },
          onEnd: () => {},
          forceFlush: () => Promise.resolve(),
          shutdown: () => Promise.resolve(),
        };
        super({ ...config, spanProcessors: [reader, cutter] });
      }
    };
    expect(() => runSelfTest([{ label: "a provider that cuts", exports: cut }], [])).toThrow(/cut or changed/);
  });

  it("finds the application's own SDK packages by name and tests them once", () => {
    // The search also starts from the working directory, which is wherever the tests were
    // launched from. Here it is this package, so the answer is the same from anywhere.
    vi.spyOn(process, "cwd").mockReturnValue(fileURLToPath(new URL("..", import.meta.url)));
    const found = findHostModules(["@opentelemetry/sdk-trace", "@opentelemetry/sdk-trace-base"]);
    expect(found.map((host) => host.label)).toEqual(["@opentelemetry/sdk-trace 3.2.0"]);
    expect(findHostModules(["@opentelemetry/sdk-logs"]).map((host) => host.label)).toEqual(["@opentelemetry/sdk-logs 3.2.0"]);

    forgetSelfTest();
    const span = vi.spyOn(Sealer.prototype, "span");
    const keys = new Keys();
    new SealingSpanProcessor({ publicKey: keys.publicKey });
    const afterFirst = span.mock.calls.length;
    new SealingLogRecordProcessor({ publicKey: keys.publicKey });
    new SealingSpanProcessor();
    expect(afterFirst).toBeGreaterThan(0);
    expect(span.mock.calls.length).toBe(afterFirst);
  });

  it("says nothing of its own when it passes", () => {
    // It adds content to a sealed span on purpose. That is not the application's doing.
    vi.spyOn(process, "cwd").mockReturnValue(fileURLToPath(new URL("..", import.meta.url)));
    forgetSelfTest();
    new SealingSpanProcessor({ publicKey: new Keys().publicKey });
    expect(said()).toEqual([]);
  });

  it("passes over a place nothing can be loaded from, as in an application bundled to CommonJS", () => {
    // Such a bundle has no import.meta.url. Looking there must not throw into the agent.
    expect(findHostModules(["@opentelemetry/sdk-trace"], [undefined, "", 42, "not a url or a path"])).toEqual([]);
    const here = fileURLToPath(new URL("..", import.meta.url));
    vi.spyOn(process, "cwd").mockReturnValue(here);
    expect(findHostModules(["@opentelemetry/sdk-trace"], [undefined, new URL("../package.json", import.meta.url).href]).map((host) => host.label)).toEqual([
      "@opentelemetry/sdk-trace 3.2.0",
    ]);
  });

  it.each(GENERATIONS)("fails on $name when content added after sealing would stay readable", (generation: Generation) => {
    // A sealer that seals once and never looks at a span again.
    const once = new WeakSet<object>();
    const real = Sealer.prototype.span;
    vi.spyOn(Sealer.prototype, "span").mockImplementation(function (this: Sealer, span: any) {
      if (once.has(span)) return;
      once.add(span);
      real.call(this, span);
    });
    vi.spyOn(Sealer.prototype, "spanIsSealed").mockReturnValue(true);
    expect(() => runSelfTest(hosts(generation).trace, [])).toThrow(/added to a span after sealing/);
  });

  it("stops a sealer from being made when it fails", () => {
    forgetSelfTest();
    vi.spyOn(Sealer.prototype, "span").mockImplementation(() => {});
    expect(() => new SealingSpanProcessor({ publicKey: new Keys().publicKey })).toThrow(SelfTestError);
    expect(() => new SealingLogRecordProcessor()).toThrow(SelfTestError);
    vi.restoreAllMocks();
    expect(() => ensureSelfTest()).not.toThrow();
  });
});

type GenerationWithProvider = Generation;

describe("the format's small parts", () => {
  it("parses the text forms of keys and refuses anything else", () => {
    const keys = new Keys();
    expect(parsePublicKey(keys.publicKey).equals(keys.publicRaw)).toBe(true);
    expect(parsePublicKey(`  ${keys.publicKey}\n`).equals(keys.publicRaw)).toBe(true);
    expect(parseHashSecret(keys.hashSecret).equals(keys.secretRaw)).toBe(true);
    expect(keyId(keys.publicRaw)).toBe(createHash("sha256").update(keys.publicRaw).digest("hex").slice(0, 16));
    for (const text of ["", "sessionist_pk1_", "sessionist_pk1_AAAA", `sessionist_pk2_${"A".repeat(43)}`, `sessionist_pk1_${"A".repeat(42)}=`, `sessionist_pk1_${"A".repeat(44)}`, "A".repeat(43), keys.hashSecret]) {
      expect(() => parsePublicKey(text)).toThrow(KeyFormatError);
    }
    expect(() => parsePublicKey(keys.privateKey)).toThrow(/private key/);
    expect(() => parseHashSecret(keys.publicKey)).toThrow(KeyFormatError);
  });

  it("carries the readable list of the format", () => {
    const list = JSON.parse(readFileSync(new URL("../../format/readable.json", import.meta.url), "utf8"));
    expect([...READABLE]).toEqual(list.readable);
    expect([...HASHED]).toEqual(list.hashed);
    expect([REVISION, STRING_BYTES, ARRAY_ITEMS]).toEqual([list.revision, list.limits.string_bytes, list.limits.array_items]);
  });

  it("decides by name and by the limits on a value", () => {
    const cases: [unknown, boolean][] = [
      [7, true],
      [0.25, true],
      [true, true],
      ["", true],
      ["a".repeat(256), true],
      ["a".repeat(257), false],
      ["é".repeat(128), true],
      ["é".repeat(129), false],
      [["a", 1, 2.5, false], true],
      [Array.from({ length: 17 }, () => 1), false],
      [[["nested"]], false],
      [new Uint8Array([1]), false],
      [{ a: 1 }, false],
      [null, false],
    ];
    for (const [value, readable] of cases) {
      const { kept, changed } = decide({ "gen_ai.request.model": value }, undefined);
      expect(kept.has("gen_ai.request.model"), JSON.stringify(value)).toBe(readable);
      expect(changed).toBe(!readable);
    }
    const { kept } = decide({ "gen_ai.request.model": "m-1", "server.address": "llm.internal", "server.port": 443, "gen_ai.memory.store.id": "user-42", "gen_ai.skill.resource.name": "references/policy.md", "anything.else": 1 }, undefined);
    expect([...kept.keys()]).toEqual(["gen_ai.request.model", "server.port", "gen_ai.skill.resource.name"]);
  });

  it("types values as the OTLP exporter types them", () => {
    const values = { string: "héllo 你好", empty: "", yes: true, int: 42, negative: -7, float: 0.5, whole: 3.0, strings: ["a", "b"], mixed: [1, "a", true, 2.5], none: [], bytes: new Uint8Array([0, 255]), map: { k: "v", n: { deep: 1 } } };
    let serialized = "";
    const direct = new GENERATIONS[2]!.logs["LoggerProvider"]({
      processors: [{ onEmit: (record: any) => void (serialized = Buffer.from(JsonLogsSerializer.serializeRequest([record]) ?? []).toString("utf8")), forceFlush: () => Promise.resolve(), shutdown: () => Promise.resolve() }],
    });
    direct.getLogger("tests").emit({ attributes: values });
    const theirs: KeyValue[] = JSON.parse(serialized).resourceLogs[0].scopeLogs[0].logRecords[0].attributes;
    const ours = encodeAttributes(values);
    const kind = (item: KeyValue): string => Object.keys(item.value)[0] ?? "none";
    expect(ours.map((item) => [item.key, kind(item)])).toEqual(theirs.map((item) => [item.key, kind(item)]));
    expect(ours.find((item) => item.key === "int")?.value).toEqual({ intValue: "42" });
    expect(ours.find((item) => item.key === "whole")?.value).toEqual({ intValue: "3" });
    expect(ours.find((item) => item.key === "bytes")?.value).toEqual({ bytesValue: "AP8=" });
    expect(encodeAttributes({ nan: Number.NaN, up: Infinity, down: -Infinity, huge: 1e30, nothing: null })).toEqual([
      { key: "nan", value: { doubleValue: "NaN" } },
      { key: "up", value: { doubleValue: "Infinity" } },
      { key: "down", value: { doubleValue: "-Infinity" } },
      { key: "huge", value: { doubleValue: 1e30 } },
      { key: "nothing", value: {} },
    ]);
  });

  it("builds info, times and the bundle's bytes as the format says", () => {
    expect(spanInfo("5b8efff798038103d269b633813fc60c", "eee19b7ec3c1b174").toString()).toBe("sessionist.sealed/1 span 5b8efff798038103d269b633813fc60c eee19b7ec3c1b174");
    expect(logInfo(undefined, undefined).toString()).toBe(`sessionist.sealed/1 log ${ZERO_TRACE} ${ZERO_SPAN}`);
    expect(nanos([1544712660, 500000000])).toBe("1544712660500000000");
    expect(nanos(undefined)).toBeUndefined();
    expect(toBytes({ text: "你好" }).toString("utf8")).toBe('{"text":"你好"}');
  });
});

describe("rules of the repository, read from the source", () => {
  const directory = new URL("../src/", import.meta.url);
  const sources = readdirSync(directory).filter((name) => name.endsWith(".ts"));

  it("every source file starts with the licence header", () => {
    expect(sources.length).toBeGreaterThanOrEqual(7);
    for (const name of sources) expect(readFileSync(new URL(name, directory), "utf8").startsWith("// SPDX-License-Identifier: MIT\n// Copyright (c) 2026 Sessionist\n"), name).toBe(true);
  });

  it("the package has no code that opens, makes no network request, and needs nothing installed", () => {
    for (const name of sources) {
      const text = readFileSync(new URL(name, directory), "utf8");
      for (const word of ["createDecipheriv", "createPrivateKey", "decipher", "privateDecrypt"]) expect(text.includes(word), `${name} mentions ${word}`).toBe(false);
      expect(/from "(node:)?(net|http|https|http2|dgram|tls|dns)"|\bfetch\(/.test(text), name).toBe(false);
      for (const match of text.matchAll(/from "([^"]+)"/g)) expect(match[1]!.startsWith("node:") || match[1]!.startsWith("./"), `${name} imports ${match[1]}`).toBe(true);
    }
    const manifest = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
    expect(manifest.dependencies).toBeUndefined();
  });
});
