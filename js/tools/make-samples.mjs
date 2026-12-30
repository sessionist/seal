// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Sessionist

// Writes the JavaScript sealer's sample files under format/samples/js/, from the same input the
// Python sealer's samples are made from (python/tools/make_samples.py), so the two sets can be
// compared. Sealing uses a new ephemeral key every time, so running this again changes the
// files; they are regenerated only when the format or the samples change.
//
//   npm run build && node tools/make-samples.mjs
//
// It uses the built package and the test keys in format/samples/test-keys.json, which the
// Python tool makes. This script is not part of the package.

import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { ROOT_CONTEXT, trace } from "@opentelemetry/api";
import { LoggerProvider } from "@opentelemetry/sdk-logs";
import { AlwaysOnSampler, TracerProvider } from "@opentelemetry/sdk-trace";
import { logDocument, spanDocument } from "../dist/bundle.js";
import { SealingLogRecordProcessor, SealingSpanProcessor } from "../dist/index.js";
import { readLog, readSpan } from "../dist/sealer.js";

const samples = new URL("../../format/samples/", import.meta.url);
const keys = JSON.parse(readFileSync(new URL("test-keys.json", samples), "utf8"));
const manifest = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));

const TRACE_ID = "5b8efff798038103d269b633813fc60c";
const SPAN_ID = "eee19b7ec3c1b174";
const PARENT = { traceId: TRACE_ID, spanId: "eee19b7ec3c1b173", traceFlags: 1 };
const LINKED = { traceId: "0af7651916cd43dd8448eb211c80319c", spanId: "b7ad6b7169203331", traceFlags: 1 };
const START = 1544712660;

const MESSAGES = JSON.stringify([{ role: "user", parts: [{ type: "text", content: "Where is my order? It was meant for Zoë, 東京都." }] }]);
const ANSWER = JSON.stringify([{ role: "assistant", parts: [{ type: "text", content: "It ships tomorrow." }], finish_reason: "stop" }]);
// Python's json.dumps puts a space after each colon and comma; the two inputs must be the same text.
const pythonText = (text) => text.replace(/":/g, '": ').replace(/,"/g, ', "').replace(/\},\{/g, "}, {");

const ends = { forceFlush: () => Promise.resolve(), shutdown: () => Promise.resolve() };

function sealSpan(publicKey, hashSecret) {
  const before = [];
  const after = [];
  const provider = new TracerProvider({
    sampler: new AlwaysOnSampler(),
    idGenerator: { generateTraceId: () => TRACE_ID, generateSpanId: () => SPAN_ID },
    spanProcessors: [
      { onStart() {}, onEnding: (span) => void before.push(spanDocument(readSpan(span))), onEnd() {}, ...ends },
      { onStart() {}, onEnd: (span) => void after.push(spanDocument(readSpan(span)).span), ...ends },
      new SealingSpanProcessor({ publicKey: publicKey ?? "", hashSecret: hashSecret ?? "" }),
    ],
  });
  const span = provider.getTracer("samples").startSpan(
    "chat gpt-4",
    {
      kind: 2,
      startTime: [START, 0],
      attributes: {
        "gen_ai.operation.name": "chat",
        "gen_ai.provider.name": "openai",
        "gen_ai.request.model": "gpt-4",
        "gen_ai.request.temperature": 0.2,
        "gen_ai.request.stream": false,
        "gen_ai.response.finish_reasons": ["stop"],
        "gen_ai.usage.input_tokens": 42,
        "gen_ai.usage.output_tokens": 7,
        "gen_ai.conversation.id": "customer-8841-chat-3",
        "gen_ai.system_instructions": "You are a support agent for an online shop.",
        "gen_ai.input.messages": pythonText(MESSAGES),
        "gen_ai.output.messages": pythonText(ANSWER),
        "gen_ai.agent.name": "x".repeat(300),
        "server.address": "llm.internal.example",
        "server.port": 443,
        "app.customer.tier": "gold",
        "app.retry.delays": [0.5, 1.5],
      },
      links: [{ context: LINKED, attributes: { "gen_ai.operation.name": "invoke_agent", "app.reason": "handed over by the billing agent" } }],
    },
    trace.setSpanContext(ROOT_CONTEXT, PARENT),
  );
  span.addEvent(
    "exception",
    { "exception.type": "TimeoutError", "exception.message": "no answer from llm.internal.example after 30 s", "exception.stacktrace": "Traceback (most recent call last): ..." },
    [START, 500_000_000],
  );
  span.setStatus({ code: 2, message: "the provider timed out while answering customer 8841" });
  span.end([START + 1, 0]);
  return [after[0], before[0]];
}

function sealLog(publicKey, hashSecret, inSpan) {
  const before = [];
  const after = [];
  const provider = new LoggerProvider({
    processors: [
      { onEmit: (record) => void before.push(logDocument(readLog(record))), ...ends },
      new SealingLogRecordProcessor({ publicKey, hashSecret }),
      { onEmit: (record) => void after.push(logDocument(readLog(record)).logRecord), ...ends },
    ],
  });
  provider.getLogger("samples").emit({
    timestamp: [START + 1, 0],
    observedTimestamp: [START + 1, 1000],
    context: inSpan ? trace.setSpanContext(ROOT_CONTEXT, { traceId: TRACE_ID, spanId: SPAN_ID, traceFlags: 1 }) : ROOT_CONTEXT,
    severityNumber: 9,
    severityText: "INFO",
    eventName: "gen_ai.client.inference.operation.details",
    body: { note: "kept for the audit", attempts: 2, cached: false, scores: [0.25, 0.75], nothing: null },
    attributes: {
      "gen_ai.operation.name": "chat",
      "gen_ai.request.model": "gpt-4",
      "gen_ai.conversation.id": "customer-8841-chat-3",
      "gen_ai.input.messages": pythonText(MESSAGES),
      "gen_ai.output.messages": pythonText(ANSWER),
    },
  });
  return [after[0], before[0]];
}

function write(name, kind, sealed, bundle) {
  const sample = {
    format: 1,
    written_by: { language: "javascript", package: `${manifest.name} ${manifest.version}`, sdk: "@opentelemetry/sdk-trace 3.2.0, @opentelemetry/sdk-logs 3.2.0" },
    kind,
    sealed,
    bundle,
  };
  mkdirSync(new URL("js/", samples), { recursive: true });
  writeFileSync(new URL(`js/${name}`, samples), `${JSON.stringify(sample, null, 2)}\n`);
  console.log(`wrote format/samples/js/${name}`);
}

const { public_key: publicKey, hash_secret: hashSecret } = keys;
process.removeAllListeners("warning");
process.on("warning", () => {}); // the sample of removed content is made without a key, on purpose

write("span.json", "span", ...sealSpan(publicKey, hashSecret));
write("span-without-hash-secret.json", "span", ...sealSpan(publicKey, undefined));
write("log.json", "log", ...sealLog(publicKey, hashSecret, true));
write("log-without-trace-context.json", "log", ...sealLog(publicKey, hashSecret, false));
write("span-removed-no-key.json", "span", sealSpan(undefined, undefined)[0], null);
