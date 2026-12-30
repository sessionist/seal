// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Sessionist

// The self-test a sealer runs once, when the first one is made.
//
// It sends one span and one log record of known content through the sealer on providers of its
// own, with a processor ahead of the sealer that reads each span as an exporter would, and
// checks that nothing of that content is readable. On an SDK where content would stay readable
// the sealer refuses to start. It is the one case in which a sealer stops the agent.
//
// The providers come from the application's own OpenTelemetry packages, loaded by name. An
// application can hold more than one copy, so every copy found is tested. When none can be
// loaded, as in an application bundled into one file, there is nothing to test here; the check
// each sealed span gets (sealer.ts) still runs.

import { randomBytes } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { pathToFileURL } from "node:url";
import { N_ENC, N_TAG } from "./hpke.js";
import { SealingLogRecordProcessor, SealingSpanProcessor, type InternalOptions } from "./processors.js";
import { REMOVED, SEALED, SEALED_BYTES, SEALED_VERSION, Sealer } from "./sealer.js";

export const MARK = "sessionist-self-test-content";
export const TESTED_SDK_VERSIONS = "@opentelemetry/sdk-trace-base 2.3.0, @opentelemetry/sdk-trace 2.12.2 and 3.2.0";
const TRACE_PACKAGES = ["@opentelemetry/sdk-trace", "@opentelemetry/sdk-trace-base"];
const LOGS_PACKAGE = "@opentelemetry/sdk-logs";
const LIMIT = 32; // an attribute length limit far below the sealed value's length

/** Content would stay readable on this SDK, so the sealer did not start. */
export class SelfTestError extends Error {
  override name = "SelfTestError";
}

/** One copy of an SDK package: its exports and what to call it in a message. */
export interface HostModule {
  label: string;
  exports: Record<string, any>;
}

function fail(label: string, what: string): SelfTestError {
  return new SelfTestError(
    `@sessionist/seal self-test failed on ${label}: ${what}. Content would leave unsealed, so the sealer did not start. ` +
      `Tested SDK versions: ${TESTED_SDK_VERSIONS}.`,
  );
}

function checkSealed(label: string, attributes: Record<string, unknown>, what: string): void {
  const sealed = attributes[SEALED];
  const bytes = attributes[SEALED_BYTES];
  if (REMOVED in attributes || typeof sealed !== "string" || typeof bytes !== "number") throw fail(label, `the ${what} was not sealed`);
  const expected = 4 * Math.ceil((bytes + N_ENC + N_TAG) / 3);
  if (attributes[SEALED_VERSION] !== 1 || sealed.length !== expected) throw fail(label, `the sealed value of the ${what} was cut or changed`);
}

function options(sealer: Sealer): InternalOptions {
  return { sealer, selfTest: false, quiet: true };
}

function spanPart(host: HostModule, sealer: Sealer): void {
  const sdk = host.exports;
  const Provider = sdk["TracerProvider"] ?? sdk["BasicTracerProvider"];
  if (typeof Provider !== "function") throw fail(host.label, "it has no tracer provider this package knows");
  const seen: { text: string; attributes: Record<string, unknown> }[] = [];
  // Reads each span in onEnd as an exporter would, and is listed ahead of the sealer on purpose:
  // for spans the order must not matter.
  const reader = {
    onStart() {},
    onEnd(span: any) {
      seen.push({
        text: JSON.stringify({ attributes: span.attributes, events: span.events, links: span.links, status: span.status }),
        attributes: { ...span.attributes },
      });
    },
    forceFlush: () => Promise.resolve(),
    shutdown: () => Promise.resolve(),
  };
  const provider = new Provider({
    spanProcessors: [reader, new SealingSpanProcessor(options(sealer))],
    spanLimits: { attributeValueLengthLimit: LIMIT },
    ...(typeof sdk["AlwaysOnSampler"] === "function" ? { sampler: new sdk["AlwaysOnSampler"]() } : {}),
  });
  const span = provider.getTracer("sessionist.seal.selftest").startSpan("sessionist.seal.selftest", {
    root: true,
    attributes: { "gen_ai.request.model": "self-test", "sessionist.selftest.content": MARK },
    links: [{ context: { traceId: "1".repeat(32), spanId: "1".repeat(16), traceFlags: 1 }, attributes: { "sessionist.selftest.link": MARK } }],
  });
  span.addEvent("sessionist.seal.selftest", { "sessionist.selftest.event": MARK });
  span.setStatus({ code: 2, message: MARK });
  span.end();

  const only = seen[0];
  if (seen.length !== 1 || only === undefined) throw fail(host.label, `${seen.length} spans reached a processor where 1 was sent`);
  if (only.text.includes(MARK)) throw fail(host.label, "the content of a span was still readable after sealing");
  checkSealed(host.label, only.attributes, "span");
}

/**
 * A processor listed after the sealer adds content in its own ending hook, once the span is
 * sealed. A reader listed ahead of both must not see it.
 */
function lateContentPart(host: HostModule, sealer: Sealer): void {
  const sdk = host.exports;
  const Provider = sdk["TracerProvider"] ?? sdk["BasicTracerProvider"];
  if (typeof Provider !== "function") throw fail(host.label, "it has no tracer provider this package knows");
  const seen: { text: string; sealed: unknown }[] = [];
  const reader = {
    onStart() {},
    onEnd(span: any) {
      seen.push({ text: JSON.stringify({ attributes: span.attributes, events: span.events, links: span.links, status: span.status }), sealed: span.attributes[SEALED] });
    },
    forceFlush: () => Promise.resolve(),
    shutdown: () => Promise.resolve(),
  };
  const late = {
    onStart() {},
    onEnding(span: any) {
      span.setAttribute("sessionist.selftest.late", MARK);
      span.addEvent("sessionist.seal.selftest.late", { "sessionist.selftest.event": MARK });
      span.setStatus({ code: 2, message: MARK });
    },
    onEnd() {},
    forceFlush: () => Promise.resolve(),
    shutdown: () => Promise.resolve(),
  };
  const provider = new Provider({
    spanProcessors: [reader, new SealingSpanProcessor(options(sealer)), late],
    ...(typeof sdk["AlwaysOnSampler"] === "function" ? { sampler: new sdk["AlwaysOnSampler"]() } : {}),
  });
  const span = provider.getTracer("sessionist.seal.selftest").startSpan("sessionist.seal.selftest", {
    root: true,
    attributes: { "gen_ai.request.model": "self-test", "sessionist.selftest.content": MARK },
  });
  span.end();

  const only = seen[0];
  if (seen.length !== 1 || only === undefined) throw fail(host.label, `${seen.length} spans reached a processor where 1 was sent`);
  if (only.text.includes(MARK)) throw fail(host.label, "content added to a span after sealing, by a processor listed after the sealer, was still readable");
  if (typeof only.sealed !== "string") throw fail(host.label, "a span lost its sealed value when content was added after sealing");
}

function logPart(host: HostModule, sealer: Sealer): void {
  const sdk = host.exports;
  const Provider = sdk["LoggerProvider"];
  if (typeof Provider !== "function") throw fail(host.label, "it has no logger provider this package knows");
  const seen: { text: string; attributes: Record<string, unknown> }[] = [];
  const reader = {
    onEmit(record: any) {
      seen.push({ text: JSON.stringify({ body: record.body, attributes: record.attributes }), attributes: { ...record.attributes } });
    },
    forceFlush: () => Promise.resolve(),
    shutdown: () => Promise.resolve(),
  };
  const provider = new Provider({ processors: [new SealingLogRecordProcessor(options(sealer)), reader] });
  provider.getLogger("sessionist.seal.selftest").emit({
    body: MARK,
    severityNumber: 9,
    attributes: { "gen_ai.request.model": "self-test", "sessionist.selftest.content": MARK },
  });
  const only = seen[0];
  if (seen.length !== 1 || only === undefined) throw fail(host.label, `${seen.length} log records reached a processor where 1 was sent`);
  if (only.text.includes(MARK)) throw fail(host.label, "the content of a log record was still readable after sealing");
  checkSealed(host.label, only.attributes, "log record");
}

/**
 * Throws `SelfTestError` unless a span came out sealed on each tracing SDK given, and a log
 * record on each logging SDK given.
 */
export function runSelfTest(trace: HostModule[], logs: HostModule[]): void {
  // Any 32 bytes are an X25519 public key. These are random, so no private key for them exists
  // anywhere and what the self-test seals can never be opened.
  const sealer = new Sealer(randomBytes(32), undefined);
  for (const [hosts, part] of [
    [trace, spanPart],
    [trace, lateContentPart],
    [logs, logPart],
  ] as const) {
    for (const host of hosts) {
      try {
        part(host, sealer);
      } catch (error) {
        if (error instanceof SelfTestError) throw error;
        throw fail(host.label, `${error instanceof Error ? error.name : "an error"} while sealing a test span or log record`);
      }
    }
  }
}

function versionOf(entry: string): string {
  for (let directory = dirname(entry); directory !== dirname(directory); directory = dirname(directory)) {
    const manifest = join(directory, "package.json");
    if (!existsSync(manifest)) continue;
    try {
      const parsed = JSON.parse(readFileSync(manifest, "utf8")) as { name?: string; version?: string };
      if (parsed.name?.startsWith("@opentelemetry/") && parsed.version) return parsed.version;
    } catch {
      // keep looking further up
    }
  }
  return "unknown version";
}

/** Where packages are looked for: from this package, and from the working directory. */
function searchBases(): unknown[] {
  const bases: unknown[] = [import.meta.url];
  try {
    bases.push(pathToFileURL(join(process.cwd(), "package.json")).href);
  } catch {
    // no working directory to look from
  }
  return bases;
}

/**
 * Every copy of the named packages that can be loaded from this package or from the working
 * directory. A place nothing can be loaded from is passed over: an application bundled into one
 * CommonJS file has no `import.meta.url`, and looking there must not stop the agent.
 */
export function findHostModules(names: string[], bases: unknown[] = searchBases()): HostModule[] {
  const found = new Map<string, HostModule>();
  for (const base of bases) {
    if (typeof base !== "string" || base === "") continue;
    let require: ReturnType<typeof createRequire>;
    try {
      require = createRequire(base);
    } catch {
      continue;
    }
    for (const name of names) {
      try {
        const entry = require.resolve(name);
        if (!found.has(entry)) found.set(entry, { label: `${name} ${versionOf(entry)}`, exports: require(name) as Record<string, any> });
      } catch {
        // not installed where this base can see it
      }
    }
  }
  return [...found.values()];
}

let passed = false;

/** Runs the self-test the first time it is called in a process. */
export function ensureSelfTest(): void {
  if (passed) return;
  runSelfTest(findHostModules(TRACE_PACKAGES), findHostModules([LOGS_PACKAGE]));
  passed = true;
}

/** For the tests: run it again on the next sealer. */
export function forgetSelfTest(): void {
  passed = false;
}
