// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Sessionist

// Every sample file under format/samples, whichever language wrote it, opens with the test key
// to the bundle the file states.

import { createHash, createHmac } from "node:crypto";
import { readFileSync, readdirSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { open } from "./open.js";

interface AnyValue {
  stringValue?: string;
  boolValue?: boolean;
  intValue?: string;
  doubleValue?: number | string;
  arrayValue?: { values: AnyValue[] };
  kvlistValue?: { values: KeyValue[] };
  bytesValue?: string;
}
interface KeyValue {
  key: string;
  value: AnyValue;
}
interface Sealed {
  traceId?: string;
  spanId?: string;
  attributes: KeyValue[];
  events?: { attributes: KeyValue[] }[];
  links?: { attributes: KeyValue[] }[];
  status?: { code: number; message?: string };
  body?: AnyValue;
}
interface Sample {
  format: number;
  kind: "span" | "log";
  sealed: Sealed;
  bundle: { v: number; span?: Sealed; logRecord?: Sealed } | null;
}
interface ReadableList {
  readable: string[];
  hashed: string[];
  limits: { string_bytes: number; array_items: number };
}

const format = new URL("../../format/", import.meta.url);
const samplesDirectory = new URL("samples/", format);
const readJson = <T>(url: URL): T => JSON.parse(readFileSync(url, "utf8")) as T;

const keys = readJson<{ public_key: string; private_key: string; hash_secret: string; key_id: string }>(
  new URL("test-keys.json", samplesDirectory),
);
const list = readJson<ReadableList>(new URL("readable.json", format));
const readable = new Set(list.readable);
const hashed = new Set(list.hashed);
const own = new Set([
  "sessionist.sealed",
  "sessionist.sealed.v",
  "sessionist.sealed.key",
  "sessionist.sealed.bytes",
  "sessionist.sealed.removed",
]);

function raw(prefix: string, text: string): Buffer {
  expect(text.startsWith(prefix)).toBe(true);
  return Buffer.from(text.slice(prefix.length), "base64url");
}
const privateKey = raw("sessionist_sk1_", keys.private_key);
const publicKey = raw("sessionist_pk1_", keys.public_key);
const hashSecret = raw("sessionist_hs1_", keys.hash_secret);

const files = readdirSync(samplesDirectory, { withFileTypes: true })
  .filter((entry) => entry.isDirectory())
  .flatMap((directory) =>
    readdirSync(new URL(`${directory.name}/`, samplesDirectory))
      .filter((name) => name.endsWith(".json"))
      .sort()
      .map((name) => `${directory.name}/${name}`),
  );

function attribute(sealed: Sealed, key: string): AnyValue | undefined {
  return sealed.attributes.find((item) => item.key === key)?.value;
}

function withinLimits(value: AnyValue): boolean {
  const scalar = (item: AnyValue): boolean =>
    item.boolValue !== undefined ||
    item.intValue !== undefined ||
    item.doubleValue !== undefined ||
    (item.stringValue !== undefined && Buffer.byteLength(item.stringValue, "utf8") <= list.limits.string_bytes);
  if (value.arrayValue !== undefined) {
    return value.arrayValue.values.length <= list.limits.array_items && value.arrayValue.values.every(scalar);
  }
  return scalar(value);
}

describe("the sample sealed files", () => {
  it("exist, and the test key id is the one the format defines", () => {
    expect(files.length).toBeGreaterThanOrEqual(5);
    expect(createHash("sha256").update(publicKey).digest("hex").slice(0, 16)).toBe(keys.key_id);
  });

  for (const file of files) {
    const sample = readJson<Sample>(new URL(file, samplesDirectory));
    const sealed = sample.sealed;

    it(`${file}: nothing outside the bundle is content`, () => {
      expect(sample.format).toBe(1);
      expect(sealed.body).toBeUndefined();
      expect(sealed.status?.message).toBeUndefined();
      const sets = [sealed.attributes, ...(sealed.events ?? []).map((e) => e.attributes), ...(sealed.links ?? []).map((l) => l.attributes)];
      for (const item of sets.flat()) {
        if (own.has(item.key)) continue;
        if (hashed.has(item.key)) {
          expect(item.value.stringValue).toMatch(/^h1:[0-9a-f]{64}$/);
          continue;
        }
        expect(readable.has(item.key), item.key).toBe(true);
        expect(withinLimits(item.value), item.key).toBe(true);
      }
    });

    if (sample.bundle === null) {
      it(`${file}: removed content carries no bundle`, () => {
        expect(["no_key", "error"]).toContain(attribute(sealed, "sessionist.sealed.removed")?.stringValue);
        expect(attribute(sealed, "sessionist.sealed")).toBeUndefined();
      });
      continue;
    }

    it(`${file}: opens to its bundle`, () => {
      expect(attribute(sealed, "sessionist.sealed.key")?.stringValue).toBe(keys.key_id);
      expect(attribute(sealed, "sessionist.sealed.v")?.intValue).toBe("1");
      const traceId = sealed.traceId ?? "0".repeat(32);
      const spanId = sealed.spanId ?? "0".repeat(16);
      const info = Buffer.from(`sessionist.sealed/1 ${sample.kind} ${traceId} ${spanId}`, "ascii");
      const value = Buffer.from(attribute(sealed, "sessionist.sealed")?.stringValue ?? "", "base64");
      const plaintext = open(privateKey, info, value);
      expect(String(plaintext.length)).toBe(attribute(sealed, "sessionist.sealed.bytes")?.intValue);
      const bundle = JSON.parse(plaintext.toString("utf8")) as NonNullable<Sample["bundle"]>;
      expect(bundle).toEqual(sample.bundle);

      const inside = sample.kind === "span" ? bundle.span : bundle.logRecord;
      expect(inside?.traceId).toBe(sealed.traceId);
      expect(inside?.spanId).toBe(sealed.spanId);
      for (const item of sealed.attributes) {
        if (own.has(item.key)) continue;
        const original = inside?.attributes.find((candidate) => candidate.key === item.key)?.value;
        if (hashed.has(item.key)) {
          const digest = createHmac("sha256", hashSecret).update(original?.stringValue ?? "", "utf8").digest("hex");
          expect(item.value.stringValue).toBe(`h1:${digest}`);
        } else {
          expect(item.value).toEqual(original);
        }
      }
    });

    it(`${file}: does not open under another span's ids`, () => {
      const info = Buffer.from(`sessionist.sealed/1 ${sample.kind} ${"1".repeat(32)} ${"1".repeat(16)}`, "ascii");
      const value = Buffer.from(attribute(sealed, "sessionist.sealed")?.stringValue ?? "", "base64");
      expect(() => open(privateKey, info, value)).toThrow();
    });
  }
});

describe("the two languages", () => {
  const names = (language: string): string[] => files.filter((file) => file.startsWith(`${language}/`)).map((file) => file.slice(language.length + 1));
  const shared = names("python").filter((name) => names("js").includes(name));
  const random = new Set(["sessionist.sealed", "sessionist.sealed.bytes"]);
  // The sealed form without the two attributes that differ on every sealing.
  const outside = (sample: Sample): Sealed => ({ ...sample.sealed, attributes: sample.sealed.attributes.filter((item) => !random.has(item.key)) });

  it("have the same samples", () => {
    expect(shared).toHaveLength(5);
  });

  for (const name of shared) {
    it(`seal the same input the same way: ${name}`, () => {
      const python = readJson<Sample>(new URL(`python/${name}`, samplesDirectory));
      const javascript = readJson<Sample>(new URL(`js/${name}`, samplesDirectory));
      expect(javascript.bundle).toEqual(python.bundle);
      expect(outside(javascript)).toEqual(outside(python));
    });
  }
});
