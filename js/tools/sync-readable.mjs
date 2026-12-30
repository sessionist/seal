// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Sessionist

// Writes src/readable.ts from format/readable.json, the one source for what stays readable.
// A test fails when the two differ. Run after the list changes: node tools/sync-readable.mjs

import { readFileSync, writeFileSync } from "node:fs";

const source = new URL("../../format/readable.json", import.meta.url);
const target = new URL("../src/readable.ts", import.meta.url);
const list = JSON.parse(readFileSync(source, "utf8"));

const lines = [
  "// SPDX-License-Identifier: MIT",
  "// Copyright (c) 2026 Sessionist",
  "",
  "// What stays readable (format section 2). Generated from format/readable.json by",
  "// tools/sync-readable.mjs. Do not edit: change the list there and run the tool.",
  "",
  `export const REVISION = ${JSON.stringify(list.revision)};`,
  `export const STRING_BYTES = ${JSON.stringify(list.limits.string_bytes)};`,
  `export const ARRAY_ITEMS = ${JSON.stringify(list.limits.array_items)};`,
  "",
  "export const READABLE: ReadonlySet<string> = new Set([",
  ...list.readable.map((name) => `  ${JSON.stringify(name)},`),
  "]);",
  "",
  "export const HASHED: ReadonlySet<string> = new Set([",
  ...list.hashed.map((name) => `  ${JSON.stringify(name)},`),
  "]);",
  "",
];
writeFileSync(target, lines.join("\n"));
console.log(`wrote src/readable.ts: ${list.readable.length} readable, ${list.hashed.length} hashed, revision ${list.revision}`);
