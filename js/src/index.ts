// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Sessionist

// Seals the content of OpenTelemetry spans and log records to a public key, inside the agent's
// process, before any exporter sees them. The format is defined in
// https://github.com/sessionist/seal/blob/main/format/README.md

export { SealingLogRecordProcessor, SealingSpanProcessor } from "./processors.js";
export type { SealerOptions } from "./sealer.js";
export { SelfTestError } from "./selftest.js";
