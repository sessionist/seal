// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Sessionist

// The span processor and the log record processor that seal. Both are written against the
// members they use and import nothing from the OpenTelemetry SDK, so they work with
// @opentelemetry/sdk-trace-base 2.3 and later and with @opentelemetry/sdk-trace.

import { REMOVED, SEALED, type SdkLogRecord, type SdkSpan, type Sealer, type SealerOptions, fromSettings, sayOnce } from "./sealer.js";
import { ensureSelfTest } from "./selftest.js";

const NOT_CHANGED = "@sessionist/seal could not change a span or log record. Its content may have been exported unsealed.";
const ADDED_AFTER =
  "A span processor listed after @sessionist/seal added content to a span that was already sealed. " +
  "A span carries one sealed bundle, so that content was removed and not sent. " +
  "List the sealer last among the span processors and it seals what the others add.";

/** The methods through which a span takes content while it is ending. */
const WRITERS = ["setAttribute", "setAttributes", "addEvent", "addLink", "addLinks", "setStatus", "recordException"] as const;
const NO_HOOK =
  "This OpenTelemetry SDK did not call onEnding for a span, so @sessionist/seal sealed it in onEnd. " +
  "Span processors registered ahead of the sealer may have exported its content unsealed. " +
  "@opentelemetry/sdk-trace-base 2.3.0 or later is required; until then, register the sealer first.";

/**
 * Options the package itself passes: a ready sealer, and for the self-test's own processors no
 * self-test and no warning about content the self-test itself adds to a sealed span.
 */
export interface InternalOptions extends SealerOptions {
  sealer?: Sealer;
  selfTest?: boolean;
  quiet?: boolean;
}

/**
 * Seals each span while it is ending, before any processor's `onEnd` runs, so every exporter of
 * the tracer provider sees the sealed form, wherever the sealer is listed.
 *
 * A processor listed after the sealer runs its own ending hook once the span is sealed. What it
 * adds there through the span's methods is looked at as it is added: a readable attribute
 * stays, and anything else is removed, because a span carries one bundle. Listed last, the
 * sealer seals what every other processor adds.
 *
 * The public key and the hashing secret are read from `SESSIONIST_SEAL_PUBLIC_KEY` and
 * `SESSIONIST_SEAL_HASH_SECRET` unless given. With no usable key, content is removed and not
 * sent, and the agent keeps running.
 *
 * Throws `SelfTestError` when constructed on an SDK where content would stay readable.
 */
export class SealingSpanProcessor {
  readonly #sealer: Sealer;
  readonly #quiet: boolean;
  readonly #sealedInHook = new WeakSet<object>();

  constructor(options: SealerOptions = {}) {
    const internal = options as InternalOptions;
    this.#sealer = internal.sealer ?? fromSettings(options);
    this.#quiet = internal.quiet === true;
    if (internal.selfTest !== false) ensureSelfTest();
  }

  onStart(): void {}

  onEnding(span: SdkSpan): void {
    this.#sealedInHook.add(span);
    this.#seal(span);
    this.#guard(span);
  }

  onEnd(span: SdkSpan): void {
    if (this.#sealedInHook.has(span)) {
      // Sealed while ending. Content put on the span since then without going through its
      // methods is dealt with here, ahead of every processor listed after this one.
      this.#sealAdded(span);
      return;
    }
    // An SDK older than 2.3.0 has no ending hook. Sealing here still protects every processor
    // registered after this one, and any that holds the span to export it later.
    sayOnce(NO_HOOK);
    this.#seal(span);
  }

  /**
   * After sealing, the span's own methods look at the span again each time they are used. The
   * ending hooks of the processors listed after this one run while the span still takes
   * changes, and before any processor's `onEnd`. So whatever they add is sealed or removed at
   * once, and no exporter sees it readable, whichever side of the sealer the exporter is on.
   */
  #guard(span: SdkSpan): void {
    const target = span as unknown as Record<string, unknown>;
    for (const name of WRITERS) {
      const original = target[name];
      if (typeof original !== "function") continue;
      const lookAgain = (): void => this.#sealAdded(span);
      try {
        Object.defineProperty(target, name, {
          configurable: true,
          writable: true,
          enumerable: false,
          value: function (this: unknown, ...args: unknown[]): unknown {
            const result = (original as (...given: unknown[]) => unknown).apply(this, args);
            lookAgain();
            return result;
          },
        });
      } catch {
        // A span that cannot be given a member of its own: `onEnd` still looks at it again.
      }
    }
  }

  /** Seals or removes what was put on the span after this processor last looked at it. */
  #sealAdded(span: SdkSpan): void {
    let nothingAdded: boolean;
    try {
      nothingAdded = this.#sealer.spanIsSealed(span);
    } catch {
      nothingAdded = false;
    }
    if (nothingAdded) return;
    // A span that had nothing to seal until now is sealed in full. One that already carries a
    // bundle, or the mark that its content was removed, loses what was added.
    if (!this.#quiet && (Object.hasOwn(span.attributes, SEALED) || Object.hasOwn(span.attributes, REMOVED))) sayOnce(ADDED_AFTER);
    this.#seal(span);
  }

  #seal(span: SdkSpan): void {
    try {
      this.#sealer.span(span);
    } catch {
      // Nothing thrown here may reach the agent.
      try {
        this.#sealer.emptySpan(span);
      } catch {
        sayOnce(NOT_CHANGED);
      }
    }
  }

  forceFlush(): Promise<void> {
    return Promise.resolve();
  }

  shutdown(): Promise<void> {
    return Promise.resolve();
  }
}

/**
 * Seals each log record as it is emitted.
 *
 * Log record processors run in the order they are listed, and one that exports does so as soon
 * as it is called. This processor must be the first in the list.
 */
export class SealingLogRecordProcessor {
  readonly #sealer: Sealer;

  constructor(options: SealerOptions = {}) {
    const internal = options as InternalOptions;
    this.#sealer = internal.sealer ?? fromSettings(options);
    if (internal.selfTest !== false) ensureSelfTest();
  }

  onEmit(record: SdkLogRecord): void {
    try {
      this.#sealer.log(record);
    } catch {
      // Nothing thrown here may reach the agent.
      try {
        this.#sealer.emptyLog(record);
      } catch {
        sayOnce(NOT_CHANGED);
      }
    }
  }

  forceFlush(): Promise<void> {
    return Promise.resolve();
  }

  shutdown(): Promise<void> {
    return Promise.resolve();
  }
}
