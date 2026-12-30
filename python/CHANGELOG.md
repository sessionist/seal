# Changelog

## 0.1.0

First release. If you installed 0.1.0a1, upgrade.

- Sealed runs can be opened. Sessionist 0.2.2 and later makes the key pair with
  `sessionist key create`, keeps the private key on your machine, and opens sealed runs as they
  arrive.
- Content that a span processor added after the sealer puts on a span once it is sealed is
  removed and not sent, the span is marked `sessionist.sealed.removed`, and one warning says so.
  Added last, the sealer seals what the other processors add. In 0.1.0a1, on `opentelemetry-sdk`
  1.46 and later, an event or a status message added that way was exported readable.
- `install()` warns when it finds no SDK logger provider, and seals one that becomes the global
  provider afterwards, from the next span on. In 0.1.0a1 the message was at INFO level and a
  logger provider set up after `install()` was not sealed. Call `install()` after both providers
  are set up.
- A sealer inside a processor that passes on only `on_start` and `on_end` seals in `on_end` and
  logs an error saying which processors that protects. In 0.1.0a1 it sealed nothing there.
- A span processor that calls `set_attribute` in its ending hook, after the sealer, no longer
  gets an error from the SDK.
- The self-test at startup also checks that content put on a sealed span does not reach an
  exporter.
- Tested on Python 3.14 as well.
- The README says that a project file named `sessionist.py` hides this package from Python, and
  what to do about it.

## 0.1.0a1

First pre-release.

- `sessionist.seal.install()` seals the spans of a tracer provider and the log records of a
  logger provider, in version 1 of the sealed format.
- `SealingSpanProcessor` and `SealingLogRecordProcessor` for adding the sealer by hand.
- The public key is read from `SESSIONIST_SEAL_PUBLIC_KEY` and the optional hashing secret from
  `SESSIONIST_SEAL_HASH_SECRET`. With no usable key, content is removed and not sent.
- A self-test at startup refuses to start the sealer on an SDK where content would stay
  readable.
- Requires Python 3.10, `opentelemetry-sdk` 1.40 and `cryptography` 47, or later. Tested with
  `opentelemetry-sdk` 1.40.0, 1.45.2 and 1.46.2.
