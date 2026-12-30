# Changelog

## 0.1.0

First release.

- `SealingSpanProcessor` seals each span while it is ending, in version 1 of the sealed format.
- `SealingLogRecordProcessor` seals each log record as it is emitted.
- The public key is read from `SESSIONIST_SEAL_PUBLIC_KEY` and the optional hashing secret from
  `SESSIONIST_SEAL_HASH_SECRET`. With no usable key, content is removed and not sent.
- Every exporter receives the sealed form wherever the sealer is listed. Content that a span
  processor listed after the sealer adds to a span once it is sealed is removed and not sent,
  the span is marked `sessionist.sealed.removed`, and one warning says so. Listed last, the
  sealer seals what the other processors add.
- A self-test at startup refuses to start the sealer on an SDK where content would stay
  readable, and every sealed span is read back before it goes on.
- Sessionist 0.2.2 and later makes the key pair with `sessionist key create`, keeps the private
  key on your machine, and opens sealed runs as they arrive.
- Requires Node.js 20.19 or later. Tested with `@opentelemetry/sdk-trace-base` 2.3.0,
  `@opentelemetry/sdk-trace` 2.12.2 and 3.2.0, and `@opentelemetry/sdk-logs` 0.209.0, 0.223.3
  and 3.2.0.
