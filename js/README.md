# @sessionist/seal

The Sessionist sealer for JavaScript.

It runs inside your agent's process and encrypts the content of OpenTelemetry spans and log
records to a public key before any exporter sees them. Prompts, model output, tool arguments and
tool results leave your process sealed. The shape of each run stays readable: span names,
timing, parent and child, token counts, model names. So the tracing tools you already use still
draw the run, and only the holder of the private key can read what was said.

## Install

```
npm install @sessionist/seal
```

Node.js 20.19 or later. Works with `@opentelemetry/sdk-trace-base` 2.3 or later and with
`@opentelemetry/sdk-trace`. The package has no dependencies of its own.

## Use

Create a key pair with the [Sessionist](https://sessionist.ai) tool, which keeps the private key
on your machine:

```
npx sessionist key create
```

Set the public key in the agent's environment:

```
SESSIONIST_SEAL_PUBLIC_KEY=sessionist_pk1_...
SESSIONIST_SEAL_HASH_SECRET=sessionist_hs1_...   # optional
```

Then add the sealer where your setup lists its span processors, after the others:

```ts
import { SealingSpanProcessor } from "@sessionist/seal";
import { BatchSpanProcessor, TracerProvider } from "@opentelemetry/sdk-trace";

const provider = new TracerProvider({
  spanProcessors: [new BatchSpanProcessor({ exporter }), new SealingSpanProcessor()],
});
```

With `@opentelemetry/sdk-trace-base`, the provider is `BasicTracerProvider` and the exporter is
passed directly: `new BatchSpanProcessor(exporter)`.

Every exporter of that provider then receives the sealed form, wherever the sealer is in the
list: it seals each span while the span is ending, before any processor is handed it to export.

Listed last, the sealer also seals what your other span processors add to a span while it is
ending. A processor listed after the sealer that adds content at that point adds it to a span
that is already sealed. A span carries one sealed bundle, so that content is removed and not
sent, the span is marked `sessionist.sealed.removed` with the value `error`, and one warning
says so. An attribute added under a readable name stays.

If your application also emits log records, add the log sealer **first** in the list of log
record processors:

```ts
import { SealingLogRecordProcessor } from "@sessionist/seal";
import { BatchLogRecordProcessor, LoggerProvider } from "@opentelemetry/sdk-logs";

const loggerProvider = new LoggerProvider({
  processors: [new SealingLogRecordProcessor(), new BatchLogRecordProcessor({ exporter: logExporter })],
});
```

Log record processors run in the order they are listed, and one that exports does so as soon as
it is called. A sealer listed after it would be too late.

## What stays readable

Structure: trace and span ids, span names, kind, start and end time, status code, event names
and times, link ids, and a log record's time, severity and event name. Resource attributes are
not touched.

Attributes by name, from a fixed list: numbers, booleans, fixed words, names and versions you
gave things in code, and identifiers a provider issued. Examples are `gen_ai.request.model`,
`gen_ai.usage.input_tokens`, `gen_ai.tool.name` and `error.type`. A value under a listed name
stays readable only when it is short: at most 256 bytes for a string, at most 16 items for a
list.

Everything else is sealed: every attribute not on the list, name and value, the status message,
and the body of a log record. The same list applies to attributes on span events, links and log
records.

The full list is [`readable.json`](https://github.com/sessionist/seal/blob/main/format/readable.json),
and the format is specified in
[`format/README.md`](https://github.com/sessionist/seal/blob/main/format/README.md).

### The conversation id

Tools group runs by `gen_ai.conversation.id`, and the value often identifies a person. With
`SESSIONIST_SEAL_HASH_SECRET` set, the attribute keeps its name and its value becomes a keyed
hash, so runs still group and the original is sealed. Without the secret, the conversation id is
sealed like any other content.

## With no key

When `SESSIONIST_SEAL_PUBLIC_KEY` is not set or cannot be used, the sealer removes everything it
would have sealed and sends none of it. Each affected span or log record carries
`sessionist.sealed.removed` with the value `no_key`. One warning is emitted at startup, and the
agent keeps running. Removed content cannot be recovered.

If sealing a single span fails, that span's content is removed the same way, marked `error`.

No setting exports content unsealed.

## What it checks

**At startup.** When the first sealer is created, it sends one test span and one test log record
through itself, on providers of its own made from your application's OpenTelemetry packages, and
checks that nothing of their content is readable afterwards. It also checks that content another
processor adds to a span after sealing does not reach an exporter. If a check fails, it throws
`SelfTestError` and does not start. This is the only case in which the sealer stops your agent.
In an application bundled into a single file, where those packages cannot be loaded by name,
this check has nothing to run on and is passed over.

**On every span.** After sealing a span or log record, the sealer reads it back the way an
exporter reads it and confirms that nothing it meant to seal is still there. If something is,
it removes every attribute of that span.

This release is tested with `@opentelemetry/sdk-trace-base` 2.3.0 and `@opentelemetry/sdk-trace`
2.12.2 and 3.2.0, and with `@opentelemetry/sdk-logs` 0.209.0, 0.223.3 and 3.2.0.

## What it never does

- It makes no network request. It reads its key from the environment and fetches nothing.
- It holds no private key, and the package contains no code that decrypts.
- It does not recognise frameworks. It sees spans and log records.

## Limits

- Node.js only. It uses `node:crypto`, which edge runtimes do not provide.
- An SDK older than `@opentelemetry/sdk-trace-base` 2.3.0 does not call the sealer while a span
  is ending. The sealer then seals when the span has ended, which protects only the span
  processors listed after it, and it emits a warning saying so.
- A span processor that changes a span's contents without the span's own methods, after the
  sealer has sealed it, is caught only on behalf of the processors listed after the sealer.
  List the sealer last.
- A tool between your agent and the reader that shortens long attribute values cuts the sealed
  value, and a cut value cannot be opened.
- Span names and event names are readable. An instrumentation that writes content into a span
  name sends it readable.

## License

MIT
