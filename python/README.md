# sessionist

The Sessionist sealer for Python.

It runs inside your agent's process and encrypts the content of OpenTelemetry spans and log
records to a public key before any exporter sees them. Prompts, model output, tool arguments and
tool results leave your process sealed. The shape of each run stays readable: span names,
timing, parent and child, token counts, model names. So the tracing tools you already use still
draw the run, and only the holder of the private key can read what was said.

## Install

```
pip install sessionist
```

Python 3.10 or later, `opentelemetry-sdk` 1.40 or later, `cryptography` 47 or later.

Your project must not have a file of its own named `sessionist.py`. Python imports a local file
of that name in place of this package, and `from sessionist.seal import install` then fails with
`'sessionist' is not a package`. Give the file another name.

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

Then call `install()` once, after your tracer provider and, if you have one, your logger
provider are set up:

```python
from sessionist.seal import install

install()
```

`install()` seals the spans of the global tracer provider and, when your application has an SDK
logger provider, its log records. To seal specific providers, pass them:
`install(tracer_provider=..., logger_provider=...)`.

Every exporter attached to those providers then receives the sealed form. Nothing else about
your telemetry setup changes.

**Log records are sealed only for a logger provider the sealer knows.** When `install()` finds
no SDK logger provider, it warns that log records are not sealed. If one becomes the global
provider later, the sealer finds it at the next span and seals its log records from then on, and
warns once; what that provider emitted before then went out unsealed. So set both providers up
first.

The two processors can also be added by hand:

```python
from sessionist.seal import SealingLogRecordProcessor, SealingSpanProcessor

tracer_provider.add_span_processor(SealingSpanProcessor())     # after your other span processors
logger_provider.add_log_record_processor(SealingLogRecordProcessor())  # must be added first
```

Wherever the span sealer is added, it seals each span while the span is ending, before any
processor is handed it to export. Added last, it also seals what your other span processors put
on a span while it is ending. A processor added after the sealer that puts content on a span at
that point puts it on a span that is already sealed. A span carries one sealed bundle, so that
content is removed and not sent, the span is marked `sessionist.sealed.removed` with the value
`error`, and one warning says so. An attribute added under a readable name stays.

Add the span sealer to the tracer provider itself. Inside a processor of your own that passes on
only `on_start` and `on_end`, the SDK never calls it while a span is ending. It then seals in
`on_end`, which protects only the processors that run after it, and logs an error saying so.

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
`sessionist.sealed.removed` with the value `no_key`. One line is logged at startup, and the
agent keeps running. Removed content cannot be recovered.

If sealing a single span fails, that span's content is removed the same way, marked `error`.

No setting exports content unsealed.

## What it does at startup

When the first sealer is created, it sends one test span and one test log record through itself,
on providers of its own, and checks that nothing of their content is readable in what an
exporter would receive. If the check fails, it raises `sessionist.seal.SelfTestError` and does
not start. This is the only case in which the sealer stops your agent.

The check exists because a span can only be changed after it has ended through members of the
OpenTelemetry SDK that are not part of its public interface. They are listed in one module,
`sessionist/seal/_sdk.py`. This release is tested with `opentelemetry-sdk` 1.40.0, 1.45.2 and
1.46.2.

## What it never does

- It makes no network request. It reads its key from the environment and fetches nothing.
- It holds no private key, and the package contains no code that decrypts.
- It does not recognise frameworks. It sees spans and log records.

## Limits

- A tool between your agent and the reader that shortens long attribute values cuts the sealed
  value, and a cut value cannot be opened.
- Span names and event names are readable. An instrumentation that writes content into a span
  name sends it readable.
- Sealing costs one public-key operation per span that has content.

## License

MIT
