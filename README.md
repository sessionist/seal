# Sessionist sealers

A sealer runs inside your agent's process and encrypts the content of OpenTelemetry spans and log
records to a public key before any exporter sees them. Prompts, model output, tool arguments and
tool results leave the process sealed. The shape of each run stays readable: span names, timing,
parent and child, token counts, model names. So the tracing tools you already use still draw the
run, and only the holder of the private key can read what was said.

This repository holds the two sealers and the format they write.

| Directory | What it holds |
|---|---|
| [`format/`](format/README.md) | The sealed format, version 1: the specification, the list of what stays readable, and sample files from each sealer |
| [`python/`](python/README.md) | The Python sealer, [`sessionist`](https://pypi.org/project/sessionist/) on PyPI |
| [`js/`](js/README.md) | The JavaScript sealer, [`@sessionist/seal`](https://www.npmjs.com/package/@sessionist/seal) on npm |

The private key is held by [Sessionist](https://github.com/sessionist/sessionist), the local
OpenTelemetry sink a coding agent can read. It makes the key pair, keeps the private key on your
machine, and opens sealed runs as they arrive. Neither package here holds a private key or
contains code that decrypts.

## How it works

1. `sessionist key create` makes a key pair and a hashing secret. The private key stays on the
   machine that made it. The public key and the secret go into the agent's environment.
2. The sealer joins the agent's OpenTelemetry SDK as a span processor and a log record
   processor. When a span ends, it writes the whole span into one document, encrypts that
   document to the public key with HPKE ([RFC 9180](https://www.rfc-editor.org/rfc/rfc9180)),
   sets the result on the span as one attribute, and removes the content it sealed.
3. Every exporter the agent has sends the sealed form. Nothing else about the telemetry setup
   changes.
4. Sessionist, holding the private key, opens each sealed span and puts it back as the agent set
   it, attribute for attribute.

## Use

With `SESSIONIST_SEAL_PUBLIC_KEY` set in the agent's environment:

```python
from sessionist.seal import install

install()  # once, after your tracer provider and your logger provider are set up
```

```ts
import { BatchSpanProcessor, TracerProvider } from "@opentelemetry/sdk-trace";
import { SealingSpanProcessor } from "@sessionist/seal";

const provider = new TracerProvider({
  spanProcessors: [new BatchSpanProcessor({ exporter }), new SealingSpanProcessor()],
});
```

Each package's README covers log records, the conversation id, what happens with no key, and
the versions of the OpenTelemetry SDK it is tested with: [Python](python/README.md),
[JavaScript](js/README.md).

## What stays readable

**Readable.** The structure of the run: ids, span names, kind, start and end time, status code,
event names and times. Resource attributes. And attributes whose name is on a fixed list:
numbers, booleans, fixed words, names and versions you gave things in code, and identifiers a
provider issued. `gen_ai.request.model`, `gen_ai.usage.input_tokens`, `gen_ai.tool.name` and
`error.type` are on it. A value under a listed name stays readable only when it is short: at
most 256 bytes for a string, at most 16 items for a list.

**Sealed.** Everything else: every attribute that is not on the list, name and value, the status
message, and the body of a log record.

**Hashed.** `gen_ai.conversation.id`, when the hashing secret is set. The attribute keeps its
name and its value becomes a keyed hash, so tools still group the runs of one conversation, and
the original value is sealed.

The list is one file, [`format/readable.json`](format/readable.json). It states a decision for
every attribute of the OpenTelemetry GenAI conventions at the version it names. An attribute the
file does not name is sealed.

## Three rules

1. **Nothing leaves unsealed.** Content that cannot be sealed is removed and not sent. No
   setting, fallback or error path exports content in the clear.
2. **A sealer never breaks the agent it runs in.** A failure while sealing one span removes that
   span's content, and the agent carries on. The one exception is the check a sealer runs on
   itself at startup: if content would stay readable, it refuses to start and says why.
3. **A sealer makes no network request.** It reads its key from the environment. It fetches
   nothing and reports nothing.

## Check it yourself

- **The format is one document.** [`format/README.md`](format/README.md) defines everything a
  sealer writes and how an opener reads it.
- **The samples open.** [`format/samples/`](format/samples/README.md) holds spans and log records
  sealed by each sealer from the same input, with the test key pair that opens them. In the
  tests, each language opens the other language's files, and the two sealers are checked to have
  written the same document.
- **The cryptography is standard.** HPKE in base mode with X25519, HKDF-SHA256 and AES-256-GCM.
  The Python sealer uses the HPKE of the [`cryptography`](https://cryptography.io) package. The
  JavaScript sealer builds it on `node:crypto`, and its tests reproduce the RFC's test vector
  for this suite byte for byte.
- **Each sealer is small.** About a thousand lines of source in each language, under
  [`python/src/`](python/src/sessionist/seal) and [`js/src/`](js/src).
- **Each release is one commit here.** This repository receives the tree of every release as a
  single commit, tagged `python-v<version>` or `js-v<version>`. Compare two tags to see what
  changed between releases, and compare a tag with the package you installed.
- **The tests need nothing from outside.** No network, no model, and no key other than the test
  keys checked in here:

  ```
  npm install --prefix js --legacy-peer-deps
  npm test --prefix js

  uv venv python/.venv
  uv pip install --python python/.venv/bin/python -e "python[test]"
  python/.venv/bin/python -m pytest python
  ```

  The JavaScript tests install three generations of the OpenTelemetry SDK side by side, which is
  why that install takes `--legacy-peer-deps`.

## What each sealer needs

| | Python | JavaScript |
|---|---|---|
| Package | `sessionist` | `@sessionist/seal` |
| Runtime | Python 3.10 or later | Node.js 20.19 or later |
| OpenTelemetry | `opentelemetry-sdk` 1.40 or later | `@opentelemetry/sdk-trace-base` 2.3 or later, or `@opentelemetry/sdk-trace`; for log records, `@opentelemetry/sdk-logs` 0.209 or later |
| Other dependencies | `cryptography` 47 or later | none |

## Problems, questions, security

- **A problem with a sealer:** [open an issue](https://github.com/sessionist/seal/issues/new/choose).
- **A security problem:** report it privately, as [SECURITY.md](SECURITY.md) describes. That
  page also states what sealing protects and what it does not.
- **Code pull requests are not accepted.** [CONTRIBUTING.md](CONTRIBUTING.md) says why, and what
  helps instead.

## License

MIT. See [LICENSE](LICENSE).
