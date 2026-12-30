# Security

A sealer handles your agent's prompts, replies and tool results inside your own process, and its
one job is that none of that content leaves the process readable. This page states what sealing
protects, what it leaves visible, what it does not do, how a sealer checks itself, and how to
report a problem.

## What sealing protects

The content of spans and log records, from the moment a span ends in your agent's process until
someone opens it with the private key. Everything in between receives the sealed form: every
exporter, every collector, every tracing backend, every network between them, and every copy
they keep.

Sealed means every attribute that is not on the readable list, name and value, the status
message, the body of a log record, and the original conversation id.

The content is encrypted with HPKE ([RFC 9180](https://www.rfc-editor.org/rfc/rfc9180)) in base
mode: X25519, HKDF-SHA256 and AES-256-GCM, with a new ephemeral key for every span. The
ciphertext is bound to the trace id and span id it was sealed on, so a sealed value moved onto
another span does not open. [`format/README.md`](format/README.md) is the full specification.

## What stays visible

To anyone who can see the telemetry, by design:

- the shape and timing of each run: ids, span names, kinds, start and end times, status codes,
  event names and times;
- attributes whose name is on the readable list, [`format/readable.json`](format/readable.json),
  when the value is within the limits the list states;
- resource attributes and the instrumentation scope, which a processor cannot change;
- the size of what was sealed, and the id of the key it was sealed to;
- which runs belong to the same conversation, when the hashing secret is set.

Span names and event names are readable, so an instrumentation that writes content into a span
name sends it readable. The same holds for a short value an instrumentation sets under a
readable name: the list takes a name to hold what the conventions say it holds.

## What sealing does not do

- **It does not say who sealed a span.** The public key lets anyone seal to you, and a sealed
  span carries no proof of where it came from. Sealing keeps content confidential. It does not
  authenticate the sender.
- **It does not hide content from your own process.** Code running in the agent's process can
  read a span before it is sealed. That includes other span processors, which are handed each
  span when it starts.
- **It covers spans and log records, on the providers it is installed on.** Metrics are not
  sealed. Neither is anything a library sends by a path of its own, or what your application
  writes to its own log output.
- **It does not protect the private key.** That is the work of whatever holds it; for Sessionist,
  see [its security page](https://github.com/sessionist/sessionist/blob/main/SECURITY.md).
  Whoever has the private key can open everything that was ever sealed to it. A new key protects
  what is sealed after the agent's environment is changed to it.
- **A hashed conversation id is as secret as the hashing secret.** The secret is in the agent's
  environment. Someone who has it can test a guessed conversation id against a hash. Someone
  without it cannot.
- **It cannot bring back removed content.** With no usable key, or when sealing one span fails,
  the content is removed and not sent. Nothing can recover it.
- **A sealed value that was cut cannot be opened.** A tool between the agent and the reader
  that shortens long attribute values cuts the sealed value.

## What a sealer can reach

A sealer opens no socket, starts no process and writes no file. It loads its own package and the
OpenTelemetry SDK your application already has, and it reads two environment variables:
`SESSIONIST_SEAL_PUBLIC_KEY` and `SESSIONIST_SEAL_HASH_SECRET`. Python depends on `cryptography`
and the OpenTelemetry SDK. JavaScript has no dependencies of its own.

Neither package holds a private key or contains code that decrypts. The openers used in this
repository's tests are in the test directories, which are in neither published package.

## How a sealer checks itself

- **At startup.** When the first sealer is created, it sends one test span and one test log
  record through itself, on providers of its own, and checks that nothing of their content is
  readable in what an exporter would receive. For the span, the processor that exports is listed
  ahead of the sealer on purpose, because an exporter must receive the sealed form wherever the
  sealer is listed. A second test span has a processor listed after the sealer put content on it
  once it is sealed, and that content must not reach the exporter either. If a check fails, the
  sealer raises an error and does not start. This is the only case in which a sealer stops your
  agent.
- **On a span that is already sealed.** A span processor listed after the sealer runs its own
  ending hook once the span is sealed. The sealer looks at the span again each time one of the
  span's methods is used from then on, and once more when the span has ended. A span carries
  one sealed bundle, so content added at that point is removed and not sent, and the span is
  marked `sessionist.sealed.removed`. Listed last, the sealer seals what the other processors
  add.
- **Python, on the SDK's private names.** A span that has ended can only be changed through
  members of the OpenTelemetry SDK that are outside its public interface. Every such use is in
  one module, `sessionist/seal/_sdk.py`, the startup check exercises them, and the README names
  the SDK versions the release is tested with.
- **JavaScript, on every span.** After sealing a span or log record, the sealer reads it back
  the way an exporter reads it. If anything it meant to seal is still there, it removes every
  attribute of that span. In an application bundled into a single file the OpenTelemetry
  packages cannot be loaded by name, so the startup check has nothing to run on there, and this
  check is the one that runs.

## Check it yourself

- The format, the sample files with their test keys, and the tests, as the
  [README](README.md#check-it-yourself) describes. The tests run with no network.
- The published packages. Each holds the source under [`python/src/`](python/src) or the
  compiled form of [`js/src/`](js/src), with its README, changelog and licence. Each is built
  from the tree at its release tag, `python-v<version>` or `js-v<version>`, and published by
  the maintainer by hand.

Any of these is a bug of the highest priority:

- content readable in what an exporter receives, with a sealer set up as its README describes;
- a network request made by a sealer;
- a sealed value that opens without its private key, or on a span other than the one it was
  sealed on;
- a published package that contains a private key or code that decrypts.

## What is not in scope

- **What the readable list leaves readable**, as stated above. If you think a name on the list
  should be sealed, that is worth an issue; see [CONTRIBUTING.md](CONTRIBUTING.md).
- **Code already running in your agent's process.**
- **The key file and the store of the tool that opens.** That is the scope of
  [Sessionist's security page](https://github.com/sessionist/sessionist/blob/main/SECURITY.md).
- **What a tracing backend does** with the parts it can read.

## Supported versions

The newest release of each package. Fixes go into the next release and are not backported. The
format has one version, 1.

## Reporting a vulnerability

Report it privately: [open a security advisory](https://github.com/sessionist/seal/security/advisories/new).
Please do not open a public issue for it.

Say which package and version, which version of the OpenTelemetry SDK, and what you observed.
The most useful evidence is the span or log record as an exporter received it, sealed with the
test keys in [`format/samples/test-keys.json`](format/samples/test-keys.json) or with a key made
for the report. Do not send real content, and never send a private key or a hashing secret that
is in use.

You will get a reply within two days. A fix ships as a new release, and its changelog entry
names the fix and the versions it applies to.
