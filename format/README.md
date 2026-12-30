# The sealed format, version 1

A sealer runs inside an agent's process. Before a span or a log record is exported, it encrypts
the content to a public key and leaves the structure readable. Every exporter the agent has then
sends the sealed form. Only the holder of the private key can open it.

This document defines what a sealer writes and how an opener reads it. Both sealers in this
repository implement it, and so does the opening step of the Sessionist tool.

The key words here are used plainly: "must" is a requirement of the format, "may" is a choice.

## 1. Keys

A workspace has one key pair and one hashing secret.

| Value | Bytes | Written as | Held by |
|---|---|---|---|
| Public key | 32, X25519 | `sessionist_pk1_` + base64url without padding | the agent's environment |
| Hashing secret | 32, random | `sessionist_hs1_` + base64url without padding | the agent's environment and the opener |
| Private key | 32, X25519 | `sessionist_sk1_` + base64url without padding | the opener only |

A sealer reads two environment variables:

- `SESSIONIST_SEAL_PUBLIC_KEY`, the public key;
- `SESSIONIST_SEAL_HASH_SECRET`, the hashing secret. It is optional (§5).

A sealer never fetches a key and never makes a network request.

The **key id** is the first 8 bytes of the SHA-256 of the 32 public key bytes, in lowercase hex:
16 characters. It tells an opener which private key to use and tells a rotated key from the
current one.

The public key lets anyone seal to the workspace. It authenticates nobody: a sealed span says
nothing about who sealed it.

## 2. What stays readable

A sealed span keeps its structure, so every tracing tool still draws the run.

**Of a span:** trace id, span id, parent span id, name, kind, start and end time, status code,
trace state and flags. **Of each span event:** name and time. **Of each link:** trace id and span
id. **Of a log record:** time, observed time, severity number and text, event name, trace id and
span id. **Resource attributes and the instrumentation scope** are not touched: a processor
cannot change them.

**Attributes** are readable by name. The names are listed in [`readable.json`](readable.json),
and the same list applies wherever an attribute sits: on a span, a span event, a link or a log
record. An attribute stays readable when its name is in `readable` and its value is within the
limits below. Every other attribute is sealed, name and value, whether or not `readable.json`
names it under `sealed`.

The rule behind the list: a value stays readable when it is a number, a boolean, a word from a
fixed set, a name or version the developer gave something in code, or an identifier a provider or
framework issued. Free text is sealed. So is anything a user, a model or a tool produced, and
anything the conventions mark as possibly sensitive.

The list covers the GenAI model of the OpenTelemetry GenAI semantic conventions at the version
`readable.json` names, and the attributes its spans and events use from other namespaces. The
`sealed` array in the file names the rest of that model for the record, so that every attribute
of the pinned version has a stated decision. A sealer does not read it.

**Limits on a readable value.** A name on the list keeps its value readable only when the value
is a number, a boolean, a string of at most 256 bytes of UTF-8, or a list of at most 16 such
values. Anything else under that name is sealed like any other attribute. The limits are in
`readable.json` so both sealers read the same numbers.

**Always sealed:** the status message, a log record's body, and every attribute not readable by
the rule above.

## 3. The bundle

The bundle is the plaintext that gets encrypted: one JSON document in UTF-8, holding the span or
the log record as it stood when it was sealed. It is written in OTLP's own JSON encoding, so an
opener reads it with the decoder it already has.

For a span:

```json
{
  "v": 1,
  "span": {
    "traceId": "5b8efff798038103d269b633813fc60c",
    "spanId": "eee19b7ec3c1b174",
    "parentSpanId": "eee19b7ec3c1b173",
    "name": "chat gpt-4",
    "kind": 3,
    "startTimeUnixNano": "1544712660000000000",
    "endTimeUnixNano": "1544712661000000000",
    "attributes": [
      { "key": "gen_ai.operation.name", "value": { "stringValue": "chat" } },
      { "key": "gen_ai.usage.input_tokens", "value": { "intValue": "42" } },
      { "key": "gen_ai.input.messages", "value": { "stringValue": "[{\"role\":\"user\", ...}]" } }
    ],
    "events": [
      {
        "timeUnixNano": "1544712660500000000",
        "name": "exception",
        "attributes": [
          { "key": "exception.type", "value": { "stringValue": "TimeoutError" } },
          { "key": "exception.message", "value": { "stringValue": "..." } }
        ]
      }
    ],
    "links": [],
    "status": { "code": 2, "message": "..." }
  }
}
```

For a log record the member is `logRecord` in place of `span`, with `timeUnixNano`,
`observedTimeUnixNano`, `severityNumber`, `severityText`, `eventName`, `body`, `attributes`,
`traceId` and `spanId`.

Rules:

- **Everything is in the bundle, readable or not.** `attributes` holds every attribute the span
  had, in its original order, including the ones that stay readable outside. That is what lets an
  opener put the span back exactly and say what was changed after sealing (§6).
- **Values keep their types**, written as OTLP writes them: `stringValue`, `boolValue`,
  `intValue` as a decimal string, `doubleValue`, `arrayValue`, `kvlistValue`, and `bytesValue`
  in base64. A double that is not finite is written as the string `"NaN"`, `"Infinity"` or
  `"-Infinity"`. A sealer must type a value exactly as its SDK's OTLP exporter would, so that the
  opened span equals what an unsealed export would have carried.
- **Ids are lowercase hex**, times are decimal strings of nanoseconds, and enums are numbers, all
  as in OTLP JSON.
- **A member with no value is left out**: no `parentSpanId` on a root span, no `message` when the
  status has none, no `traceId` or `spanId` on a log record with no trace context. The lists
  are always written, empty or not: `attributes`, and for a span `events` and `links`. So is a
  span's `status`, with its `code`.
- **A null is an empty value**: `{}` where OTLP has a value with nothing set, as in
  `{ "key": "k", "value": {} }`.
- **A value OTLP cannot carry is not in the bundle.** The SDK's exporter leaves such an
  attribute out of an unsealed export too.
- **An opener ignores members it does not know.** That is how a later sealer can add one without
  a new version.

## 4. Encryption

The bundle is encrypted once, to the public key, with HPKE ([RFC 9180](https://www.rfc-editor.org/rfc/rfc9180)):

| Parameter | Value |
|---|---|
| Mode | base (`0x00`) |
| KEM | DHKEM(X25519, HKDF-SHA256), `0x0020` |
| KDF | HKDF-SHA256, `0x0001` |
| AEAD | AES-256-GCM, `0x0002` |
| API | single-shot: one context per bundle, one message |
| `aad` | empty |
| `info` | the ASCII string below |

`info` binds the ciphertext to the thing it was sealed on:

```
sessionist.sealed/1 span <trace id> <span id>
sessionist.sealed/1 log <trace id> <span id>
```

with the ids in lowercase hex, 32 and 16 characters, one space between the parts and no line
ending. A log record with no trace context uses 32 and 16 zeros.

The output is the encapsulated key (`enc`, 32 bytes) followed by the ciphertext, which is the
bundle's length plus a 16 byte tag. A sealed value moved onto a span with other ids does not
open.

## 5. What a sealed span carries

After sealing, the span or log record carries these attributes:

| Attribute | Type | Value |
|---|---|---|
| `sessionist.sealed` | string | `enc` followed by the ciphertext, in base64 with padding |
| `sessionist.sealed.v` | int | `1` |
| `sessionist.sealed.key` | string | the key id |
| `sessionist.sealed.bytes` | int | the bundle's length in bytes before encryption |

and the sealer has made these changes:

- every sealed attribute is removed from the span, from each event and from each link;
- the status message is cleared, and a log record's body is removed;
- `gen_ai.conversation.id` is replaced as described next.

**The conversation id.** A conversation id often carries something that identifies a person, and
tools group runs by it. When the hashing secret is set and the value is a string, the attribute
keeps its name and its value becomes `h1:` followed by the lowercase hex of HMAC-SHA256, keyed
with the 32 secret bytes, over the UTF-8 bytes of the original value. Every tool downstream still
groups the conversation, and nobody without the secret can test a guessed id against the hash.
The original is in the bundle. With no hashing secret, or a value that is not a string, the
attribute is sealed like any other. A value already in the hashed form, `h1:` and 64 hex
characters, is left as it is, so a span that passes two sealers is hashed once.

**A span with nothing to seal is left as it is.** If no attribute is sealed or hashed and there
is no status message, the sealer changes nothing and adds nothing.

**When content cannot be sealed.** If there is no public key, or sealing one span fails, the
sealer removes everything it would have sealed and sends none of it. The span then carries one
attribute and no bundle:

| Attribute | Type | Value |
|---|---|---|
| `sessionist.sealed.removed` | string | `no_key` or `error` |

Removed content is gone. Nothing can open it later.

**A sealed span that is given more content.** A span carries one bundle. When content is put on
a span that already carries `sessionist.sealed`, for example by a span processor that runs after
the sealer, the sealer removes that content and adds `sessionist.sealed.removed` with the value
`error` beside the four attributes of the bundle. The bundle still opens to the span as it stood
when it was sealed. What was added afterwards is gone.

## 6. Opening

An opener holds one or more private keys, by key id. For a span or log record that carries
`sessionist.sealed`:

1. If `sessionist.sealed.v` is not a version the opener knows, or it holds no key with the id in
   `sessionist.sealed.key`, it leaves the span sealed and says which of the two it was.
2. It decodes `sessionist.sealed`, takes the first 32 bytes as `enc` and the rest as ciphertext,
   builds `info` from the ids of the span as it arrived, and opens with HPKE. If that fails, the
   span stays sealed. A failure means the value was cut short, was moved from another span, or
   was sealed to a different key.
3. It parses the bundle and checks that `v` is `1` and that the ids inside equal the ids outside.
4. It puts the span back: attributes from the bundle, in the bundle's order; the status message;
   each event's and each link's attributes; a log record's body. The four `sessionist.sealed`
   attributes are dropped. An attribute that arrived on the span and is not in the bundle was
   added after sealing; it is kept, after the bundle's attributes.
5. It compares what arrived with the bundle and reports each difference: name, kind, parent,
   times, status code, the value of a readable attribute, the number, names and times of events,
   the ids of links. A hashed conversation id is the one expected difference and is not reported.

Only step 2 can refuse. A span that was renamed, re-timed or given extra attributes by something
between the agent and the opener still opens, and the opener says what changed. How an opener
shows its reports is its own business.

## 7. What a reader of sealed telemetry can and cannot see

Visible without the key: the shape and timing of the run, span and event names, the readable
attributes of §2, resource attributes, the size of what was sealed, and which spans belong to
the same conversation when the conversation id is hashed.

Not visible: the content of any sealed attribute, the names of sealed attributes, status
messages, log bodies, and the original conversation id.

## 8. Limits

- **Size.** The sealed value is about a third larger than the bundle, and the bundle repeats the
  readable attributes.
- **Truncation.** A tool that shortens long attribute values cuts the sealed value, and a cut
  value does not open. An attribute length limit set in the agent's own SDK does the same at the
  source.
- **Span names and event names are readable.** The conventions ask for names of low cardinality.
  An instrumentation that writes content into a span name sends it readable.

## 9. Versions

`sessionist.sealed.v` and the bundle's `v` are both `1`. A change an older opener can ignore, such
as a new bundle member, keeps the version. Any other change is a new version, and an opener keeps
opening the versions before it.

`readable.json` has its own `revision`. Changing which attributes stay readable does not change
the format: an opener does not read the list, because the bundle holds every attribute.
