# Sample sealed files

Each file holds one span or log record as an exporter received it after sealing, and the bundle
an opener must get back from it. The files are written by the sealers in this repository, one
directory per language, and are what an opener is tested against: each language's test opener
opens the other language's files, and the Sessionist tool's tests open all of them.

```json
{
  "format": 1,
  "written_by": { "language": "python", "package": "sessionist 0.1.0a1", "sdk": "opentelemetry-sdk 1.46.2" },
  "kind": "span",
  "sealed": { },
  "bundle": { }
}
```

- `kind` is `span` or `log`. It is the word that goes into `info` (format section 4).
- `sealed` is the span or log record in OTLP's JSON encoding, as it left the sealer.
- `bundle` is the document an opener must get by opening `sealed` with the test private key. It
  is `null` in a sample of removed content, which carries no bundle.

## The test keys

[`test-keys.json`](test-keys.json) holds the key pair and the hashing secret every sample was
sealed with, in the text forms of format section 1. They are public. Never seal anything real to
them.

## Regenerating

A sealer makes a new ephemeral key every time it seals, so regenerating changes every file. The
samples are regenerated only when the format or the sample content changes:

```
python python/tools/make_samples.py

npm run build --prefix js
node js/tools/make-samples.mjs
```

Both tools write from the same input, so a change to the sample content is made in both.
