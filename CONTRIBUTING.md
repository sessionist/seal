# Contributing

The sealers are open source, with closed development. The source is public so you can audit the
code that handles your prompts before they leave your process, and so you can fork it under the
[MIT licence](LICENSE). Development happens in one place, by the maintainer.

## Code pull requests are not accepted

A pull request with code will be closed with thanks and without review. This is not a judgement
of the change. One author holds the copyright, there is no contributor agreement, and that is
what keeps the licence simple for everyone who uses the sealers.

## What helps

- **A bug report with the versions.** [Open an issue](https://github.com/sessionist/seal/issues/new/choose)
  and say which package and version, which version of the OpenTelemetry SDK, and which version
  of Python or Node.js. If the sealer refused to start, include its message: it names the check
  that failed.
- **A span that was sealed wrongly.** Reproduce it with the test keys in
  [`format/samples/test-keys.json`](format/samples/test-keys.json) and attach the span as an
  exporter received it. Issues are public, and a sealed span still shows its names, its timing
  and its readable attributes, so attach only what anyone may see. Never post a hashing secret
  that is in use.
- **An attribute that should be readable, or one that should be sealed.** The list is
  [`format/readable.json`](format/readable.json). Open an issue with the attribute's name, what
  writes it, and what its values look like. A name is added only after that look, because a
  value that has been sent readable stays readable wherever it was sent.
- **A version of the OpenTelemetry SDK a sealer does not work with.** Each package's README
  names the versions its release is tested with. Say which version you have and what the sealer
  reported.
- **Something you cannot post publicly.** The private route is on the
  [support page](https://sessionist.ai/support).
- **A question or an idea.** [Discussions](https://github.com/sessionist/sessionist/discussions),
  in the Sessionist repository.
- **A security problem.** Report it privately; [SECURITY.md](SECURITY.md) says how.

## When an instrumentation is the cause

A sealer sees spans and log records and adapts to no framework. If an instrumentation writes
content where the conventions put a name, such as a prompt in a span name, the sealer leaves it
readable, and the fix belongs in that instrumentation. We will say so in the issue, with the
span or attribute names, so you have something exact to file upstream.

## Conduct

There is no code of conduct document. GitHub's terms apply, and the maintainer removes anything
that is not about making the sealers better.
