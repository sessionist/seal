# Instructions for coding agents

This repository holds the Sessionist sealers and the format they write. A sealer is a span
processor and a log record processor for the OpenTelemetry SDK. It runs inside an agent's
process and encrypts the content of spans and log records to a public key before any exporter
sees them. The Sessionist tool, in its own repository, holds the private key and opens what a
sealer seals.

## Layout

```
format/    # the format: README.md is the specification, readable.json is the list of what stays readable
js/        # the JavaScript sealer, npm @sessionist/seal
python/    # the Python sealer, PyPI sessionist
scripts/   # release tooling, in the working repository only: snapshot.mjs builds the public tree,
           # release.md holds the maintainer's release steps
```

A directory exists once its first code does.

## Running the tests

```
npm test --prefix js            # and: npm run typecheck --prefix js
python/.venv/bin/python -m pytest python
```

The Python environment is made once with `uv venv python/.venv` and
`uv pip install --python python/.venv/bin/python -e "python[test]"`. Before a release the Python
tests also run on the lowest supported versions: Python 3.10, `opentelemetry-sdk` 1.40.0 and
`cryptography` 47.0.0.

The JavaScript tests run every sealing test on three generations of the OpenTelemetry SDK, which
are installed side by side under aliases (`js/package.json`). Install with
`npm install --prefix js --legacy-peer-deps`, since the generations ask for different versions
of `@opentelemetry/api`.

`format/samples/` holds sealed files written by each sealer from the same input. Each language's
test opener opens the other language's files, and a test in each suite checks that the two
languages produced the same bundle. `python/tools/make_samples.py` and, after
`npm run build --prefix js`, `js/tools/make-samples.mjs` rewrite them; run them only when the
format or the sample content changes, since every run changes every file, and change the input
in both tools together.

After a change to `format/readable.json`, copy it to `python/src/sessionist/seal/readable.json`
and run `node js/tools/sync-readable.mjs`.

`.github/workflows/ci.yml` runs both suites on Linux on every push to `main`: JavaScript on Node
20.19, 22, 24 and 26, and Python on 3.10 with the lowest supported versions and on 3.14 with the
newest. In the private working repository, where each job is billed, JavaScript runs on 20.19
and 26 only. It verifies and never publishes, and it does not run on pull requests. When a
lowest supported version changes, change it in the package's manifest, its README and the
workflow together.

## Rules that outrank everything else

1. **Nothing leaves unsealed.** Content that cannot be sealed is removed and not sent. There is
   no setting, fallback or error path that exports content in the clear.
2. **A sealer never breaks the agent it runs in.** A failure while sealing one span removes that
   span's content and the agent carries on. The one exception is the self-test at startup: if
   content would stay readable, the sealer refuses to start and says why.
3. **A sealer makes no network request.** It reads its key from the environment. It fetches
   nothing and reports nothing.

## The format is a public contract

- `format/README.md` defines version 1. Both languages implement the same document.
- A change an older opener can ignore keeps the version. Any other change is a new version, and
  is made in both languages in the same commit, with the sample files regenerated.
- `format/readable.json` is the one source for what stays readable. Everything not on it is
  sealed. Adding a name to it is the maintainer's decision, never a quiet edit. Each package
  carries a copy of the file, and a test in each package fails when its copy differs.
- When the conventions are re-pinned, every attribute of the new version gets a decision in
  `readable.json` before anything else changes.

## Working rules

- Tests run with no network, no model and no key from outside the repository. Test keys are
  fixed and checked in under `format/`.
- Each language has a test-only opener, so this repository proves a round trip without the tool.
  Neither package ships code that decrypts.
- JavaScript has no dependencies beyond the OpenTelemetry packages the host application already
  has. Python depends on `cryptography` and the OpenTelemetry SDK, and nothing else.
- Nothing here recognises or special-cases a framework. A sealer sees spans and log records.
- Every source file starts with the MIT header: `SPDX-License-Identifier: MIT` and
  `Copyright (c) 2026 Sessionist`.
- The Python sealer uses private names of the OpenTelemetry SDK where the public interface
  refuses a change after a span has ended. Each such use is listed in one place in the package,
  covered by the startup self-test, and the package states the SDK versions it was tested with.

## Releases are cut by hand

Development happens in a private working repository. The public repository, `sessionist/seal`,
receives the tree of each release as one commit on top of the release before it, tagged
`python-v<version>` or `js-v<version>`, so its history is the list of releases. The tree is
built by `scripts/snapshot.mjs` from the tagged commit: tracked files only, without the paths
marked `export-ignore` in `.gitattributes`, and scanned against a denylist before anything is
pushed. The public branch is never force-pushed.

The maintainer pushes, tags, publishes to npm, uploads to PyPI and runs
`scripts/snapshot.mjs --push`. An agent never does any of those. It may prepare a changelog,
build a package and run `node scripts/snapshot.mjs --dry-run`, and then it stops and says what
the maintainer runs next.

Commit only when asked. Every tracked file outside the `export-ignore` paths reaches the public
at the next release, this one included, so it is public writing: it says what is true now.
Commit messages stay in the working repository. Write them the same way all the same: what the
change does, in the present tense.

Development is closed: no pull request workflows, bots or contributor scaffolding beyond the
issue form and `CONTRIBUTING.md`, which exist to say so. `README.md`, `SECURITY.md` and
`CONTRIBUTING.md` are public writing like everything else here: they say what is true now, and
history goes in each package's changelog.
