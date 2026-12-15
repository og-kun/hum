# Contributing to Hum

Thanks for helping every machine learn to converse. Hum is created by
Zachary Scott Nelson (O.G. Interwebs) as part of ANTE, and it is MIT
licensed. Contributions of code, spec text, conformance vectors,
examples, and documentation are all welcome.

## Ground rules

These are not style preferences; they are the constitutional spine
(SPEC-v0.2.md section 1). A change that breaks one will not be merged,
however useful it looks:

1. **Manifests are data, never code.** Nothing parsed from a manifest,
   an envelope, or a peer may execute. Only explicitly registered,
   allowlisted callables run.
2. **Writes require owner approval.** No new path may mutate state
   without passing the approval layer.
3. **Every call is audited.** New execution paths record to the ledger.
4. **Fail closed.** Unknown tools, arguments, envelope versions, and
   signatures are refused with structured error codes — never guessed.
5. **Defensive only.** The sentinel quarantines inside the owner's own
   harness. No intercepting, hijacking, or masking third-party
   traffic, and no offensive tooling.
6. **No secrets in source.** No keys, tokens, passwords, or personal
   data in code, tests, manifests, examples, or docs. Use obviously
   fake values (`machine-a`, `machine-b`, `example-secret`) in
   examples.
7. **Proposal before live change.** Spec-affecting changes are
   proposed and discussed before they land; behavior changes update
   the spec, the changelog, and the conformance vectors together.

## Development setup

Hum is a single Python module with no runtime dependencies beyond the
standard library. You need Python >= 3.9. Node is only needed if you
exercise the JavaScript adapter.

```sh
git clone <your-fork-url>
cd hum
python3 -m unittest
python3 examples/demo.py
python3 -m hum version
```

There is nothing to build and nothing to install for development. If
you want the `hum` command on your path, `pip install -e .` works,
but it is optional.

## Making a change

1. **Open an issue first** for anything beyond a typo or an obvious
   bug fix: what you want to change, why, and which spec section it
   touches. For security issues, follow SECURITY.md instead of filing
   a public issue.
2. **Keep the change small and single-purpose.** One concern per pull
   request. The reference implementation is one readable module on
   purpose; prefer extending it over adding files or dependencies.
   New runtime dependencies need a strong justification — the standard
   library is the default answer.
3. **Write or update tests.** Every behavior change needs a test in
   `test_hum.py` that fails before and passes after. Protocol-visible
   behavior (envelopes, error codes, validation, signing, the SSRF
   guard) also needs a case in `conformance/vectors.json`, which the
   test suite runs.
4. **Update the docs in the same change.** SPEC-v0.2.md for normative
   behavior, README.md for user-facing surface, CHANGELOG.md under
   "Unreleased" for anything a user would notice. If the spec and the
   code disagree, that is a bug in one of them — say which.
5. **Run the full suite** before submitting:

   ```sh
   python3 -m unittest
   ```

## Code style

Match the existing module:

- Plain, readable Python; standard library only; type hints where
  they clarify.
- Comments explain *why* — the design intent, the invariant, the
  safety property — not what the next line obviously does. The loop
  headers in `hum.py` are the model.
- Errors are `HumError` with a stable structured `code`
  (SPEC-v0.2.md section 6.2). New refusal paths get a code, a spec
  table row, and a test.
- No silent coercion, no swallowed exceptions on execution paths:
  ledger the failure, then raise.
- Examples use `machine-a` / `machine-b` and loopback addresses.
  Never commit machine-specific names, personal paths, or anything
  from your own network.

## Spec and conformance changes

The spec is the contract; the implementation follows it. If you
propose a protocol change:

- State the compatibility story: what old envelopes, manifests, or
  callers break, and how a receiver should treat them. Envelope
  versions are accepted on receive for at least one minor release
  after supersession (v0.2 receivers still accept `0.1`).
- Add conformance vectors for both the new behavior and the refusal
  cases. A vector that only tests the happy path is half a vector.
- Error codes, once shipped, do not change spelling within a major
  version.

## Pull requests

- Describe what changed, why, and how you verified it (test command
  and result). Link the issue if there is one.
- Keep the diff reviewable. Reformatting unrelated code makes review
  harder and history noisier; don't.
- By submitting, you agree your contribution is licensed under the
  MIT license, same as the project.

## Questions

Open an issue with the `question` label, or start from the spec:
SPEC-v0.2.md sections 1-6 cover the model, sections 11-14 the wire
protocol and CLI. If the docs don't answer it, that's a docs bug —
say so, and we'll fix the docs along with answering.
