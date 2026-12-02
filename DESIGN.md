# Tripwire: design

A distilled design. The full architecture is `docs/ARCHITECTURE.md`; deviations from it are numbered in
`docs/adr/AMENDMENTS.md` (AMD-001 to AMD-048).

## Goal

Sit between an agent and everything it talks to (model providers over an OpenAI-compatible API, MCP servers) and, on
the wire, with streaming, **find sensitive values and instructions that should not be there, and apply policy**: redact,
tokenize, ask a human, block. Record where each sensitive value came from and where it went, without ever storing the
value. Add latency measured in microseconds to milliseconds, never seconds.

The hard part is streaming. A model that writes a card number one digit per event has already sent the first fifteen
digits by the time the sixteenth shows that it was a card. The gateway holds back exactly the bytes that could still be
part of a value, and no others, and the output must not depend on how the text was cut into events.

## Non-goals

Not a content-safety or toxicity filter. Not a general DLP for files, e-mail or databases. Not a replacement for
authorization in the tools themselves: a gateway can withhold what an agent sends; it cannot make a tool safe. Not a
guarantee against a determined adversary who controls the model's output encoding (see "What it misses"). No
model-hosting: the classifier sidecar is small by design.

## The path of a byte

```
client --> authn --> scope --> [request: decode, scan, policy, rewrite] --> upstream
                                                                              |
client <-- [response: parse SSE --> JSON --> decoded text --> detectors --> policy --> re-encode] <--
                                  hold-back engine: T1 strict stream  -->  T2/T3 chained stages
```

* **T1, the strict tier**: card numbers (Luhn), IBAN, national ids, prefix secrets (cloud keys, tokens, JWT), private-key
  blocks. One scanner whose hold-back is the minimum that keeps the output independent of fragmentation. Its
  specification is a pure function (`internal/detect/doc.go`), proven against an independent reference implementation,
  exhaustive split tests, property tests and fuzzing.
* **T2**: the session's known values and the tenant's dictionary, by a resumable Aho-Corasick automaton. Hold only while
  inside a possible term.
* **T3**: best effort: e-mail, phone, URL credentials, keyword secrets with an entropy test, names and addresses from
  context, encoded values. Anchor-triggered redaction of what remains, and a *recorded leak* for what already left.
* **Stage 3**: a small classifier for the uncertain band, under a time budget, with a circuit breaker; if it cannot
  answer, each class's `on_uncertain` applies.

## Failure model

A failure may reduce the quality of inspection or the richness of lineage; it may never silently reduce the
**enforcement** of a severe class. Fail closed: a detector panic ends the request or stream; a down vault means redact;
a down approvals store means deny; a policy that fails to load keeps the last good one; an audit record that cannot be
made durable is flagged and the action still happens. Fail soft: the lineage pipeline (it never blocks the data path:
it spills to a log and counts what it drops), the classifier (skipped under budget).
`FAILURES.md` lists every failure the design names, what was injected and what was observed.

## Alternatives rejected (and why)

| Alternative | Why not |
|---|---|
| Regular expressions over the stream | cannot be made independent of fragmentation without hold-back logic that is the scanner anyway; worst cases are superlinear |
| Buffer the whole response, scan, then forward | defeats streaming; time to first token becomes time to last |
| A proxy that only inspects requests | the leaks that matter in agent systems are in what tools and models send back and forth |
| A sidecar per agent | N copies of policy and state; no cross-agent session view |
| OPA/Rego or Cedar for policy | per-span evaluation in the streaming path needs tens of nanoseconds; an indexed decision table does that, a general engine does not |
| Format-preserving encryption for tokens | the ciphertext can pass the same validator (a "valid" card) and be re-detected; no per-session revocation |
| A stateless token vault (HMAC only) | irreversible: a tool could never receive the real value |
| Embedding the ML runtime in the gateway | cgo, a large dependency, and model latency in the data path; a separate process with a deadline and a breaker contains all three |
| Storing hashes of values for lineage | a plain hash of a card number is a lookup table; keyed fingerprints with erasable epochs are not |
| A double-array automaton for large dictionaries | a sparse failure-link form is simpler to build in bounded memory and was fast enough; a dense table is used below 10 K states |

## What it misses (stated up front)

Values the model transforms rather than copies (a paraphrase, a translation into words, a spelled-out number); values
hidden behind encodings other than the supported base64 and percent-encoding (and, behind a binary signature, anything);
spaced-out digits and HTML entities; instructions that no signature or classifier recognises; an attacker who learns the
classifier's decision boundary. The evaluation reports each of these as a known gap with its measured recall, so
nobody has to guess.

## Scope of the evidence in this repository

See `docs/TESTING.md`: the code and the tests that run anywhere are public; rig measurements, real-server runs and
non-synthetic data are internal. Every number here was measured on a development laptop and is shape-only.
