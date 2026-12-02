# Redacting a card number that arrives one digit per SSE event

*Hold-back tiers, state machines, and the cost of being strict.*

A language model streams its answer as server-sent events, often a few characters at a time, sometimes one. If it writes
a card number, the gateway in front of it sees `4`, then `1`, then `1`, and so on. By the time the sixteenth digit arrives
and the Luhn check can say "this is a card", the first fifteen digits are already on their way to the client. Either the
gateway holds them, or it leaks them. This is the whole difficulty of inline data protection for streaming, and it is
easy to get subtly wrong. This post is about one decision in Tripwire: **how much to hold, and why that amount.**

All numbers below were measured on a virtualised development laptop. They show how the mechanism behaves, not how it
would perform on a tuned machine.

## The requirement: the output must not depend on the cut

The property I wanted is simple to state. Take any text. Cut it into fragments anywhere (inside an event, inside a
UTF-8 character, inside a JSON escape). The text the client sees and the list of detections must be **identical** to what
you get from the unsplit text. If that holds, a model cannot defeat the filter by how it happens to tokenize, and I can test
the filter without a model.

This sounds like a testing detail. It is the specification. Every design choice below follows from it.

## Why not the obvious things

*Hold nothing, scan what you have.* Fast, and wrong: the digits leave before they are recognized. A prefix of a number is
not sensitive, but 15 of 16 digits plus a Luhn-valid completion is, and an attacker (or an unlucky model) only needs to
control the last digit.

*Hold everything until the end.* Correct, and it turns time-to-first-token into time-to-last-token. Nobody ships that.

*Hold a fixed number of bytes.* This is the compromise people reach for, and it fails both ways: it holds too much (adding
latency to prose) and too little (an IBAN can be 34 characters, a private key tens of kilobytes).

*A regular expression with lookahead.* Any regex engine you can stream through ends up holding "everything that could still
match", which is the right idea, expressed in a form you cannot reason about or bound.

## The idea: hold exactly what could still become a value

Define the scanner as a pure function of the whole text. For each position, ask: is there a value that starts here, and if
there is not yet enough text to say, *could* there be one? A position that could still start a value is **undecided**, and the
scanner reports how many leading bytes it can already release (everything before the first undecided position).
The hold-back engine keeps the rest and presents it again, extended, on the next call.

That last sentence is the design. The scanner carries almost no state between calls: only the few bytes of context to the
left (for keyword rules like "cvv") and two flags about the previous token. Everything about a half-received number is
**recomputed from the bytes that are still held**. That is why the split-invariance property is checkable: the function has
no memory that could disagree with the bytes.

For prose the held amount is zero: no word looks like the start of a number. For a digit run it is the run itself while it
can still extend a valid window. For a prefix secret (`AKIA...`, `ghp_...`) it is the part of the literal received so far.
A private key is held through its header and then swallowed whole until the footer.

## What strict costs

Holding exactly the live candidate means a card number split one digit per event is held until the last digit decides
it. I had a hypothesis that this costs at most one inter-event gap. **It does not**: measured with a 5 ms gap between
events, the median hold for a card number was 20 ms (p99 36 ms), because a number is four groups and the candidate lives
until the fourth group is known to be complete or not. Prose was held 0 ms at every percentile. The per-event cost of the
inspector itself, for text that is not held, was under 80 microseconds at p99 on this host. The honest summary of the
trade is: **zero cost for text that is not a candidate, a bounded and visible cost for text that is**.

## The timer, and the mistake it exposed

A stalled upstream makes holding dangerous in the other direction: held bytes never get released, and a stuck stream pins
memory. So there is a max-hold timer. My first version "resolved held bytes as they stand" when it fired. An evaluation that
injects stalls in the middle of values found that this **leaked 11 % of secrets cut by a stall and every number cut
mid-run**: releasing the first half of a number lets the second half through as ordinary text. The fix (AMD-033) is that
the timer never releases a live strict candidate: a prefix secret whose literal is complete is redacted as a match over what
was received and its tail is swallowed as it arrives; a partly matched literal or a live digit run stays held, at most a few
dozen bytes. An upstream that pauses mid-number cannot defeat redaction.

## How it is tested (this is the part that earned the design)

* A **reference implementation** written separately from the same specification, and compared on every golden case.
* An **exhaustive split harness**: every 2-way cut of every golden string at every byte (including inside multi-byte
  characters), every 3-way cut, and random cuts, 10^5 per seed. The numbers for the Phase 2 code: 275 goldens, 10,798 two-way
  cuts, 191,875 three-way cuts.
* **Property tests** with shrinking (`rapid`): chunk invariance, convergence (redacting redacted text settles within three
  passes), monotonicity. These found real bugs the other suites passed: two keys written back to back where the second went
  out in clear, and a redaction label that acted as a keyword and made later numbers disappear on every resend.
* **Fuzzing** the scanner, the JSON, SSE and MCP parsers, and the timer.
* **Ground-truth streams**: a mock model injects known fake values with known positions into a hundred thousand streams, chunked
  one character at a time, at random, adversarially and at boundaries; a stream passes only if no injected value appears in the
  client's text and no benign byte changed.

For the later, best-effort tiers the same method found its own bugs: a fuzzer showed that a keyword followed by more than a
context window of blanks was recognised in a whole text but not in fragments. The fix is to bound the rule so it fits the
context window, which is exactly the kind of thing a stateless scanner makes visible.

## What strict does not buy

Strictness applies to values whose shape is checkable: checksums, fixed prefixes, structure. A name, an address, or a value
the model has paraphrased has no shape to hold on to; for those the gateway redacts what follows an anchor and **records a
leak** for what already left (we measured 97 % of e-mail addresses leaking their local part under random 1-8 byte
fragments, and 0 % with an optional extra hold of the trailing word). A gateway that claims to catch everything is lying;
this one reports which tier caught what, and which classes can leak.

## Alternatives I would reconsider

If the provider offered a "sensitive-token" side channel in the stream, none of this would be needed. If output were
guaranteed to arrive in whole words, a fixed small hold would be tempting. Neither is true today, and the first
requirement (output independent of the cut) rules out every approach that depends on how the text happens to arrive.

---
*Code: `internal/detect` (the scanner, `doc.go` is the specification), `internal/detect/stage*.go` (later tiers), the
tests named above. Evidence and open items: `docs/phases/P2.md`, `docs/phases/P3.md`, `FAILURES.md`.*
