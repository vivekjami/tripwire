// Package detect is the Tier-1 (structural) detector and the streaming
// hold-back engine (IMPLEMENTATION_PLAN WP2.1/2.2, ARCHITECTURE §5.4 and §6.3).
//
// # The specification
//
// Detection is a pure function of the decoded text. Everything below is the
// contract; the independent reference scanner in the tests re-implements it
// naively, and the streaming scanner must agree with it for EVERY partition of
// the input into chunks (the chunk-invariance property).
//
// Tokens (normalization, "N"). The text is read rune by rune (an invalid UTF-8
// byte is one Other token). Each rune becomes a token carrying its byte span:
//
//   - Skip: U+200B U+200C U+200D U+2060 U+FEFF U+00AD. Transparent: invisible to
//     every rule below, but included in a span that contains them. More than 8
//     consecutive Skip tokens act as one hard break (an Other token).
//   - Digit(v): ASCII 0-9, fullwidth U+FF10-FF19, Arabic-Indic U+0660-0669,
//     Extended Arabic-Indic U+06F0-06F9, Devanagari U+0966-096F (value v).
//   - Sep: ' ' '-' '.' '/' and U+00A0 (as ' '), U+2010 U+2011 (as '-').
//   - Letter: ASCII A-Z a-z. Other: everything else (ASCII punctuation keeps its
//     byte for literal matching).
//
// Numeric runs. A group is a maximal sequence of Digit tokens (Skips allowed
// between). A run is groups separated by exactly one Sep token (Skips allowed
// around it). Two Seps in a row, or any other token, end the run.
//
// Numeric windows. Within a run, scan left to right keeping a start group i.
// For the start group, every class proposes its longest valid window made of
// whole groups; the best proposal wins by (confidence, digits, class order);
// the window is consumed and scanning resumes at the next group; if nothing is
// proposed, i advances by one group. Overlap closure: for every group s from i to the
// current end (in order), every valid proposal from s, not only the winner, that ends
// past the current end moves the end to it. The reported span is the union [i..end]; it
// carries the better (confidence, digits, class order) class among the winner at i and
// the later winners that extended it; scanning then resumes after the union. (Two adjacent numbers whose digits also form a valid PAN
// would otherwise leave the tail of one of them in clear: found by the strict eval.) Classes: PCI.PAN, GOV.IN_AADHAAR,
// GOV.US_SSN, FIN.US_ROUTING, PCI.CVV, PCI.EXPIRY (see numeric.go for the
// exact shapes and confidences). A decision for start group i is FINAL when the
// run has ended or the digits from i onward already exceed 19, and (closure) the same
// holds for every group s inside the window.
//
// Prefix secrets, IBAN and PEM private keys are matched left to right at token
// boundaries (see tables.go); the first family that matches at a position wins.
// A boundary is any position not preceded by an alphanumeric token, AND the
// position right after a reported span: values written back to back (two keys, a
// key glued to a card number) are all found. A property test found that the
// second one used to pass in clear.
//
// Keyword context. The keyword window is the 64 original bytes before a candidate. A
// keyword that is part of a redaction label ("[REDACTED:PCI.CVV]") does not count.
//
// # Streaming
//
// Scan(pending, final) returns the detections that are FINAL and SafeUpTo: the
// offset before which no candidate is still live. Streaming scanners emit
// pending[:SafeUpTo] (with detections applied), keep the rest, and call Scan
// again when more text arrives. Because Scan is deterministic and restartable
// at SafeUpTo, the concatenated output and the detection set do not depend on
// how the input was chunked. That claim is tested exhaustively, not assumed.
package detect
