# S3-SECRET (model card)

**State.** The default is a heuristic, not a trained model: entropy of the token, its length and the mix of
character classes, squashed through a logistic function (`sidecar.SecretHeuristic`). It reports itself as
`experimental` on startup. `tools/train_linear.py` can train a hashed n-gram replacement from labelled
(token, context) examples; none is shipped, because the labelled data that would make it better than the
heuristic (real code and configuration, with true and false secrets) is exactly the data that cannot be
committed to a public repository.

**Blind spots.** High-entropy benign tokens (hashes, UUIDs, base64 assets) score high; short secrets score
low. It never sees the surrounding words, so a password written as a common word scores low whatever the
keyword before it says (that case is decided by the keyword rule, not by this model).
