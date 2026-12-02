# Stage-3 models

Three small classifiers serve the uncertain band (`twclf`, `inspect.stage3`). All are optional: the gateway
works without them and falls back to each class's `on_uncertain`.

| Model | State | Where |
|---|---|---|
| S3-SECRET | built-in heuristic (entropy, length, character mix), marked `experimental`; a trained linear model can replace it (`tools/train_linear.py`) | `internal/sidecar/model.go` |
| S3-NER | **not built**: see [S3-NER/MODEL_CARD.md](S3-NER/MODEL_CARD.md) | |
| S3-INJECT | trained hashed n-gram linear model, `models/inject.json`, dev data only | [S3-INJECT/MODEL_CARD.md](S3-INJECT/MODEL_CARD.md) |

**Format.** `models/*.json` is a hashed byte n-gram logistic model, read by `sidecar.LoadLinear` and written by
`tools/train_linear.py` (standard library only, deterministic). An ONNX/INT8 path (a distilled transformer or a
char-CNN exported with `torch.onnx` and quantised with ONNX Runtime) is the intended upgrade for NER and the
secret classifier; it needs a Python environment with PyTorch and the ONNX Runtime library, neither of which
is a dependency of this repository, so no ONNX artefact is shipped and the gateway has no cgo dependency.

**Latency gate.** Stage-3 call p99 at most 3 ms for 8 spans of 64 tokens over the Unix socket
(`TestStage3LatencyGate`). The linear models measure well inside it on a laptop; the gate is judged on the rig.
