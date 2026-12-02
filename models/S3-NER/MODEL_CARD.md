# S3-NER (not built)

The plan asks for a small token-classification model for PERSON, ADDRESS and ORG. **It is not built.** What
exists instead: context-cue rules for names after a title and for street addresses (`detect.PIIScan`), an
optional operator-supplied gazetteer, and `on_uncertain` handling. Reasons: a useful NER model needs training
data with real names in real contexts (licensing and privacy make that unsuitable for a public repository),
and an exported transformer needs the ONNX Runtime library, which the gateway deliberately does not link.
PII.ORG has no detector at all. The evaluation set reports PII.NAME and PII.ADDRESS recall for the rules only,
and it is synthetic: names are drawn from a short list, so those numbers are an upper bound.
