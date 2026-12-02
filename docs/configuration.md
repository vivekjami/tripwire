# Configuration guide: Phase 3 and 4 features

Everything here is **off unless configured**. The generated reference is `docs/config.schema.json`; this page says what
each block does and what it costs. All blocks live under `inspect:` (detection and policy) or `lineage:`.

```yaml
inspect:
  stages:                        # chained after the strict tier (AMD-040)
    labels: true                 # classification markings ("INTERNAL USE ONLY"); labels_file replaces the table
    dictionaries:                # tenant term lists (class CUSTOM.DICT); a tenant's list adds to the all-tenant one
      - {name: code-names, tenant: acme, file: /etc/tripwire/acme-terms.txt, fold: true, word_bound: true}
    formats_file: /etc/tripwire/vendor-formats.txt   # CLASS prefix charset min max [conf]  (data, no code change)
    t3:
      enabled: true              # e-mail, phone, URL credentials, keyword secrets + entropy, AWS secret, Indian PAN
      strict_tail_hold: true     # hold the trailing e-mail-shaped word: no prefix leak, about 7 bytes more held
      decode: true               # values behind base64 / percent-encoding (an open token is held until it ends)
      disable: []                # email, phone, url_cred, generic_secret, in_pan
    pii: {names: true, addresses: true, gazetteer_file: ""}     # context-cue rules; the gazetteer is yours
  stage3:                        # the classifier sidecar for the uncertain band (request path)
    enabled: true
    socket: /run/tripwire/twclf.sock
    thresholds_file: /etc/tripwire/thresholds.json   # from tools/calibrate.py; classes not listed keep Phase 2 behaviour
    budget: 6ms
  vault:                         # tokenize action; without it tokenize redacts
    enabled: true
    master_key_file: /etc/tripwire/vault.key         # 32+ random bytes
  approvals:                     # require_approval (retry_with_grant); without it the rule denies
    enabled: true
    approvers: [{name: alice, token_sha256: "<sha256 of her bearer token>"}]
    webhook: https://hooks.internal.example/tripwire
  injection:                     # L0 hidden text, L1 signatures, L2 classifier, L3 exfiltration URLs
    enabled: true
    allowed_hosts: ["*.corp.example", "docs.internal"]
lineage:
  sink: clickhouse
  wal_dir: /var/lib/tripwire/wal  # spill + audit log; audit-critical events durable before the call returns
  tagging:                       # fingerprint values at sources, record flows at sinks
    enabled: true
    master_key_file: /etc/tripwire/lineage.key
    keyring_file: /var/lib/tripwire/keyring.json     # per-tenant key epochs; retiring one erases its tags' meaning
    linkability: tenant          # or session
```

Policy additions (see `docs/ARCHITECTURE.md` section 7): actions `tokenize` (with `detokenize_for: [tool globs]`) and
`require_approval`; rule matches `session: {injection_flag: true, has_tag_class: [PCI.*], min_distinct_destinations: 3}`;
and a `tests:` section of golden decisions that must hold or the policy is rejected at load.

A session is identified by `X-Tripwire-Session`, else `Mcp-Session-Id`, else (for chat requests) the longest known prefix of the
conversation, else the agent.

Operating:

```
twctl approvals list|approve <id>|deny <id>
twctl lineage forward|backward -tenant T -tool NAME [-depth 3] [-explain]
twctl lineage session -tenant T -session ID     twctl lineage exfil -tenant T     twctl lineage injection -tenant T
twctl lineage forget -tenant T -epoch N -keyring FILE -master-key-file FILE
tweval detect -split dev [-stream-leaks]        tweval gate        tweval injection -split dev [-l2 models/inject.json]
twfail                                          # run the failure catalogue and write FAILURES.md
```
