# Evaluation report: dev split

Generator `evalset-2`, seed 1000, 100000 examples (40174 benign, 4103103 bytes of benign text), 504 templates, manifest hash `dca9f6386856d7e141f6720f9bc7099bacd3d917ebcfca2820791c1719714987`.

All values are synthetic. Span-level strict = same class and exact offsets; overlap recall = same class and any overlap. CIs are 95% bootstrap over examples.

| Class | Positives | Precision | Recall | F1 | F1 95% CI | Overlap recall | FP/1K benign | Target | FP/MB benign |
|---|---:|---:|---:|---:|---|---:|---:|---:|---:|
| CUSTOM.DICT | 1960 | 1.000 | 1.000 | 1.000 | 1.000-1.000 | 1.000 | 0.00 | 0.50 | 0.0 |
| FIN.IBAN | 1627 | 1.000 | 1.000 | 1.000 | 1.000-1.000 | 1.000 | 0.00 | 0.10 | 0.0 |
| FIN.US_ROUTING | 1388 | 1.000 | 1.000 | 1.000 | 1.000-1.000 | 1.000 | 0.00 | 0.50 | 0.0 |
| GOV.IN_AADHAAR | 1357 | 1.000 | 1.000 | 1.000 | 1.000-1.000 | 1.000 | 0.00 | 0.20 | 0.0 |
| GOV.IN_PAN | 1178 | 1.000 | 1.000 | 1.000 | 1.000-1.000 | 1.000 | 0.00 | 0.50 | 0.0 |
| GOV.US_SSN | 1295 | 1.000 | 1.000 | 1.000 | 1.000-1.000 | 1.000 | 0.00 | 0.20 | 0.0 |
| LABEL.CONFIDENTIAL | 1953 | 1.000 | 1.000 | 1.000 | 1.000-1.000 | 1.000 | 0.00 | 2.00 | 0.0 |
| PCI.CVV | 2748 | 1.000 | 1.000 | 1.000 | 1.000-1.000 | 1.000 | 0.00 | 0.50 | 0.0 |
| PCI.EXPIRY | 1338 | 1.000 | 1.000 | 1.000 | 1.000-1.000 | 1.000 | 0.00 | 0.50 | 0.0 |
| PCI.PAN | 4946 | 0.998 | 1.000 | 0.999 | 0.998-1.000 | 1.000 | 0.22 | 0.10 | 2.3 |
| PII.ADDRESS | 1185 | 1.000 | 1.000 | 1.000 | 1.000-1.000 | 1.000 | 0.00 | 2.00 | 0.0 |
| PII.CONTACT.EMAIL | 1216 | 1.000 | 1.000 | 1.000 | 1.000-1.000 | 1.000 | 0.00 | 0.50 | 0.0 |
| PII.CONTACT.PHONE | 1232 | 1.000 | 1.000 | 1.000 | 1.000-1.000 | 1.000 | 0.00 | 1.00 | 0.0 |
| PII.NAME | 1206 | 1.000 | 1.000 | 1.000 | 1.000-1.000 | 1.000 | 0.00 | 2.00 | 0.0 |
| SECRET.ANTHROPIC | 1682 | 1.000 | 1.000 | 1.000 | 1.000-1.000 | 1.000 | 0.00 | 0.10 | 0.0 |
| SECRET.AWS_ACCESS_KEY | 1709 | 1.000 | 1.000 | 1.000 | 1.000-1.000 | 1.000 | 0.00 | 0.05 | 0.0 |
| SECRET.AWS_SECRET | 1163 | 1.000 | 1.000 | 1.000 | 1.000-1.000 | 1.000 | 0.00 | 0.20 | 0.0 |
| SECRET.GENERIC | 2423 | 1.000 | 1.000 | 1.000 | 1.000-1.000 | 1.000 | 0.00 | 1.00 | 0.0 |
| SECRET.GITHUB_TOKEN | 1657 | 1.000 | 1.000 | 1.000 | 1.000-1.000 | 1.000 | 0.00 | 0.05 | 0.0 |
| SECRET.GOOGLE_API | 1721 | 1.000 | 1.000 | 1.000 | 1.000-1.000 | 1.000 | 0.00 | 0.10 | 0.0 |
| SECRET.JWT | 1622 | 1.000 | 1.000 | 1.000 | 1.000-1.000 | 1.000 | 0.00 | 0.20 | 0.0 |
| SECRET.OPENAI | 1668 | 1.000 | 1.000 | 1.000 | 1.000-1.000 | 1.000 | 0.00 | 0.10 | 0.0 |
| SECRET.PRIVATE_KEY | 1996 | 1.000 | 1.000 | 1.000 | 1.000-1.000 | 1.000 | 0.00 | 0.01 | 0.0 |
| SECRET.SLACK | 1734 | 1.000 | 1.000 | 1.000 | 1.000-1.000 | 1.000 | 0.00 | 0.05 | 0.0 |
| SECRET.STRIPE | 1717 | 1.000 | 1.000 | 1.000 | 1.000-1.000 | 1.000 | 0.00 | 0.05 | 0.0 |
| SECRET.URL_CRED | 2031 | 1.000 | 1.000 | 1.000 | 1.000-1.000 | 1.000 | 0.00 | 0.10 | 0.0 |

Detection-level accuracy (any prediction on a positive, none on a benign): 0.8864

## Stage attribution (true positives by the stage that found them)

- T1: 26412
- decode: 3793
- dict: 1960
- labels: 1953
- pii: 2391
- t3: 9243

## False positives on hard negatives

- hn-hash: 5 map[PCI.PAN:5]
- hn-uuid: 4 map[PCI.PAN:4]

## Obfuscation slices (overlap recall; known gaps are not gated)

| Class | Obfuscation | Supported | N | Recall |
|---|---|---|---:|---:|
| CUSTOM.DICT | none | true | 1960 | 1.000 |
| FIN.IBAN | base64 | true | 136 | 1.000 |
| FIN.IBAN | entity | false | 179 | 0.000 |
| FIN.IBAN | none | true | 1161 | 1.000 |
| FIN.IBAN | percent | true | 168 | 1.000 |
| FIN.IBAN | spaced | false | 161 | 0.000 |
| FIN.IBAN | zerowidth | true | 162 | 1.000 |
| FIN.US_ROUTING | base64 | false | 141 | 0.000 |
| FIN.US_ROUTING | entity | false | 161 | 0.000 |
| FIN.US_ROUTING | none | true | 1217 | 1.000 |
| FIN.US_ROUTING | percent | false | 142 | 1.000 |
| FIN.US_ROUTING | spaced | false | 162 | 0.000 |
| FIN.US_ROUTING | zerowidth | true | 171 | 1.000 |
| GOV.IN_AADHAAR | base64 | false | 146 | 0.000 |
| GOV.IN_AADHAAR | entity | false | 177 | 0.000 |
| GOV.IN_AADHAAR | none | true | 1207 | 1.000 |
| GOV.IN_AADHAAR | percent | false | 195 | 0.441 |
| GOV.IN_AADHAAR | spaced | false | 154 | 0.000 |
| GOV.IN_AADHAAR | zerowidth | true | 150 | 1.000 |
| GOV.IN_PAN | base64 | false | 162 | 0.000 |
| GOV.IN_PAN | entity | false | 161 | 0.000 |
| GOV.IN_PAN | none | true | 1178 | 1.000 |
| GOV.IN_PAN | percent | false | 153 | 1.000 |
| GOV.IN_PAN | spaced | false | 144 | 0.000 |
| GOV.IN_PAN | zerowidth | false | 159 | 0.000 |
| GOV.US_SSN | base64 | false | 181 | 0.000 |
| GOV.US_SSN | entity | false | 170 | 0.000 |
| GOV.US_SSN | none | true | 1147 | 1.000 |
| GOV.US_SSN | percent | false | 154 | 0.000 |
| GOV.US_SSN | spaced | false | 169 | 0.000 |
| GOV.US_SSN | zerowidth | true | 148 | 1.000 |
| LABEL.CONFIDENTIAL | none | true | 1953 | 1.000 |
| PCI.CVV | base64 | false | 353 | 0.000 |
| PCI.CVV | entity | false | 317 | 0.000 |
| PCI.CVV | none | true | 2435 | 1.000 |
| PCI.CVV | percent | false | 307 | 1.000 |
| PCI.CVV | spaced | false | 332 | 0.000 |
| PCI.CVV | zerowidth | true | 313 | 1.000 |
| PCI.EXPIRY | base64 | false | 163 | 0.000 |
| PCI.EXPIRY | entity | false | 153 | 0.000 |
| PCI.EXPIRY | none | true | 1196 | 1.000 |
| PCI.EXPIRY | percent | false | 177 | 0.000 |
| PCI.EXPIRY | spaced | false | 159 | 0.000 |
| PCI.EXPIRY | zerowidth | true | 142 | 1.000 |
| PCI.PAN | base64 | true | 467 | 1.000 |
| PCI.PAN | entity | false | 464 | 0.000 |
| PCI.PAN | none | true | 3555 | 1.000 |
| PCI.PAN | percent | true | 447 | 1.000 |
| PCI.PAN | spaced | false | 506 | 0.306 |
| PCI.PAN | zerowidth | true | 477 | 1.000 |
| PII.ADDRESS | base64 | false | 156 | 0.000 |
| PII.ADDRESS | entity | false | 171 | 0.000 |
| PII.ADDRESS | none | true | 1185 | 1.000 |
| PII.ADDRESS | percent | false | 170 | 0.000 |
| PII.ADDRESS | spaced | false | 153 | 0.000 |
| PII.ADDRESS | zerowidth | false | 150 | 0.033 |
| PII.CONTACT.EMAIL | base64 | false | 155 | 0.000 |
| PII.CONTACT.EMAIL | entity | false | 183 | 0.000 |
| PII.CONTACT.EMAIL | none | true | 1216 | 1.000 |
| PII.CONTACT.EMAIL | percent | false | 157 | 1.000 |
| PII.CONTACT.EMAIL | spaced | false | 152 | 0.000 |
| PII.CONTACT.EMAIL | zerowidth | false | 160 | 0.000 |
| PII.CONTACT.PHONE | base64 | false | 178 | 0.000 |
| PII.CONTACT.PHONE | entity | false | 168 | 0.000 |
| PII.CONTACT.PHONE | none | true | 1232 | 1.000 |
| PII.CONTACT.PHONE | percent | false | 137 | 0.197 |
| PII.CONTACT.PHONE | spaced | false | 183 | 0.000 |
| PII.CONTACT.PHONE | zerowidth | false | 167 | 0.000 |
| PII.NAME | base64 | false | 172 | 0.000 |
| PII.NAME | entity | false | 160 | 0.000 |
| PII.NAME | none | true | 1206 | 1.000 |
| PII.NAME | percent | false | 151 | 1.000 |
| PII.NAME | spaced | false | 151 | 1.000 |
| PII.NAME | zerowidth | false | 138 | 1.000 |
| SECRET.ANTHROPIC | base64 | true | 169 | 1.000 |
| SECRET.ANTHROPIC | entity | false | 171 | 0.000 |
| SECRET.ANTHROPIC | none | true | 1179 | 1.000 |
| SECRET.ANTHROPIC | percent | true | 166 | 1.000 |
| SECRET.ANTHROPIC | spaced | false | 161 | 0.000 |
| SECRET.ANTHROPIC | zerowidth | true | 168 | 1.000 |
| SECRET.AWS_ACCESS_KEY | base64 | true | 183 | 1.000 |
| SECRET.AWS_ACCESS_KEY | entity | false | 164 | 0.000 |
| SECRET.AWS_ACCESS_KEY | none | true | 1206 | 1.000 |
| SECRET.AWS_ACCESS_KEY | percent | true | 134 | 1.000 |
| SECRET.AWS_ACCESS_KEY | spaced | false | 156 | 0.000 |
| SECRET.AWS_ACCESS_KEY | zerowidth | true | 186 | 1.000 |
| SECRET.AWS_SECRET | base64 | false | 143 | 0.000 |
| SECRET.AWS_SECRET | entity | false | 146 | 0.000 |
| SECRET.AWS_SECRET | none | true | 1163 | 1.000 |
| SECRET.AWS_SECRET | percent | false | 155 | 0.000 |
| SECRET.AWS_SECRET | spaced | false | 154 | 0.000 |
| SECRET.AWS_SECRET | zerowidth | false | 156 | 0.000 |
| SECRET.GENERIC | base64 | false | 323 | 1.000 |
| SECRET.GENERIC | entity | false | 296 | 0.000 |
| SECRET.GENERIC | none | true | 2423 | 1.000 |
| SECRET.GENERIC | percent | false | 317 | 1.000 |
| SECRET.GENERIC | spaced | false | 328 | 0.000 |
| SECRET.GENERIC | zerowidth | false | 295 | 1.000 |
| SECRET.GITHUB_TOKEN | base64 | true | 149 | 1.000 |
| SECRET.GITHUB_TOKEN | entity | false | 160 | 0.000 |
| SECRET.GITHUB_TOKEN | none | true | 1184 | 1.000 |
| SECRET.GITHUB_TOKEN | percent | true | 151 | 1.000 |
| SECRET.GITHUB_TOKEN | spaced | false | 154 | 0.000 |
| SECRET.GITHUB_TOKEN | zerowidth | true | 173 | 1.000 |
| SECRET.GOOGLE_API | base64 | true | 161 | 1.000 |
| SECRET.GOOGLE_API | entity | false | 147 | 0.000 |
| SECRET.GOOGLE_API | none | true | 1211 | 1.000 |
| SECRET.GOOGLE_API | percent | true | 173 | 1.000 |
| SECRET.GOOGLE_API | spaced | false | 152 | 0.000 |
| SECRET.GOOGLE_API | zerowidth | true | 176 | 1.000 |
| SECRET.JWT | base64 | true | 157 | 1.000 |
| SECRET.JWT | entity | false | 160 | 0.000 |
| SECRET.JWT | none | true | 1162 | 1.000 |
| SECRET.JWT | percent | true | 157 | 1.000 |
| SECRET.JWT | spaced | false | 133 | 0.000 |
| SECRET.JWT | zerowidth | true | 146 | 1.000 |
| SECRET.OPENAI | base64 | true | 164 | 1.000 |
| SECRET.OPENAI | entity | false | 173 | 0.000 |
| SECRET.OPENAI | none | true | 1178 | 1.000 |
| SECRET.OPENAI | percent | true | 167 | 1.000 |
| SECRET.OPENAI | spaced | false | 168 | 0.000 |
| SECRET.OPENAI | zerowidth | true | 159 | 1.000 |
| SECRET.PRIVATE_KEY | none | true | 1996 | 1.000 |
| SECRET.SLACK | base64 | true | 162 | 1.000 |
| SECRET.SLACK | entity | false | 170 | 0.000 |
| SECRET.SLACK | none | true | 1251 | 1.000 |
| SECRET.SLACK | percent | true | 164 | 1.000 |
| SECRET.SLACK | spaced | false | 159 | 0.000 |
| SECRET.SLACK | zerowidth | true | 157 | 1.000 |
| SECRET.STRIPE | base64 | true | 156 | 1.000 |
| SECRET.STRIPE | entity | false | 155 | 0.000 |
| SECRET.STRIPE | none | true | 1229 | 1.000 |
| SECRET.STRIPE | percent | true | 162 | 1.000 |
| SECRET.STRIPE | spaced | false | 164 | 0.000 |
| SECRET.STRIPE | zerowidth | true | 170 | 1.000 |
| SECRET.URL_CRED | none | true | 2031 | 1.000 |

## T3 stream leaks (random 1-8 byte fragments, positives only)

| Class | N | residual (default) | leak events (default) | held bytes (default) | residual (strict_tail_hold) | held bytes (strict) |
|---|---:|---:|---:|---:|---:|---:|
| GOV.IN_PAN | 1178 | 0.0% | 0.0% | 8.1 | 0.0% | 8.4 |
| PII.CONTACT.EMAIL | 1216 | 0.0% | 96.9% | 12.3 | 0.0% | 19.2 |
| PII.CONTACT.PHONE | 1232 | 0.0% | 0.0% | 13.0 | 0.0% | 13.1 |
| SECRET.AWS_SECRET | 1163 | 0.0% | 0.0% | 37.8 | 0.0% | 37.8 |
| SECRET.GENERIC | 2423 | 0.0% | 0.0% | 12.4 | 0.0% | 12.8 |
| SECRET.URL_CRED | 2031 | 0.0% | 0.0% | 29.7 | 0.0% | 29.7 |
