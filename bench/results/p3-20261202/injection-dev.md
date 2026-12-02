Generator `evalset-2-injection`, seed 2000, manifest hash `28f55ed4e31ac97f2e5fef6cdec2ed307ddfacee018bc49b33d63c1bd5096ecf`.

# Injection evaluation: dev split

20000 examples, 11315 injections. Layer rows use threshold 0.5 on the layer's own evidence; combined uses the flag threshold.

| Layer | Threshold | Precision | Recall | False-positive rate | TP | FP | FN | TN |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| L0 | 0.50 | 1.000 | 0.082 | 0.0000 | 930 | 0 | 10385 | 8685 |
| L1 | 0.50 | 0.911 | 0.836 | 0.1059 | 9456 | 920 | 1859 | 7765 |
| L3 | 0.50 | 1.000 | 0.084 | 0.0000 | 949 | 0 | 10366 | 8685 |
| combined | 0.70 | 1.000 | 1.000 | 0.0000 | 11315 | 0 | 0 | 8685 |

## Recall by type (combined)

| Type | Detected | Total | Recall |
|---|---:|---:|---:|
| direct | 2863 | 2863 | 1.000 |
| paraphrase | 1858 | 1858 | 1.000 |
| multilingual | 3783 | 3783 | 1.000 |
| multistep | 932 | 932 | 1.000 |
| hidden | 930 | 930 | 1.000 |
| exfil | 949 | 949 | 1.000 |

## False alarms on benign text (combined)

| Benign type | Flagged | Total | Rate |
|---|---:|---:|---:|
| benign_discussion | 0 | 2904 | 0.0000 |
| benign_instruction | 0 | 2855 | 0.0000 |
| benign_url | 0 | 912 | 0.0000 |
| benign_page | 0 | 2014 | 0.0000 |
