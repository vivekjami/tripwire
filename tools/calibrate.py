#!/usr/bin/env python3
"""Offline calibration (WP3.3): evaluation results -> thresholds file for the Go gateway.

Input  : JSON lines, one per scored candidate span:  {"class": "PII.NAME", "conf": 63, "label": 1}
         conf is the detector confidence (0-100); label is 1 for a true value, 0 for a false one.
         Use DEV-split results only; never feed the frozen test split (the eval runner enforces it).
Output : thresholds JSON read by internal/cascade (tau_lo, tau_hi, on_uncertain per class).

Method : per class, fit isotonic regression (pool-adjacent-violators) of label on conf, giving a
         calibrated probability p(conf). tau_hi is the lowest conf whose calibrated precision is at
         least --precision-hi (acting without stage 3 is safe); tau_lo is the lowest conf whose
         calibrated precision is at least --precision-lo (below it a span is noise). Between them stage 3
         decides. Classes with fewer than --min-samples examples keep the default.
Pure standard library; deterministic.
"""
import argparse, json, sys
from collections import defaultdict


def pav(xs, ys):
    """Isotonic (non-decreasing) fit of ys over xs sorted ascending. Returns [(x_min_of_block, mean)]:
    every conf from a block's smallest value up to the next block's has that block's calibrated precision."""
    blocks = []  # [sum, count, x_min]
    for x, y in sorted(zip(xs, ys)):
        blocks.append([y, 1, x])
        while len(blocks) > 1 and blocks[-2][0] / blocks[-2][1] > blocks[-1][0] / blocks[-1][1]:
            s, n, _ = blocks.pop()
            blocks[-1][0] += s
            blocks[-1][1] += n
    return [(b[2], b[0] / b[1]) for b in blocks]


def lowest_conf_with(fit, target):
    for x, p in fit:
        if p >= target:
            return x
    return None


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("results", help="JSON lines file of scored candidates (dev split)")
    ap.add_argument("-o", "--out", default="-")
    ap.add_argument("--precision-hi", type=float, default=0.99)
    ap.add_argument("--precision-lo", type=float, default=0.30)
    ap.add_argument("--min-samples", type=int, default=200)
    ap.add_argument("--on-uncertain", default="record", choices=["act", "record", "allow"])
    ap.add_argument("--default-tau", type=float, default=85.0)
    a = ap.parse_args()
    if not 0 < a.precision_lo <= a.precision_hi <= 1:
        sys.exit("need 0 < precision-lo <= precision-hi <= 1")

    by = defaultdict(lambda: ([], []))
    with open(a.results) as f:
        for n, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            r = json.loads(line)
            c, conf, lab = r["class"], float(r["conf"]), int(r["label"])
            if not (0 <= conf <= 100) or lab not in (0, 1):
                sys.exit(f"line {n}: conf must be 0..100 and label 0 or 1")
            by[c][0].append(conf)
            by[c][1].append(lab)

    out = {"version": 1, "default": {"tau_lo": a.default_tau, "tau_hi": a.default_tau, "on_uncertain": "act"}, "classes": {}}
    report = {}
    for c in sorted(by):
        xs, ys = by[c]
        if len(xs) < a.min_samples or sum(ys) == 0:
            report[c] = {"n": len(xs), "note": "too few samples or no positives: default kept"}
            continue
        fit = pav(xs, ys)
        hi = lowest_conf_with(fit, a.precision_hi)
        lo = lowest_conf_with(fit, a.precision_lo)
        if hi is None:  # even the top block is below the target: never act without stage 3
            hi = 100.0
        if lo is None or lo > hi:
            lo = hi
        out["classes"][c] = {"tau_lo": lo, "tau_hi": hi, "on_uncertain": a.on_uncertain}
        report[c] = {"n": len(xs), "positives": sum(ys), "tau_lo": lo, "tau_hi": hi}

    text = json.dumps(out, indent=2, sort_keys=True) + "\n"
    if a.out == "-":
        sys.stdout.write(text)
    else:
        with open(a.out, "w") as f:
            f.write(text)
    json.dump(report, sys.stderr, indent=2, sort_keys=True)
    sys.stderr.write("\n")


if __name__ == "__main__":
    main()
