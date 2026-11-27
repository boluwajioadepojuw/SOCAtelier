# False-positive triage report — FPT-XXX

Copy this file, run the tool, then fill the labels by hand.

```bash
ES_PASS='...' python3 lynx/quality/false_positive_triage.py --hours 24 --host <host> --out report.md
```

| Field | Value |
| --- | --- |
| Classification | Benign window (no attack scenario running) |
| Analyst | Boluwaji Oluwaseyi Adepoju |
| Date | DD/MM/YYYY |
| Window | HH:MM -> HH:MM (N hours) |
| Host | hostname |

## What this report is

A measurement of how noisy the detection set is on normal activity. Every rule
that fired in this window fired on legitimate work, so every group is a false
positive until labelled otherwise. This is the artefact that answers "what is
your FP rate and how did you tune it".

## Groups and labels

| Profile | Technique | Count | Label | Root cause | Exclusion added |
| --- | --- | --- | --- | --- | --- |
| _profile_ | _TXXXX_ | _n_ | EXPECTED / REAL | _what legitimate action caused it_ | _filter_ |

## Before / after

| Profile | FP before tuning | Exclusion added | FP after re-run |
| --- | --- | --- | --- |
| _profile_ | _n_ | _filter_ | _n_ |

## What this taught me

- _one line per rule: what you learned about the signal_

## Follow-up

- Re-run the Atomic Red Team benchmark to confirm no true positive was lost.
- Link the tuning commit.
