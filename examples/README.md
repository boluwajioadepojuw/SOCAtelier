# Examples — the evidence folder

This folder holds the artefacts a reviewer should read first.

| File | What it proves |
| --- | --- |
| [benign_window/FP_REPORT.md](benign_window/FP_REPORT.md) | Measured false positives: 30 benign events, 21 -> 16 hits, 3 -> 0 unwanted FP after tuning |
| [WORKED_CASE_CASE-006.md](WORKED_CASE_CASE-006.md) | A real case worked end to end: assign, notes, escalate with pack, manual ticket |
| [WORKED_CASE_BENIGN.md](WORKED_CASE_BENIGN.md) | A benign case closed correctly, with the escalation threshold written down |

Reproduce the measurement:

```bash
python3 lynx/quality/benign_baseline.py --label after
python3 -m pytest tests -q
```

Everything here is either measured by code in this repo or taken from the
shipped datasets. No invented numbers.
