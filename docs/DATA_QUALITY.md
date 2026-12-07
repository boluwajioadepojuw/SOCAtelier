# Data quality: case severity and risk reconciliation

The behaviour records are the source of truth. A case severity is the highest
severity among its behaviours; the risk score is the sum of the behaviour
priority scores multiplied by the severity weight.

Older replay imports copied the case fields from an earlier export. Some of
those fields were stale, and some risk scores used an older formula without the
severity multiplier. That created a visible inconsistency: a case could show
LOW while its behaviours contained HIGH records.

## What was wrong

| Case | Severity before | Severity after | Risk before | Risk after |
|---|---|---|---|---|
| CASE-001 | MEDIUM | HIGH | 3,030 | 9,090 |
| CASE-004 | HIGH | HIGH | 14,460 | 43,380 |
| CASE-005 | LOW | HIGH | 1,805 | 5,265 |
| CASE-006 | MEDIUM | HIGH | 2,195 | 6,585 |
| CASE-010 | MEDIUM | MEDIUM | 725 | 1,450 |
| CASE-011 | HIGH | HIGH | 30,848 | 92,544 |
| CASE-012 | CRITICAL | CRITICAL | 16,150 | 64,600 |
| CASE-013 | CRITICAL | CRITICAL | 6,570 | 26,280 |

The other six cases already matched: CASE-002, CASE-003, CASE-007, CASE-008,
CASE-009 and CASE-014.

## The tool

[lynx/quality/reconcile_cases.py](../lynx/quality/reconcile_cases.py)

    python3 lynx/quality/reconcile_cases.py            # dry run
    python3 lynx/quality/reconcile_cases.py --apply    # write the changes

Behaviour:

- fetch every case
- fetch its behaviour records
- recompute highest severity, risk score and behaviour count with the same
  shared formula the grouper uses (lynx/quality/case_metrics.py)
- print the differences
- with --apply: write a backup in /tmp, update the case, and add a NOTE to the
  action log with the old and new values

The importer now recomputes the case fields from the bundled behaviours before
writing cases, so a fresh import cannot reintroduce the stale labels.

## What was not rewritten

- Historical osTicket ticket bodies keep their original numbers. They are
  historical records.
- The original investigation reports may quote earlier risk values. They are
  not silently edited.
- CASE-010's closeout was amended with a correction note because the case is
  closed and the closeout is the record of the decision.
- CASE-010's missing evidence and CASE-002's unexplained escalation reversal
  are separate record-quality gaps, not fixed by this reconciliation.

## Verification

- dry run after the fix reports no differences
- tests cover the shared aggregate formula and the reconciliation script
- the action log has one NOTE per changed case
