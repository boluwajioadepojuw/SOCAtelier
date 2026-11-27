# Escalation pack — tier-2 handoff template

This is what tier 2 receives. Ten lines, no narrative. An escalation without
this pack is a ticket, not an escalation.

| Field | Value |
| --- | --- |
| Case | CASE-XXX |
| Escalated by / at | analyst, DD/MM/YYYY HH:MM |
| Host | hostname (asset criticality) |
| Severity | HIGH / CRITICAL |
| Tactics / techniques | EXECUTION (T1059.001), ... |

## Summary (why this needs tier 2)

_2-3 sentences: what happened, what is confirmed, why L1 cannot close it._

## Findings (what I observed)

1. _observation with timestamp and evidence reference_
2. ...

## Ruled out (what I excluded and why)

1. _benign explanation considered — and why the evidence contradicts it_
2. ...

## Evidence (what tier 2 can open)

- Case: CASE-XXX in the Lynx queue
- Behaviors: BEH-..., BEH-...
- Investigation report: investigation-reports/...
- Raw events / console tabs: process tree, cross-layer window

## What I already did

- _containment attempted or explicitly not attempted, and why_

## What I recommend next

- _the decision tier 2 should make first_
