# CAIN-A75-034 Regulated Workflow Evidence Review

**Verdict:** VERIFIED

> Recomputes a regulated evidence pack: signed records, approvals, control/evidence status, deviation CAPAs, retention and claim honesty. It does not audit the trial or certify compliance.

| Pack | Verdict | Steps | Deviations | Failed checks |
|---|---|---|---|---|
| 0 | COMPLIANT | 3 | 1 |  |

## What this proves and what it does not
- Proves: the pack's records are signed and hashed, critical steps have independent approval, controls are met or not-applicable with evidence, deviations have closed CAPAs, and retention meets the named regulation's years.
- Does not prove: that the trial was conducted properly, that a regulator would accept the pack, or that the control evidence is truthful. It is a pack-integrity review.
- Verify offline: `python3 verify_offline.py run.json --pinned-key zTXFfoDyWVoCfbZmw9tSQarmK/kn1FepsQb/sOttbzA=`
