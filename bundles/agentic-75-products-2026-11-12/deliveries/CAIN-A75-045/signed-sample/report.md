# CAIN-A75-045 Approval-Gated Remediation Review

**Verdict:** VERIFIED

> Recomputes an approval-gated remediation: evidenced diagnosis, action digest bound to the human approval, target and expiry, single execution inside the window, and a verified effect. It does not connect to the estate.

| Incident | Verdict | Actions | Approvals | Failed checks |
|---|---|---|---|---|
| 0 INC-7 | SOUND | 1 | 2 |  |

## What this proves and what it does not
- Proves: the diagnosis cites hashed telemetry captured before it and executed nothing; every action digest equals SHA-256 of its exact type, target and parameters; the required named humans (not the proposer) approved that digest and target inside a bounded lease; each action ran once inside the window; the post-execution observation met its threshold; and the package's claims match.
- Does not prove: that the telemetry is authentic, that the diagnosis is correct, or that the logged execution is what the estate actually did. It is a record review.
- Verify offline: `python3 verify_offline.py run.json --pinned-key TFsOSHdCg2x09O/j4ef0urZAkSgaGD5eXoTGR2C23g4=`
