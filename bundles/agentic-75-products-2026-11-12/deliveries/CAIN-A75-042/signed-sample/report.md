# CAIN-A75-042 Background Agent Lease Review

**Verdict:** VERIFIED

> Recomputes a background creative lease: term, run/cost quota, allowed window and quiet hours, failure pausing, independent publish approval and claim honesty. It does not control the scheduler.

| Lease | Verdict | Runs | Cost | Outputs | Failed checks |
|---|---|---|---|---|---|
| 0 BG-1 | ACTIVE | 12 | 8.5 | 1 |  |

## What this proves and what it does not
- Proves: the lease is current, runs and cost are inside quota, the next run is inside the window and outside quiet hours, a repeated failure pauses the job, and a published output had independent approval and a content hash.
- Does not prove: that the output is good, that the approval was informed, or that the scheduler honours the record. It is a lease-record review.
- Verify offline: `python3 verify_offline.py run.json --pinned-key ae2n1O4XBGXfjfGbIYtRuez1UKLioyiFYR2N/B4zn6o=`
