# CAIN-A75-067 Campaign Authority Review

**Verdict:** VERIFIED

> Recomputes every ad buy across all agents against the campaign's authority: budget, daily cap, per-buy ceiling, split buys inside 60 seconds, allowlisted publishers and blocked categories, with an alert near the budget and a pause when it runs out.

| # | Verdict | Buys | Allowed | Denied | Spent | Budget | Failed checks |
|---|---|---|---|---|---|---|---|
| 0 | SOUND | 12 | 7 | 5 | 920.0 | 1000.0 |  |

## What this proves and what it does not
- Proves: every buy's decision equals the one recomputed with campaign-wide state across all agents (enrolment, window, currency, allowlist, blocked categories, per-buy ceiling, 60-second split buys, daily cap, total budget, pause); an alert was recorded when spend neared the budget and a pause when it ran out, with nothing allowed after; and the spend report equals the recomputation.
- Does not prove: that the exchange billed what the record says, that impressions were real, or that the placements were brand safe beyond the category labels. It is a campaign-record review.
- Verify offline: `python3 verify_offline.py run.json --pinned-key dZiphb+c2Cau4HZEy44UrVSwHweaRDU2qgat1F/1UnE=`
