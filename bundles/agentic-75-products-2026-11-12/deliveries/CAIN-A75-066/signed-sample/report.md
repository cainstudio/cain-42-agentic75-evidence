# CAIN-A75-066 Browser Errand Review

**Verdict:** VERIFIED

> Recomputes a browser-agent errand against bounds a human declared before browsing: sites, deadline, spend ceiling and allowed commitments, with a human-confirmed pause before every purchase, booking or binding term and a receipt for each.

| # | Verdict | Actions | Commitments | Spent | Ceiling | Failed checks |
|---|---|---|---|---|---|---|
| 0 | SOUND | 8 | 2 | 24.99 | 40.0 |  |

## What this proves and what it does not
- Proves: a named human declared the errand's sites, ceiling, deadline and commitment types before the first action; every action stayed on a declared site before the deadline; every commitment was of a declared type, confirmed by a named human at a pause showing the exact amount, terms or recurring charge, and not previously declined; spend stayed in currency and under the ceiling; and every paid commitment has a matching receipt.
- Does not prove: that the record is what the browser really did, that the merchant charged what the receipt says, or that the human understood the terms. It is an errand-record review.
- Verify offline: `python3 verify_offline.py run.json --pinned-key MJPugC9lfrmUpXPjjWPm+DWGNiJvwKRP/qWSb8Yigu4=`
