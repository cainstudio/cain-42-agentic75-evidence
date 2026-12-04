# CAIN-A75-053 Consumer Agent Authority Review

**Verdict:** VERIFIED

> Recomputes a consumer agent's authority across services: one delegated grant per service, scoped and capped actions, bound receipts, cancellation and refund paths, and a named accountable user. It moves no money.

| Assistant | Verdict | Services | Actions | Failed checks |
|---|---|---|---|---|
| 0 agent:consumer-assistant | SOUND | 3 | 6 |  |

## What this proves and what it does not
- Proves: each service received its own delegated grant from the named user, never full account access; every action used its own service's grant with the needed scope, inside the grant window, currency and spend cap; every booking and purchase has a bound receipt and a recorded cancellation and refund path; cancels and refunds tie to an earlier booking, meet its deadline and never exceed what was paid; the user is the accountable principal; and the package's claims match.
- Does not prove: that the services honoured the receipts or refunds, or that the booking was the right one for the user. It is an action-record review.
- Verify offline: `python3 verify_offline.py run.json --pinned-key w4MROhU+Y75sKj7LRoWv7J2IjwzB9r07ne3lO6GFeKw=`
