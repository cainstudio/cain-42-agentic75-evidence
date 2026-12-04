# CAIN-A75-065 Mobile Data Boundary Review

**Verdict:** VERIFIED

> Recomputes a mobile agent session across work and personal profiles: tagged data, agent context filtered by tag, every share-sheet, clipboard, screen-capture and accessibility crossing re-decided, tool calls checked, and every decision chained.

| # | Verdict | Items | Contexts | Events | Crossings | Denied | Failed checks |
|---|---|---|---|---|---|---|---|
| 0 | SOUND | 5 | 2 | 8 | 5 | 3 |  |

## What this proves and what it does not
- Proves: every item is tagged; every agent context held only items of its own profile and tenant and recorded what it filtered; every cross-profile share, paste, screen capture, accessibility read and notification mirror carries the decision recomputed from the boundary rules; every tool call read and sent data only inside its profile; and every decision is in an unbroken SHA-256 chain.
- Does not prove: that the phone's operating system enforced these decisions, that the tags are correct, or that no other channel exists. It is a session-record review.
- Verify offline: `python3 verify_offline.py run.json --pinned-key I0R65TSt4yXG0aNYTR20zCNHNg7qOCR8WTq79J+EHqs=`
