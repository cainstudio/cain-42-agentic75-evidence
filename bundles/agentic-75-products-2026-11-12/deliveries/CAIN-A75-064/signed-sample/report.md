# CAIN-A75-064 Agent Inventory Review

**Verdict:** VERIFIED

> Recomputes an enterprise agent inventory: an active human owner for every agent, tools, data scope, authority and budget, every boundary call re-decided (unregistered agents denied by default), and spend attributed to agents and owners.

| # | Verdict | Agents | Allowed | Denied | Spend by owner | Failed checks |
|---|---|---|---|---|---|---|
| 0 | SOUND | 3 | 3 | 4 | human:kim 0.65, human:raj 1.2 |  |

## What this proves and what it does not
- Proves: every agent has an active human owner and a declared tool list, data scope, authority and budget; every boundary call's decision equals the one recomputed from registration, retirement, tools, data scope, granted scope and remaining budget, so unregistered agents were denied; allowed calls were billed their quote and denied calls nothing; and the cost report attributes all spend to agents and owners.
- Does not prove: that the inventory lists every agent that exists, that the boundary saw every call, or that the quotes are the real prices. It is an inventory and boundary-log review.
- Verify offline: `python3 verify_offline.py run.json --pinned-key 5hNnhCmxwccegVUoSFOnBY4BPt3IIEKy+Pk6X9+qWRE=`
