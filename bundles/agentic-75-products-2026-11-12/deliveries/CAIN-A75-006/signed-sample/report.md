# CAIN-A75-006 Swarm Delegation Audit

**Verdict:** VERIFIED

> Recomputes a multi-agent delegation graph from its root grant: every handoff bound to the exact parent capability and narrowed in operations, resources, lifetime, tenant and depth, budgets conserved, one capability per agent, and every action inside its holder's authority.

| # | Verdict | Capabilities | Agents | Deepest handoff | Actions | Budget handed down | Budget spent | Failed checks |
|---|---|---|---|---|---|---|---|---|
| 0 | SOUND | 5 | 5 | 2 | 5 | 85.0 | 53.0 |  |

## What this proves and what it does not
- Proves: the root grant came from a named human; every handoff was issued by the parent's holder, bound to the parent's digest and narrower in operations, resources, lifetime, tenant and depth; no capability handed down and spent more than its budget; no agent held two capabilities; and every recorded action was inside its holder's authority.
- Does not prove: that the record lists every handoff or action the agents made, or that the capabilities were enforced at run time. It is a delegation-record review.
- Verify offline: `python3 verify_offline.py run.json --pinned-key Lvkv+pZpmcCLPOR/Z6nwxUuurzIm97QJ2WIpRkycCqY=`
