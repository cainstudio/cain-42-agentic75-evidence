# CAIN-A75-051 Agent Identity Review

**Verdict:** VERIFIED

> Recomputes a composite agent identity: accountable human, operator, workload, purpose, an attenuating delegation chain, attested runtime, and a decaying evidence-based trust state. It does not query any registry or bureau.

| Agent | Verdict | Trust state | Score | Failed checks |
|---|---|---|---|---|
| 0 agent:procure-7 | SOUND | TRUSTED | 1.0 |  |

## What this proves and what it does not
- Proves: the agent names an accountable human, an operator, a workload identity in the operator's trust domain, an allowed purpose and a committed key; the delegation chain runs from that human to the agent, only narrows scopes and is valid at the review time; the required model and tool versions are attested by hash and fresh; the stated trust score and state equal the decayed evidence sum recomputed here (registration alone cannot make it TRUSTED; revocation makes it REVOKED); and the package's claims match.
- Does not prove: that the evidence issuers are honest, that the hashed artifacts exist, or anything a credit bureau or identity registry would know. It is an identity-record review.
- Verify offline: `python3 verify_offline.py run.json --pinned-key l14E8c7ebS9IJjPaKGIv/xzNgYugWmaywm3G/iMZaqE=`
