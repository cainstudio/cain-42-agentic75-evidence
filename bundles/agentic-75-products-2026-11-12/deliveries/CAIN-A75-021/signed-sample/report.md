# CAIN-A75-021 Agent Credential Review

**Verdict:** VERIFIED

> Recomputes a credential broker's issuance and use log: every credential ephemeral, broker-issued, bound to one agent, task, action, resource and parameter digest with a short life, and every use decided as the rules require, including the replays, expiries and revocations that must be refused.

| # | Verdict | Credentials | Uses | Accepted | Refused | Refusal reasons | Longest lifetime (s) | Failed checks |
|---|---|---|---|---|---|---|---|---|
| 0 | SOUND | 4 | 8 | 3 | 5 | expired 1, parameters_changed 1, replay 1, revoked 1, wrong_subject 1 | 30.0 |  |

## What this proves and what it does not
- Proves: every credential was ephemeral, broker-issued, single-use and bound to one agent, one human-owned open task, one action, one resource and one parameter digest with a unique nonce; every lifetime was within policy; and every logged use carries the outcome and refusal reason the rules give when the log is replayed in time order.
- Does not prove: that the log is complete, that the broker actually enforced what it logged, or that no standing secret exists outside the log. It is a log review.
- Verify offline: `python3 verify_offline.py run.json --pinned-key RNNjuHqurBK90Y28+qv9YYus0daccids4hfSSneXckw=`
