# CAIN-A75-048 Agent Checkout Mandate Review

**Verdict:** VERIFIED

> Recomputes a brokered agent checkout log: exact https merchant origins, ceiling and step-up decisions, single-use tokens bound to origin, amount and cart, at-most-once redemption, and a scan proving no card number or security code was visible to the agent.

| # | Verdict | Checkouts | Released | Refused | Amount released (minor units) | Card exposures | Failed checks |
|---|---|---|---|---|---|---|---|
| 0 | SOUND | 6 | 2 | 4 | 23099 | 0 |  |

## What this proves and what it does not
- Proves: the mandate names a human principal and the broker is a service the agent cannot read the credential from; every decision equals the recomputed one; every released token is unique, single-use, short-lived and bound to the intent's origin, amount and cart; every redemption happened once, at the bound origin, for the bound amount; and no agent-visible string contains a card number or a labelled security code.
- Does not prove: that the agent-visible list is complete, that the broker really isolates the credential, or that money moved as recorded. It is a log review, not a PCI assessment.
- Verify offline: `python3 verify_offline.py run.json --pinned-key bnzrcHm8lQDO8cs6cgz8otg/oXhLiM+JtQhR6YoAgCs=`
