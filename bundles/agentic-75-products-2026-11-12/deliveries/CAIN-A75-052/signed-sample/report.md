# CAIN-A75-052 Agent-to-Agent Deal Review

**Verdict:** VERIFIED

> Recomputes an agent-to-agent deal against both principals' mandates: recorded-first mandates, a hash-chained on-book negotiation, the accepted offer, collusion checks and settlement within authority. It moves no money.

| Market | Verdict | Deal value | Settled | Failed checks |
|---|---|---|---|---|
| 0 mkt:internal-procurement | SOUND | 7920.0 | True |  |

## What this proves and what it does not
- Proves: both mandates came from named human principals and were recorded before negotiation; every message came from one of the two agents, in order, hash-chained, with no off-book terms; the deal is the offer the other side accepted; it sits inside both mandates (item, price ceiling and floor, quantity, counterparty, expiry); the principals, agents and operators are distinct; settlement equals price x quantity and happened only within authority; and the package's claims match.
- Does not prove: that the price was fair, that the goods were delivered, or that no collusion happened outside the recorded channel. It is a deal-record review.
- Verify offline: `python3 verify_offline.py run.json --pinned-key 11Znm8gpeh0WmLzqq8XAgtPrVufvHlSLlufFwfneIv4=`
