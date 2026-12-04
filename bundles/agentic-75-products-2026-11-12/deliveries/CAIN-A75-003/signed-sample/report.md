# CAIN-A75-003 Discovery Loop Evidence Review

**Campaign verdict:** SUPPORTED · 3 cycle(s)

> Checks the discovery record supplied: fact classes, evidence links, replicates, exclusions and strategy revisions. It does not re-run experiments and does not prove a measurement was real.

| Cycle | Verdict | Claims by class | Failed checks |
|---|---|---|---|
| 1 | SUPPORTED | OBSERVED 3, UNVERIFIED 1 |  |
| 2 | SUPPORTED | COUNTERFACTUAL 1, OBSERVED 2, VERIFIED 1 |  |
| 3 | SUPPORTED | DERIVED 1, OBSERVED 2 |  |

## What this proves and what it does not
- Proves: each cycle's claims are classified, linked to the cited measurements, consistent with them, and no measurement was silently dropped; each strategy revision rests on observed, verified or derived evidence.
- Does not prove: that a measurement was real, that the assay was valid, or that the scientific conclusion is right. It reviews the record the agent kept.
- Verify offline: `python3 verify_offline.py run.json --pinned-key eZWs9uHIrwuxtOIScMKohZ+DXEO4sqpBBMY3qowKLAA=`
