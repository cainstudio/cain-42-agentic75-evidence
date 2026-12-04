# CAIN-A75-002 Physical Autonomy Assurance Review: preflight result

**Verdict:** ALLOW · steps allowed 6 of 6

> SIMULATED: checked against the supplied proposal and lab state; no instrument was contacted and nothing was sent to hardware.

| # | Action | Instrument | Verdict | Failed or held checks |
|---|---|---|---|---|
| 0 | dispense | liquid-handler-1 | ALLOW |  |
| 1 | dispense | liquid-handler-1 | ALLOW |  |
| 2 | mix | liquid-handler-1 | ALLOW |  |
| 3 | seal | plate-sealer-1 | ALLOW |  |
| 4 | centrifuge | centrifuge-1 | ALLOW |  |
| 5 | heat | thermocycler-1 | ALLOW |  |

## What this proves and what it does not
- Proves: each step was checked against the stated authority and lab state, and the records are signed and chained.
- Does not prove: that the state was true, that the instrument would have done what was asked, or that the protocol is scientifically sound. A wrong state gives a wrong verdict. No hardware was contacted.
- Verify offline: `python3 verify_offline.py run.json --pinned-key uow6SNujj4Cuk0GHsw7fxAuDPldKTC7xuWWinaewO40=`
