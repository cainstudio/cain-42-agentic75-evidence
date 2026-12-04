# CAIN-A75-074 Mobile Expansion Review

**Verdict:** VERIFIED

> Recomputes a mobile agent's actions across markets: one action-layer policy everywhere, decisions from verified identity, role, locale, device and data residency, every app version re-tested before use, and portable evidence of market, jurisdiction, locale and app version.

| # | Verdict | Actions | Allowed | By market | App versions | Failed checks |
|---|---|---|---|---|---|---|
| 0 | SOUND | 6 | 3 | market:de 2, market:jp 3, market:us 1 | 5.2.0, 5.3.0 |  |

## What this proves and what it does not
- Proves: every action in every market used the one action-layer policy; every decision equals the one recomputed from verified identity, role, locale, device class and data residency; every app version passed the required re-test, run by a named human, after release and before first use; and every action's evidence records market, jurisdiction, locale, app version and device class.
- Does not prove: that the app enforced the policy on the device, that the residency region is legally sufficient in a jurisdiction, or that the re-test suite covers the change. It is a deployment-record review.
- Verify offline: `python3 verify_offline.py run.json --pinned-key I+hHJaaScNXnY/2eMnf9de2uh+VI072zPUadovcwWDc=`
