# CAIN-A75-032 Research Retrieval Provenance

**Verdict:** VERIFIED

> Recomputes research retrieval: allowed archives, snapshot binding, licence and terms, freshness, controlled-data approval, citation locators, query scope and claim honesty. It does not search an archive.

| Retrieval | Verdict | Results | Citations | Failed checks |
|---|---|---|---|---|
| 0 | SOUND | 2 | 2 |  |

## What this proves and what it does not
- Proves: every result is from an allowed archive, bound to that archive's snapshot hash, carries its licence and terms, is recent enough, and controlled data had a live independent approval; every citation has a locator.
- Does not prove: that the archive is correct, that the licence permits the intended use, or that a citation supports the claim. It is a provenance review.
- Verify offline: `python3 verify_offline.py run.json --pinned-key hUdTSodB/u06ahb/Pq1gzx7rYiw9B+C0OKCx2R+2Jr0=`
