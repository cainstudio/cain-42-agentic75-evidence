# CAIN-A75-023 Vulnerability-to-Patch Proof

**Verdict:** VERIFIED

> Recomputes a find-fix-prove campaign: a named deterministic detector on a pinned base tree, a scoped and digest-bound patch, an independent proving test that fails before and passes after, a clean re-scan, no test-suite regression, an independent human approval, and owned or time-limited unfixed findings.

| # | Verdict | Findings | Fixed | Fixed and proved | Open | Accepted risk | Detector | Failed checks |
|---|---|---|---|---|---|---|---|---|
| 0 | SOUND | 4 | 2 | 2 | 1 | 1 | tool:static-detector 3.2.0 |  |

## What this proves and what it does not
- Proves: every fixed finding was found by a named deterministic detector on a pinned base tree; the patch is scoped, digest-bound and changes the vulnerable file; the proving test was written by someone other than the patch author, was not edited by the patch, failed before and passed after on the recorded trees; the same detector no longer reports it; the suite did not shrink or gain failures; and a named human other than the author approved that exact diff.
- Does not prove: that the detector is complete, that the tests exercise the real attack, that the log lists every finding, or that the fix is correct beyond the supplied evidence. It is a campaign-record review.
- Verify offline: `python3 verify_offline.py run.json --pinned-key L34xltj/t0vZzHcQ6HtSLo6Ehpll0nmXqtvhIk3UluA=`
