# CAIN-A75-041 Creative Workflow Provenance

**Verdict:** VERIFIED

> Recomputes creative provenance: step DAG and parent linkage, asset source/licence, likeness consent, reversible edits and claim honesty. It does not inspect the media.

| Project | Verdict | Steps | Assets | Failed checks |
|---|---|---|---|---|
| 0 campaign-1 | SOUND | 2 | 2 |  |

## What this proves and what it does not
- Proves: every step's declared input matches a parent output, the graph is acyclic, assets name a source and the required licence, a person's likeness has recorded consent, and edits are reversible.
- Does not prove: that the model licence covers the intended use, that the consent is valid, or that the media is what the record says. It is a provenance review.
- Verify offline: `python3 verify_offline.py run.json --pinned-key AeI0LKniZd3krVBIhOomBvldKZs/+nc/b6ToUGM609c=`
