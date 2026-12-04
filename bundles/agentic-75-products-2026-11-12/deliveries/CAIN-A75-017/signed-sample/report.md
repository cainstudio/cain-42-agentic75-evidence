# CAIN-A75-017 Portable Skill Review

**Verdict:** VERIFIED

> Recomputes a portable skill's review against one exact package: the package digest, a static scan and a default-deny sandbox run that observed nothing the manifest does not declare, an independent human approval, and a time-limited grant that never exceeds the manifest.

| # | Verdict | Files | Declared | Undeclared behaviour | Granted tools | Shell declared | Failed checks |
|---|---|---|---|---|---|---|---|
| 0 | SOUND | 4 | tools 3, network 1, filesystem 2, env 1 |  | 3 | False |  |

## What this proves and what it does not
- Proves: the package digest matches its file list; the static scan, the sandbox run, the approval and the grant are all bound to that digest; neither stage observed a tool, host, path, variable, shell or dynamic code load beyond the manifest; the reviewer is a named human other than the author; and the grant is time-limited and inside the manifest.
- Does not prove: that the scan and the sandbox run exercised every code path, that the observed lists are complete, or that the skill is safe. It is a review-record check, not an execution.
- Verify offline: `python3 verify_offline.py run.json --pinned-key STMHsDue4ibecq/+IppUnhDJDwMTKDGd+oHrq8zwtFU=`
