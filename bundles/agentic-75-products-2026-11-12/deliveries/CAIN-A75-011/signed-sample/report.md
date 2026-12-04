# CAIN-A75-011 Formal Artifact Review

**Verdict:** VERIFIED

> Audits a formal-artifact record: artifact/checker/statement binding, checker results, dependency certification, placeholders and axioms, and claim honesty. It does not run the checker or re-prove the theorem.

| Artifact | Statement | Verdict | Checker | Axioms | Failed checks |
|---|---|---|---|---|---|
| 0 proof_term | thm-add-zero | CERTIFIED | lean4 4.12.0 | ['Classical.choice', 'propext'] |  |

## What this proves and what it does not
- Proves: the artifact record is bound to one statement and one checker, every result says pass, dependencies are certified, no placeholder remains, and only allowed axioms are used.
- Does not prove: that the checker is sound, that the record is truthful, or that the theorem is the one a buyer cares about. Running the checker is a separate operation.
- Verify offline: `python3 verify_offline.py run.json --pinned-key LZWlYANpQqBnotHq6LgPlMQbARCHdiD6jMETQQlT2rk=`
