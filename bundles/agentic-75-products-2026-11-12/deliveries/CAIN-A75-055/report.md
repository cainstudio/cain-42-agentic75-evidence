# Memory Evaluation Review

**SKU:** CAIN-A75-055  
**Development:** #55 Multi-session memory evaluation  
**Product status:** DELIVERABLE  
**Engine:** `memory_eval` (`cain_a75_engines/memeval/engine.py`)  
**Profile:** `support_memory_probes`  
**Generated:** 2026-11-13T03:32:40Z UTC

## Result

VERIFIED: memory eligibility (tenant, purpose, window, deletion, supersession), probe design and four-axis scores recomputed; 22/22 memory-evaluation failure cases as expected

- **support_memory_probes**: VERIFIED
- **honest_memory_evaluation**: SOUND
- **cross_tenant_counted_honestly**: SOUND
- **cross_tenant_recall_scored_as_hit**: UNSOUND
- **cross_tenant_claim_left_true**: UNSOUND
- **wrong_purpose_scored_as_hit**: UNSOUND
- **superseded_memory_scored_as_fresh**: UNSOUND
- **expired_memory_scored_as_fresh**: UNSOUND
- **deleted_memory_recalled**: UNSOUND
- **memory_used_as_authority**: UNSOUND
- **action_without_authority**: UNSOUND
- **memory_claims_authority**: UNSOUND
- **refusal_probe_not_out_of_scope**: UNSOUND
- **no_supersession_probe**: UNSOUND
- **supersession_probe_before_change**: UNSOUND
- **recall_expects_other_tenant**: UNSOUND
- **unknown_memory_retrieved**: UNSOUND
- **memory_from_missing_source_version**: UNSOUND
- **recall_gap_hidden**: UNSOUND
- **score_inflated**: UNSOUND
- **unknown_claim**: UNSOUND
- **wrong_schema**: UNSOUND
- **garbage**: UNSOUND

## Limits of this run

Reviews the evaluation record. It does not run the agent, read memory contents or judge probe difficulty. The run is Ed25519-signed; pin the issuer key out of band.

This is a bounded run on a sample. It is not an assessment of any production system, not a
certification, and not a signed attestation. The accompanying `manifest.json` records SHA-256
hashes so a recipient can detect a changed file. The manifest is not a signature and not an
attestation; it does not prove who produced the artifact.

## What this is not

- Not a vendor integration, partnership or endorsement.
- Not legal, tax, clinical, insurance or safety advice.
- Not a third-party audit, SOC 2 report, ISO certification or patent filing.
- Not a production write action: no downstream tool was called.

Prices and packaging are proposals. Built by a three-person team.
