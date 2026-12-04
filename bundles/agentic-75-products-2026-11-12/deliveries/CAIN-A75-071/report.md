# Proactive Agent Lease Review

**SKU:** CAIN-A75-071  
**Development:** #71 Proactive personal assistants  
**Product status:** DELIVERABLE  
**Engine:** `proactive_lease` (`cain_a75_engines/proactive/engine.py`)  
**Profile:** `proactive_day`  
**Generated:** 2026-11-13T03:32:40Z UTC

## Result

VERIFIED: lease window and revocation, topic, source and reason, quiet hours and daily interruption limit, unattended kinds versus fresh grants, and the sealed audit log recomputed; 22/22 failure cases as expected

- **proactive_day**: VERIFIED
- **honest_proactive_day**: SOUND
- **lease_revoked_after_last_act**: SOUND
- **acted_after_revocation**: UNSOUND
- **acted_after_expiry**: UNSOUND
- **new_action_without_fresh_grant**: UNSOUND
- **grant_given_by_the_assistant**: UNSOUND
- **grant_before_any_proposal**: UNSOUND
- **grant_for_another_action**: UNSOUND
- **proposal_executed_itself**: UNSOUND
- **unattended_payment**: UNSOUND
- **outreach_in_quiet_hours**: UNSOUND
- **too_many_interruptions**: UNSOUND
- **topic_outside_lease**: UNSOUND
- **source_outside_lease**: UNSOUND
- **no_reason_given**: UNSOUND
- **lease_granted_by_assistant**: UNSOUND
- **audit_entry_missing**: UNSOUND
- **audit_rewritten**: UNSOUND
- **unknown_event_kind**: UNSOUND
- **unknown_claim**: UNSOUND
- **wrong_schema**: UNSOUND
- **garbage**: UNSOUND

## Limits of this run

Reviews the lease record only. It does not run an assistant, read the user's sources or judge whether an interruption was useful. The run is Ed25519-signed; pin the issuer key out of band.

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
