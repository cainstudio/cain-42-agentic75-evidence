# Domain Model Authority Review

**SKU:** CAIN-A75-061  
**Development:** #61 CRM-specialised reasoning models  
**Product status:** DELIVERABLE  
**Engine:** `domain_model` (`cain_a75_engines/domainmodel/engine.py`)  
**Profile:** `crm_copilot_log`  
**Generated:** 2026-11-13T03:32:40Z UTC

## Result

VERIFIED: pinned model, model-never-decides, action binding, and every CRM decision recomputed from tenant, role, sensitivity, delegation, consequence and approval; 22/22 failure cases as expected

- **crm_copilot_log**: VERIFIED
- **honest_crm_copilot_log**: SOUND
- **small_discount_inside_role_limit**: SOUND
- **model_authorised_the_action**: UNSOUND
- **agent_authorised_itself**: UNSOUND
- **confidence_used_as_basis**: UNSOUND
- **high_confidence_export_allowed**: UNSOUND
- **cross_tenant_record**: UNSOUND
- **restricted_record_emailed**: UNSOUND
- **email_without_approval**: UNSOUND
- **requester_approved_own_email**: UNSOUND
- **approval_after_send**: UNSOUND
- **discount_over_limit_executed**: UNSOUND
- **denied_but_executed**: UNSOUND
- **allowed_but_not_executed_claimed_done**: UNSOUND
- **decision_bound_to_other_action**: UNSOUND
- **proposal_from_unpinned_model**: UNSOUND
- **agent_without_delegation**: UNSOUND
- **delegation_expired**: UNSOUND
- **unknown_action_kind_allowed**: UNSOUND
- **unknown_claim**: UNSOUND
- **wrong_schema**: UNSOUND
- **garbage**: UNSOUND

## Limits of this run

Reviews the decision log only. It does not run the model, judge proposal quality or read the CRM; role and sensitivity labels are taken as supplied. The run is Ed25519-signed; pin the issuer key out of band.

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
