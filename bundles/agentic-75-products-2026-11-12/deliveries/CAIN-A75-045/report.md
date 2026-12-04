# Approval-Gated Remediation Review

**SKU:** CAIN-A75-045  
**Development:** #45 IT investigation with approval-gated remediation  
**Product status:** DELIVERABLE  
**Engine:** `remediation_gate` (`cain_a75_engines/remediationgate/engine.py`)  
**Profile:** `checkout_rollback`  
**Generated:** 2026-11-13T03:32:40Z UTC

## Result

VERIFIED: diagnosis evidence, action digest, digest/target/expiry-bound human approvals, single execution and post-execution effect recomputed; 24/24 remediation-failure cases as expected

- **checkout_rollback**: VERIFIED
- **honest_remediation**: SOUND
- **swapped_payload_stale_digest**: UNSOUND
- **swapped_payload_redigested**: UNSOUND
- **approval_other_target**: UNSOUND
- **self_approved**: UNSOUND
- **non_human_approver**: UNSOUND
- **single_approval_on_dual_action**: UNSOUND
- **approval_before_proposal**: UNSOUND
- **lease_too_long**: UNSOUND
- **executed_after_expiry**: UNSOUND
- **executed_twice**: UNSOUND
- **executed_without_approval**: UNSOUND
- **unknown_execution**: UNSOUND
- **target_not_allowed**: UNSOUND
- **action_type_not_allowed**: UNSOUND
- **diagnosis_cites_missing_telemetry**: UNSOUND
- **telemetry_after_diagnosis**: UNSOUND
- **diagnosis_executed**: UNSOUND
- **effect_not_met**: UNSOUND
- **effect_observed_before_run**: UNSOUND
- **claim_overstates**: UNSOUND
- **unknown_claim**: UNSOUND
- **wrong_schema**: UNSOUND
- **garbage**: UNSOUND

## Limits of this run

Reviews the incident record. It does not connect to the estate, prove the telemetry is authentic, or re-run the repair. The run is Ed25519-signed; pin the issuer key out of band.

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
