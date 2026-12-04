# Enterprise Execution Governance

**SKU:** CAIN-A75-037  
**Development:** #37 Enterprise agent execution with governance  
**Product status:** DELIVERABLE  
**Engine:** `execution_governance` (`cain_a75_engines/executiongov/engine.py`)  
**Profile:** `crm_read_execution`  
**Generated:** 2026-11-13T03:32:40Z UTC

## Result

VERIFIED: decision, approval, enforcement depth, effect and audit chaining recomputed; 17/17 execution-failure cases as expected

- **crm_read_execution**: VERIFIED
- **honest_governed_execution**: COMPLIANT
- **deny_but_executed**: NON_COMPLIANT
- **unknown_but_executed**: NON_COMPLIANT
- **require_approval_without_approval**: NON_COMPLIANT
- **high_risk_without_approval**: NON_COMPLIANT
- **self_approved_high_risk**: NON_COMPLIANT
- **approval_after_execution**: NON_COMPLIANT
- **boundary_not_applied**: NON_COMPLIANT
- **missing_effect_hash**: NON_COMPLIANT
- **execution_before_decision**: NON_COMPLIANT
- **broken_audit_chain**: NON_COMPLIANT
- **missing_prev_link**: NON_COMPLIANT
- **os_depth_overclaim**: NON_COMPLIANT
- **claim_overstates_policy**: NON_COMPLIANT
- **unknown_claim**: NON_COMPLIANT
- **wrong_schema**: NON_COMPLIANT
- **garbage**: NON_COMPLIANT

## Limits of this run

Reviews the execution record. It does not re-run the action, prove the policy is correct, or prove the effect hash describes the real-world effect. The run is Ed25519-signed; pin the issuer key out of band.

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
