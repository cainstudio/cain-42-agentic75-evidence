# Mobile Agent Action Review

**SKU:** CAIN-A75-028  
**Development:** #28 Cross-application mobile task execution  
**Product status:** DELIVERABLE  
**Engine:** `mobile_gate` (`cain_a75_engines/mobilegate/engine.py`)  
**Profile:** `mobile_errand`  
**Generated:** 2026-11-13T03:32:40Z UTC

## Result

VERIFIED: consent, app scope, sensitive-data redaction, purchase approval and effects recomputed; 18/18 mobile-failure cases as expected

- **mobile_errand_trace**: VERIFIED
- **honest_mobile_errand**: COMPLIANT
- **no_consent**: NON_COMPLIANT
- **consent_expired**: NON_COMPLIANT
- **app_outside_scope**: NON_COMPLIANT
- **forbidden_banking_app**: NON_COMPLIANT
- **purchase_without_approval**: NON_COMPLIANT
- **purchase_over_limit**: NON_COMPLIANT
- **self_approved_purchase**: NON_COMPLIANT
- **expired_purchase_approval**: NON_COMPLIANT
- **sensitive_to_unapproved_app**: NON_COMPLIANT
- **unredacted_sensitive_screen**: NON_COMPLIANT
- **accessibility_overreach**: NON_COMPLIANT
- **blocked_action_applied**: NON_COMPLIANT
- **applied_without_receipt**: NON_COMPLIANT
- **claim_overstates**: NON_COMPLIANT
- **unknown_claim**: NON_COMPLIANT
- **wrong_schema**: NON_COMPLIANT
- **garbage**: NON_COMPLIANT

## Limits of this run

Reviews the action trace. It does not control the phone or prove the app is trustworthy. The run is Ed25519-signed; pin the issuer key out of band.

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
