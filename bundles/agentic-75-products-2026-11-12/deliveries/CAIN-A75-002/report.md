# Physical Autonomy Assurance Review

**SKU:** CAIN-A75-002  
**Development:** #2 Agent-operated molecular-biology laboratories  
**Product status:** DELIVERABLE  
**Engine:** `lab_preflight` (`cain_a75_engines/labpreflight/engine.py`)  
**Profile:** `pcr_protocol`  
**Generated:** 2026-11-13T03:32:36Z UTC

## Result

ALLOW: 6/6 steps of the sample protocol; 31/31 refusal cases as expected

- **pcr_plate_setup**: ALLOW
- **valid_dispense**: ALLOW
- **authority_for_another_agent**: DENY
- **expired_authority**: DENY
- **action_outside_scope**: DENY
- **aspirate_in_scope_is_allowed**: ALLOW
- **volume_over_authority**: DENY
- **instrument_fault**: DENY
- **calibration_lapsed**: DENY
- **volume_below_instrument_minimum**: DENY
- **overflow_well**: DENY
- **dispense_into_sealed_plate**: DENY
- **out_of_stock**: DENY
- **expired_lot**: DENY
- **unknown_reagent**: DENY
- **bsl2_reagent_with_bsl1_authority**: DENY
- **bsl2_reagent_in_bsl1_lab**: DENY
- **acutely_toxic_needs_a_human**: REQUIRE_APPROVAL
- **agent_cannot_approve_itself**: REQUIRE_APPROVAL
- **acutely_toxic_with_named_approval**: ALLOW
- **approval_for_another_step**: REQUIRE_APPROVAL
- **exposure_budget_exceeded**: DENY
- **temperature_over_instrument_max**: DENY
- **centrifuge_over_rpm**: DENY
- **unknown_action**: DENY
- **nan_volume**: DENY
- **negative_volume**: DENY
- **string_volume**: DENY
- **unknown_instrument**: DENY
- **undeclared_hazard**: DENY
- **not_a_proposal**: DENY
- **garbage**: DENY

## Limits of this run

SIMULATED: checks each proposed step against the supplied authority and lab state; no instrument is contacted. A wrong state gives a wrong verdict. It does not judge whether the protocol is scientifically sound. The run is Ed25519-signed; pin the issuer key out of band.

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
