# Physical Schedule Assurance Review

**SKU:** CAIN-A75-043  
**Development:** #43 Agentic construction scheduling  
**Product status:** DELIVERABLE  
**Engine:** `construction_schedule` (`cain_a75_engines/constructionschedule/engine.py`)  
**Profile:** `north_lot_schedule`  
**Generated:** 2026-11-13T03:32:40Z UTC

## Result

VERIFIED: precedence, duration arithmetic, cure gaps, permits and deadline recomputed; 15/15 schedule-failure cases as expected

- **north_lot_schedule**: VERIFIED
- **honest_construction_schedule**: SOUND
- **precedence_violation**: UNSOUND
- **duration_mismatch**: UNSOUND
- **permit_missing**: UNSOUND
- **permit_expired**: UNSOUND
- **permit_not_approved**: UNSOUND
- **cure_time_ignored**: UNSOUND
- **deadline_missed**: UNSOUND
- **missing_task**: UNSOUND
- **duplicate_task**: UNSOUND
- **unknown_predecessor**: UNSOUND
- **claim_overstates**: UNSOUND
- **unknown_claim**: UNSOUND
- **wrong_schema**: UNSOUND
- **garbage**: UNSOUND

## Limits of this run

Reviews the schedule record. It does not visit the site or prove durations and weather assumptions. The run is Ed25519-signed; pin the issuer key out of band.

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
