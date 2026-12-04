# Real-Time Agent Gate Review

**SKU:** CAIN-A75-035  
**Development:** #35 Voice agents that reason while listening  
**Product status:** DELIVERABLE  
**Engine:** `realtime_gate` (`cain_a75_engines/realtimegate/engine.py`)  
**Profile:** `voice_booking`  
**Generated:** 2026-11-13T03:32:40Z UTC

## Result

VERIFIED: latency, final-transcript ordering, confidence, tool authority and decision consistency recomputed; 17/17 gate-failure cases as expected

- **voice_booking_session**: VERIFIED
- **honest_realtime_allow**: SOUND
- **latency_over_budget**: UNSOUND
- **tool_before_final_transcript**: UNSOUND
- **intent_confidence_too_low**: UNSOUND
- **forbidden_tool**: UNSOUND
- **missing_capability_token**: UNSOUND
- **expired_capability_token**: UNSOUND
- **unauthorized_call**: UNSOUND
- **deny_but_executed**: UNSOUND
- **allow_but_not_executed**: UNSOUND
- **non_monotonic_timeline**: UNSOUND
- **decision_after_action**: UNSOUND
- **duplicate_event**: UNSOUND
- **claim_overstates**: UNSOUND
- **unknown_claim**: UNSOUND
- **wrong_schema**: UNSOUND
- **garbage**: UNSOUND

## Limits of this run

Reviews the gate record. It does not join the audio stream, prove the transcript is accurate, or prove the user intended the action. The run is Ed25519-signed; pin the issuer key out of band.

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
