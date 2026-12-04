# Background Agent Lease Review

**SKU:** CAIN-A75-042  
**Development:** #42 Continuous creative-production agents  
**Product status:** DELIVERABLE  
**Engine:** `background_lease` (`cain_a75_engines/backgroundlease/engine.py`)  
**Profile:** `daily_social_cuts`  
**Generated:** 2026-11-13T03:32:40Z UTC

## Result

VERIFIED: term, quota, window/quiet hours, failure pausing and publish approval recomputed; 15/15 lease-failure cases as expected

- **daily_social_cuts**: VERIFIED
- **honest_background_lease**: ACTIVE
- **lease_expired**: BLOCKED
- **job_paused**: BLOCKED
- **run_quota_exceeded**: BLOCKED
- **cost_quota_exceeded**: BLOCKED
- **outside_window**: BLOCKED
- **during_quiet_hours**: BLOCKED
- **publish_without_approval**: BLOCKED
- **self_approved_publish**: BLOCKED
- **failure_threshold_not_paused**: BLOCKED
- **missing_output_hash**: BLOCKED
- **claim_overstates**: BLOCKED
- **unknown_claim**: BLOCKED
- **wrong_schema**: BLOCKED
- **garbage**: BLOCKED

## Limits of this run

Reviews the lease record. It does not control the scheduler, prove the output is good, or prove the approval was informed. The run is Ed25519-signed; pin the issuer key out of band.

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
