# Mobile Expansion Review

**SKU:** CAIN-A75-074  
**Development:** #74 Broader international mobile-agent deployment  
**Product status:** DELIVERABLE  
**Engine:** `mobile_expansion` (`cain_a75_engines/mobileexpansion/engine.py`)  
**Profile:** `three_market_rollout`  
**Generated:** 2026-11-13T03:32:41Z UTC

## Result

VERIFIED: one policy across markets, every action re-decided from identity, role, locale, device and residency, app-version re-tests and portable evidence recomputed; 22/22 failure cases as expected

- **three_market_rollout**: VERIFIED
- **honest_three_market_rollout**: SOUND
- **admin_export_in_second_locale**: SOUND
- **residency_breach_allowed**: UNSOUND
- **unverified_user_allowed**: UNSOUND
- **role_escalation_allowed**: UNSOUND
- **identity_from_other_market**: UNSOUND
- **locale_not_served**: UNSOUND
- **unsupported_device**: UNSOUND
- **local_policy_fork**: UNSOUND
- **new_app_version_not_retested**: UNSOUND
- **retest_after_first_use**: UNSOUND
- **retest_failed**: UNSOUND
- **retest_ran_another_suite**: UNSOUND
- **retest_by_the_agent**: UNSOUND
- **unknown_app_version_used**: UNSOUND
- **evidence_missing_locale**: UNSOUND
- **evidence_wrong_jurisdiction**: UNSOUND
- **evidence_disagrees_with_action**: UNSOUND
- **legit_action_denied**: UNSOUND
- **unknown_claim**: UNSOUND
- **wrong_schema**: UNSOUND
- **garbage**: UNSOUND

## Limits of this run

Reviews the deployment record only. It does not run the app, test a device or interpret any local law; residency regions are taken as supplied. The run is Ed25519-signed; pin the issuer key out of band.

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
