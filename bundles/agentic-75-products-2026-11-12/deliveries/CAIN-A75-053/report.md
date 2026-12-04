# Consumer Agent Authority Review

**SKU:** CAIN-A75-053  
**Development:** #53 Consumer agents connected to real services  
**Product status:** DELIVERABLE  
**Engine:** `consumer_agent` (`cain_a75_engines/consumeragent/engine.py`)  
**Profile:** `ride_hotel_shop`  
**Generated:** 2026-11-13T03:32:40Z UTC

## Result

VERIFIED: per-service delegated grants, scoped and capped actions, bound receipts, cancellation and refund paths and the accountable user recomputed; 21/21 consumer-authority failure cases as expected

- **ride_hotel_shop**: VERIFIED
- **honest_consumer_actions**: SOUND
- **full_account_access**: UNSOUND
- **grant_reused_on_other_service**: UNSOUND
- **one_grant_for_two_services**: UNSOUND
- **grant_not_from_user**: UNSOUND
- **missing_scope**: UNSOUND
- **over_spend_cap**: UNSOUND
- **after_grant_expiry**: UNSOUND
- **booking_without_receipt**: UNSOUND
- **receipt_for_other_amount**: UNSOUND
- **no_cancellation_path**: UNSOUND
- **cancelled_after_deadline**: UNSOUND
- **refund_exceeds_payment**: UNSOUND
- **refund_on_non_refundable**: UNSOUND
- **cancel_unknown_booking**: UNSOUND
- **no_accountable_principal**: UNSOUND
- **wrong_currency**: UNSOUND
- **claim_overstates**: UNSOUND
- **unknown_claim**: UNSOUND
- **wrong_schema**: UNSOUND
- **garbage**: UNSOUND

## Limits of this run

Reviews the action record. It does not connect to any consumer service or move money. The run is Ed25519-signed; pin the issuer key out of band.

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
