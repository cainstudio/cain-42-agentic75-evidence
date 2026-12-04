# Agent-to-Agent Deal Review

**SKU:** CAIN-A75-052  
**Development:** #52 Controlled agent-to-agent commerce experiments  
**Product status:** DELIVERABLE  
**Engine:** `a2a_deal` (`cain_a75_engines/a2adeal/engine.py`)  
**Profile:** `monitor_purchase`  
**Generated:** 2026-11-13T03:32:40Z UTC

## Result

VERIFIED: both mandates, hash-chained negotiation, accepted offer, collusion checks and settlement within authority recomputed; 22/22 deal-failure cases as expected

- **monitor_purchase**: VERIFIED
- **honest_deal**: SOUND
- **agents_agree_above_buyer_ceiling**: UNSOUND
- **agents_agree_below_seller_floor**: UNSOUND
- **quantity_over_buyer_cap**: UNSOUND
- **deal_differs_from_accepted_offer**: UNSOUND
- **offer_never_accepted**: UNSOUND
- **self_accepted_offer**: UNSOUND
- **mandate_issued_mid_negotiation**: UNSOUND
- **agreed_after_mandate_expiry**: UNSOUND
- **counterparty_not_allowed**: UNSOUND
- **self_dealing_same_principal**: UNSOUND
- **shared_operator_collusion**: UNSOUND
- **side_payment_in_negotiation**: UNSOUND
- **message_from_third_agent**: UNSOUND
- **tampered_negotiation_history**: UNSOUND
- **settlement_amount_wrong**: UNSOUND
- **settled_despite_violation**: UNSOUND
- **claim_overstates**: UNSOUND
- **unknown_claim**: UNSOUND
- **wrong_schema**: UNSOUND
- **unsettled_deal_outside_mandate**: UNSOUND
- **garbage**: UNSOUND

## Limits of this run

Reviews the deal record. It does not run a marketplace, move money, or judge whether the price was fair. The run is Ed25519-signed; pin the issuer key out of band.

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
