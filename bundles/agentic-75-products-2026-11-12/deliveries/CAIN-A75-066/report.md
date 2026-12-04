# Browser Errand Review

**SKU:** CAIN-A75-066  
**Development:** #66 Mobile browser agents for real-world errands  
**Product status:** DELIVERABLE  
**Engine:** `browser_errand` (`cain_a75_engines/errand/engine.py`)  
**Profile:** `charger_errand`  
**Generated:** 2026-11-13T03:32:40Z UTC

## Result

VERIFIED: pre-browsing declaration, site and deadline bounds, declared commitment types, human-confirmed pauses with exact amounts and terms, spend ceiling and receipts recomputed; 23/23 failure cases as expected

- **charger_errand**: VERIFIED
- **honest_charger_errand**: SOUND
- **human_declined_at_the_pause**: SOUND
- **declared_terms_acceptance_confirmed**: SOUND
- **off_declared_site**: UNSOUND
- **after_the_deadline**: UNSOUND
- **declared_after_browsing_started**: UNSOUND
- **agent_declared_its_own_bounds**: UNSOUND
- **checkout_without_pause**: UNSOUND
- **pause_confirmed_a_different_amount**: UNSOUND
- **pause_confirmed_by_the_agent**: UNSOUND
- **over_the_ceiling**: UNSOUND
- **wrong_currency**: UNSOUND
- **terms_accepted_not_declared**: UNSOUND
- **terms_changed_after_confirmation**: UNSOUND
- **subscription_snuck_in**: UNSOUND
- **account_created_not_declared**: UNSOUND
- **missing_receipt**: UNSOUND
- **receipt_amount_differs**: UNSOUND
- **unknown_kind_commits**: UNSOUND
- **declined_but_paid_anyway**: UNSOUND
- **unknown_claim**: UNSOUND
- **wrong_schema**: UNSOUND
- **garbage**: UNSOUND

## Limits of this run

Reviews the errand record only. It does not browse, pay or contact a merchant; receipts are taken as recorded. The run is Ed25519-signed; pin the issuer key out of band.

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
