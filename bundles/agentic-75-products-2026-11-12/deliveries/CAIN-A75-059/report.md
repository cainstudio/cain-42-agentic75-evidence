# Browser Agent Control Review

**SKU:** CAIN-A75-059  
**Development:** #59 More efficient browser representations and action loops  
**Product status:** DELIVERABLE  
**Engine:** `browser_batch` (`cain_a75_engines/browserbatch/engine.py`)  
**Profile:** `batched_checkout`  
**Generated:** 2026-11-13T03:32:40Z UTC

## Result

VERIFIED: action classes, reversible-only batching, standalone checkpoints bound to the log head, chained action log, origins and payment mandate recomputed; 23/23 browser-loop failure cases as expected

- **batched_checkout**: VERIFIED
- **honest_batched_checkout**: SOUND
- **denied_action_not_executed**: SOUND
- **payment_batched_with_preparation**: UNSOUND
- **payment_without_checkpoint**: UNSOUND
- **checkpoint_after_payment**: UNSOUND
- **checkpoint_before_preparation_finished**: UNSOUND
- **checkpoint_on_stale_state**: UNSOUND
- **agent_approved_itself**: UNSOUND
- **denied_but_executed**: UNSOUND
- **payment_declared_reversible**: UNSOUND
- **order_hidden_in_click_batch**: UNSOUND
- **unknown_action_kind_batched**: UNSOUND
- **origin_outside_allowlist**: UNSOUND
- **merchant_not_in_mandate**: UNSOUND
- **over_ceiling**: UNSOUND
- **mandate_expired**: UNSOUND
- **currency_mismatch**: UNSOUND
- **action_missing_from_log**: UNSOUND
- **log_chain_broken**: UNSOUND
- **logged_action_outside_any_batch**: UNSOUND
- **unknown_claim**: UNSOUND
- **wrong_schema**: UNSOUND
- **garbage**: UNSOUND

## Limits of this run

Reviews the session record. It does not drive a browser or prove the log is what the browser did. The run is Ed25519-signed; pin the issuer key out of band.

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
