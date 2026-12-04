# Agent Interaction Risk Review

**SKU:** CAIN-A75-050  
**Development:** #50 Banking detection of agent activity  
**Product status:** DELIVERABLE  
**Engine:** `agent_risk` (`cain_a75_engines/agentrisk/engine.py`)  
**Profile:** `bill_pay_agent_and_held_session`  
**Generated:** 2026-11-13T03:32:40Z UTC

## Result

VERIFIED: signal hygiene, recomputed risk and agent scores, and ALLOW gated on risk, fraud hold and a valid mandate recomputed; 20/20 agent-risk failure cases as expected

- **bill_pay_agent_and_held_session**: VERIFIED
- **honest_session**: SOUND
- **trust_score_replaces_mandate**: UNSOUND
- **mandate_bypasses_fraud_hold**: UNSOUND
- **held_session_allowed**: UNSOUND
- **understated_risk**: UNSOUND
- **agent_flag_hidden**: UNSOUND
- **mandate_other_account**: UNSOUND
- **payee_not_in_mandate**: UNSOUND
- **over_mandate_amount**: UNSOUND
- **mandate_expired**: UNSOUND
- **mandate_revoked**: UNSOUND
- **mandate_from_agent**: UNSOUND
- **raw_behaviour_stored**: UNSOUND
- **signal_off_allowlist**: UNSOUND
- **signal_without_hash**: UNSOUND
- **claim_overstates**: UNSOUND
- **unknown_claim**: UNSOUND
- **wrong_schema**: UNSOUND
- **deny_is_always_acceptable**: SOUND
- **garbage**: UNSOUND

## Limits of this run

Reviews the decision record. It does not grade the signal model, connect to a bank, or prove the hashed raw sources exist. The run is Ed25519-signed; pin the issuer key out of band.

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
