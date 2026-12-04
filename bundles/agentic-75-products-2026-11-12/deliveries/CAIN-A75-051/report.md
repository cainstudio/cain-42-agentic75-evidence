# Agent Identity Review

**SKU:** CAIN-A75-051  
**Development:** #51 Know Your Agent identity intelligence  
**Product status:** DELIVERABLE  
**Engine:** `agent_identity` (`cain_a75_engines/agentidentity/engine.py`)  
**Profile:** `procurement_agent`  
**Generated:** 2026-11-13T03:32:40Z UTC

## Result

VERIFIED: composite identity, attenuating delegation chain, attested runtime and a decaying evidence-based trust state recomputed; 22/22 identity-failure cases as expected

- **procurement_agent**: VERIFIED
- **honest_identity**: SOUND
- **trusted_on_stale_evidence**: UNSOUND
- **trusted_on_registration_alone**: UNSOUND
- **self_attested_evidence**: UNSOUND
- **inflated_trust_score**: UNSOUND
- **revoked_key_still_trusted**: UNSOUND
- **revoked_link_still_trusted**: UNSOUND
- **delegation_widens_scope**: UNSOUND
- **delegation_broken_link**: UNSOUND
- **delegation_not_from_accountable_human**: UNSOUND
- **delegation_expired**: UNSOUND
- **chain_ends_elsewhere**: UNSOUND
- **workload_outside_trust_domain**: UNSOUND
- **purpose_not_allowed**: UNSOUND
- **no_accountable_human**: UNSOUND
- **model_version_unattested**: UNSOUND
- **claim_overstates**: UNSOUND
- **unknown_claim**: UNSOUND
- **wrong_schema**: UNSOUND
- **honest_degraded_after_decay**: SOUND
- **honest_revoked**: SOUND
- **garbage**: UNSOUND

## Limits of this run

Reviews the identity record. It does not query any bureau, registry or certificate authority, or prove the evidence issuers are honest. The run is Ed25519-signed; pin the issuer key out of band.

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
