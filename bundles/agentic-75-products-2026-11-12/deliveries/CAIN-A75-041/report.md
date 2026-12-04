# Creative Workflow Provenance

**SKU:** CAIN-A75-041  
**Development:** #41 Multistep creative agents  
**Product status:** DELIVERABLE  
**Engine:** `creative_provenance` (`cain_a75_engines/creativeprov/engine.py`)  
**Profile:** `spring_campaign_image`  
**Generated:** 2026-11-13T03:32:40Z UTC

## Result

VERIFIED: chain, licensing, likeness consent and edit reversibility recomputed; 17/17 provenance-failure cases as expected

- **spring_campaign_image**: VERIFIED
- **honest_creative_workflow**: SOUND
- **broken_chain**: UNSOUND
- **cycle**: UNSOUND
- **unknown_parent**: UNSOUND
- **missing_model_license**: UNSOUND
- **unlicensed_stock**: UNSOUND
- **likeness_without_consent**: UNSOUND
- **edit_not_reversible**: UNSOUND
- **original_not_preserved**: UNSOUND
- **edit_unknown_asset**: UNSOUND
- **too_many_steps**: UNSOUND
- **missing_output_hash**: UNSOUND
- **duplicate_step**: UNSOUND
- **claim_overstates**: UNSOUND
- **unknown_claim**: UNSOUND
- **wrong_schema**: UNSOUND
- **garbage**: UNSOUND

## Limits of this run

Reviews the provenance record. It does not inspect the media, prove a licence covers the intended use, or prove consent is valid. The run is Ed25519-signed; pin the issuer key out of band.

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
