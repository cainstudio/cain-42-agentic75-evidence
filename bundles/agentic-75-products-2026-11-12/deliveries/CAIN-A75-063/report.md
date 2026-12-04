# Chat Approval Review

**SKU:** CAIN-A75-063  
**Development:** #63 Agent permission review inside collaboration tools  
**Product status:** DELIVERABLE  
**Engine:** `chat_approval` (`cain_a75_engines/chatapproval/engine.py`)  
**Profile:** `ops_channel_approvals`  
**Generated:** 2026-11-13T03:32:40Z UTC

## Result

VERIFIED: rendered action digests, structured digest-bound approvals, chat identity and approver authority, single use and execution of exactly the approved action recomputed; 24/24 failure cases as expected

- **ops_channel_approvals**: VERIFIED
- **honest_chat_approvals**: SOUND
- **second_approver_inside_limit**: SOUND
- **amount_changed_after_approval**: UNSOUND
- **approval_replayed**: UNSOUND
- **approval_used_for_other_request**: UNSOUND
- **spoofed_chat_user**: UNSOUND
- **approval_from_other_workspace**: UNSOUND
- **free_text_yes_in_thread**: UNSOUND
- **agent_approved_its_request**: UNSOUND
- **requester_approved_own_request**: UNSOUND
- **approver_over_amount_limit**: UNSOUND
- **approver_lacks_action**: UNSOUND
- **unregistered_approver**: UNSOUND
- **approved_after_expiry**: UNSOUND
- **executed_after_expiry**: UNSOUND
- **executed_before_approval**: UNSOUND
- **shown_action_differs**: UNSOUND
- **shown_target_differs**: UNSOUND
- **consequence_not_shown**: UNSOUND
- **nonce_reused**: UNSOUND
- **executed_without_approval**: UNSOUND
- **unknown_claim**: UNSOUND
- **wrong_schema**: UNSOUND
- **garbage**: UNSOUND

## Limits of this run

Reviews the approval log only. It does not connect to a chat platform or prove that the people are who the registry says. The run is Ed25519-signed; pin the issuer key out of band.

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
