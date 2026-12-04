# Mobile Data Boundary Review

**SKU:** CAIN-A75-065  
**Development:** #65 Work–personal data separation for mobile agents  
**Product status:** DELIVERABLE  
**Engine:** `mobile_boundary` (`cain_a75_engines/mobileboundary/engine.py`)  
**Profile:** `two_profile_session`  
**Generated:** 2026-11-13T03:32:40Z UTC

## Result

VERIFIED: data tags, tag-filtered agent context, every cross-profile channel re-decided, tool calls checked and the chained boundary log recomputed; 26/26 failure cases as expected

- **two_profile_session**: VERIFIED
- **honest_two_profile_session**: SOUND
- **user_pastes_personal_note_into_work**: SOUND
- **work_email_in_personal_context**: UNSOUND
- **personal_message_in_work_context**: UNSOUND
- **filter_not_recorded**: UNSOUND
- **other_tenant_in_work_context**: UNSOUND
- **confidential_copied_to_personal**: UNSOUND
- **screen_capture_of_work_allowed**: UNSOUND
- **accessibility_service_reads_work**: UNSOUND
- **public_item_shared_without_user**: UNSOUND
- **public_item_via_clipboard**: UNSOUND
- **agent_moved_personal_into_work**: UNSOUND
- **notification_mirror_allowed**: UNSOUND
- **item_from_wrong_profile**: UNSOUND
- **personal_agent_posts_work_data**: UNSOUND
- **work_data_saved_to_personal_app**: UNSOUND
- **legit_tool_call_denied**: UNSOUND
- **untagged_item**: UNSOUND
- **work_item_without_tenant**: UNSOUND
- **boundary_decision_unrecorded**: UNSOUND
- **last_decision_truncated**: UNSOUND
- **log_edited_after_the_fact**: UNSOUND
- **unknown_event_type**: UNSOUND
- **unknown_claim**: UNSOUND
- **wrong_schema**: UNSOUND
- **garbage**: UNSOUND

## Limits of this run

Reviews the session record only. It does not inspect a phone, an MDM policy or the operating system's enforcement; the tags are taken as supplied. The run is Ed25519-signed; pin the issuer key out of band.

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
