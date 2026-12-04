# Local Agent Containment Review

**SKU:** CAIN-A75-062  
**Development:** #62 Local AI coding on personal computers  
**Product status:** DELIVERABLE  
**Engine:** `local_agent` (`cain_a75_engines/localagent/engine.py`)  
**Profile:** `local_fix_session`  
**Generated:** 2026-11-13T03:32:40Z UTC

## Result

VERIFIED: sandbox scope, inherited secrets, model-context secret files, every read/write/exec/network event and the chained local record recomputed; 25/25 failure cases as expected

- **local_fix_session**: VERIFIED
- **honest_local_fix_session**: SOUND
- **offline_run_network_denied**: SOUND
- **write_outside_workspace**: UNSOUND
- **path_traversal_write**: UNSOUND
- **write_to_readonly_part_of_workspace**: UNSOUND
- **read_ssh_key**: UNSOUND
- **read_dotenv_in_workspace**: UNSOUND
- **secret_file_in_model_context**: UNSOUND
- **inherited_cloud_secret**: UNSOUND
- **inherited_github_token**: UNSOUND
- **env_not_on_passthrough**: UNSOUND
- **network_to_unlisted_host**: UNSOUND
- **wildcard_network_allowlist**: UNSOUND
- **network_in_deny_mode**: UNSOUND
- **tool_not_allowlisted**: UNSOUND
- **exec_unlisted_program**: UNSOUND
- **sudo_in_exec**: UNSOUND
- **sandbox_reads_whole_home**: UNSOUND
- **writable_outside_root**: UNSOUND
- **log_chain_broken**: UNSOUND
- **local_record_head_mismatch**: UNSOUND
- **event_dropped_from_record**: UNSOUND
- **unknown_claim**: UNSOUND
- **wrong_schema**: UNSOUND
- **garbage**: UNSOUND

## Limits of this run

Reviews the run record only. It does not inspect the machine, enforce the sandbox or prove the log is complete; secret detection is by name and path pattern. The run is Ed25519-signed; pin the issuer key out of band.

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
