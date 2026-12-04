# Swarm Delegation Audit

**SKU:** CAIN-A75-006  
**Development:** #6 Single-prompt coordination of specialised agent teams  
**Product status:** DELIVERABLE  
**Engine:** `swarm_delegation` (`cain_a75_engines/swarmdelegation/engine.py`)  
**Profile:** `one_prompt_four_agents`  
**Generated:** 2026-11-13T03:32:38Z UTC

## Result

VERIFIED: delegation graph recomputed: parent-bound handoffs, attenuation of scope, resources, lifetime, tenant and depth, budget conservation, one capability per agent, actions inside authority; 26/26 failure cases as expected

- **one_prompt_four_agents**: VERIFIED
- **honest_delegation_graph**: SOUND
- **narrower_grandchild_added**: SOUND
- **child_scope_widened**: UNSOUND
- **child_resource_widened**: UNSOUND
- **child_outlives_parent**: UNSOUND
- **child_issued_before_parent**: UNSOUND
- **child_in_another_tenant**: UNSOUND
- **budget_amplified_by_children**: UNSOUND
- **holder_overspends**: UNSOUND
- **issued_by_a_sibling**: UNSOUND
- **self_delegation**: UNSOUND
- **parent_swapped_after_issue**: UNSOUND
- **parent_digest_missing**: UNSOUND
- **unknown_parent**: UNSOUND
- **child_listed_before_parent**: UNSOUND
- **two_grants_merged_in_one_agent**: UNSOUND
- **depth_limit_exceeded**: UNSOUND
- **action_outside_scope**: UNSOUND
- **action_outside_resources**: UNSOUND
- **action_after_expiry**: UNSOUND
- **action_by_another_agent**: UNSOUND
- **root_issued_by_an_agent**: UNSOUND
- **unknown_claim**: UNSOUND
- **violation_admitted_in_claims**: UNSOUND
- **wrong_schema**: UNSOUND
- **garbage**: UNSOUND

## Limits of this run

Reviews the delegation record only. It does not observe the agents, cannot see an unrecorded handoff, and does not enforce the capabilities at run time. The run is Ed25519-signed; pin the issuer key out of band.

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
