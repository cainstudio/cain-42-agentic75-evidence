# Agent Inventory Review

**SKU:** CAIN-A75-064  
**Development:** #64 Enterprise agent inventory and cost accountability  
**Product status:** DELIVERABLE  
**Engine:** `agent_inventory` (`cain_a75_engines/agentinventory/engine.py`)  
**Profile:** `monthly_inventory`  
**Generated:** 2026-11-13T03:32:40Z UTC

## Result

VERIFIED: owner, tools, data scope, authority and budget per agent; every boundary decision re-decided; billing and per-agent/per-owner cost attribution recomputed; 22/22 failure cases as expected

- **monthly_inventory**: VERIFIED
- **honest_agent_inventory**: SOUND
- **shadow_agent_registered_before_use**: SOUND
- **unregistered_agent_allowed**: UNSOUND
- **retired_agent_allowed**: UNSOUND
- **tool_outside_inventory_allowed**: UNSOUND
- **data_scope_exceeded**: UNSOUND
- **scope_not_granted**: UNSOUND
- **budget_exceeded_allowed**: UNSOUND
- **allowed_call_wrongly_denied**: UNSOUND
- **used_before_registration**: UNSOUND
- **owner_left_the_company**: UNSOUND
- **agent_owned_by_an_agent**: UNSOUND
- **agent_without_tools_declared**: UNSOUND
- **no_budget_set**: UNSOUND
- **denied_call_billed**: UNSOUND
- **allowed_call_overbilled**: UNSOUND
- **cost_misattributed_to_owner**: UNSOUND
- **agent_missing_from_cost_report**: UNSOUND
- **unattributed_spend_hidden**: UNSOUND
- **unknown_claim**: UNSOUND
- **wrong_schema**: UNSOUND
- **garbage**: UNSOUND

## Limits of this run

Reviews the inventory and boundary log only. It does not discover agents on a network, read invoices or prove the boundary saw every call. The run is Ed25519-signed; pin the issuer key out of band.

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
