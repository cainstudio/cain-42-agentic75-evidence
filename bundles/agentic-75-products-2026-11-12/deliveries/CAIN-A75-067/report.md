# Campaign Authority Review

**SKU:** CAIN-A75-067  
**Development:** #67 Agent-to-agent advertising execution  
**Product status:** DELIVERABLE  
**Engine:** `campaign_authority` (`cain_a75_engines/campaign/engine.py`)  
**Profile:** `two_agent_campaign`  
**Generated:** 2026-11-13T03:32:40Z UTC

## Result

VERIFIED: every buy re-decided with campaign-wide budget, daily cap, per-buy ceiling, 60-second split buys, allowlist and categories; alert, pause and spend report recomputed; 23/23 failure cases as expected

- **two_agent_campaign**: VERIFIED
- **honest_two_agent_campaign**: SOUND
- **split_buy_spaced_out_honestly**: SOUND
- **salami_split_buy_allowed**: UNSOUND
- **split_across_two_agents_allowed**: UNSOUND
- **publisher_not_on_allowlist**: UNSOUND
- **daily_cap_exceeded**: UNSOUND
- **budget_exceeded**: UNSOUND
- **buy_allowed_after_pause**: UNSOUND
- **no_pause_after_exhaustion**: UNSOUND
- **pause_recorded_too_late**: UNSOUND
- **no_alert_near_the_budget**: UNSOUND
- **over_per_buy_ceiling**: UNSOUND
- **blocked_category_bought**: UNSOUND
- **unenrolled_agent_spent**: UNSOUND
- **bought_after_the_window**: UNSOUND
- **wrong_currency**: UNSOUND
- **legit_buy_wrongly_denied**: UNSOUND
- **report_understates_spend**: UNSOUND
- **report_hides_a_publisher**: UNSOUND
- **authority_issued_by_agent**: UNSOUND
- **unknown_claim**: UNSOUND
- **wrong_schema**: UNSOUND
- **garbage**: UNSOUND

## Limits of this run

Reviews the campaign record only. It does not bid, connect to an ad exchange or verify an impression; category labels are taken as supplied. The run is Ed25519-signed; pin the issuer key out of band.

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
