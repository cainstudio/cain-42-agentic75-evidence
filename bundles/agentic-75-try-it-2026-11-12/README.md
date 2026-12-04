# Agentic 75 try-it: evidence (2026-11-12)

Every live Agentic 75 product whose engine has published rules can now be run by anyone on
mcpgate.online, cainstudio.online, clawx.click and the CAIN-42 Hugging Face Space.

- Route: `GET /api/v1/agentic-products/try`, `GET /api/v1/agentic-products/<SKU>/try`,
  `POST /api/v1/agentic-products/<SKU>/review` with `{"record": {...}}` or `{"case": "<name>"}`.
- What runs: the product's `rules.py`, the same file its signed sample's `verify_offline.py` embeds, in a separate
  Python process (no environment, no file writes, 768 MB, 5 s CPU, 8 s wall clock), 4 at a time, 30 runs a minute per visitor.
- `RESULTS.json`: every CAIN-A75-051 case through the public route on clawx.click (each matched its expected verdict),
  the rules hash the route reported against the file in the release, and a headless-Chrome run on all four surfaces
  (page loads, case chosen, Run clicked, result read).
- `CAIN-A75-052.json`: the same proof for CAIN-A75-052 (22/22 cases through the public route on mcpgate.online, 6/6 browser runs on all four surfaces).
- `CAIN-A75-053.json`: the same proof for CAIN-A75-053 (21/21 cases through the public route on clawx.click, 6/6 browser runs on all four surfaces).
- `CAIN-A75-054.json`: the same proof for CAIN-A75-054 (22/22 cases through the public route on clawx.click, 6/6 browser runs on all four surfaces).
- `CAIN-A75-055.json`: the same proof for CAIN-A75-055 (22/22 cases through the public route on mcpgate.online, 6/6 browser runs on all four surfaces).
- `CAIN-A75-056.json`: the same proof for CAIN-A75-056 (23/23 cases through the public route on cainstudio.online, 6/6 browser runs on all four surfaces).
- `CAIN-A75-058.json`: the same proof for CAIN-A75-058 (22/22 cases through the public route on clawx.click, 6/6 browser runs on all four surfaces).
- `CAIN-A75-059.json`: the same proof for CAIN-A75-059 (23/23 cases through the public route on mcpgate.online, 6/6 browser runs on all four surfaces).
- `CAIN-A75-061.json`: the same proof for CAIN-A75-061 (22/22 cases through the public route on clawx.click, 6/6 browser runs on all four surfaces).
- `CAIN-A75-062.json`: the same proof for CAIN-A75-062 (25/25 cases through the public route on mcpgate.online, 6/6 browser runs on all four surfaces).
- `CAIN-A75-063.json`: the same proof for CAIN-A75-063 (24/24 cases through the public route on cainstudio.online, 6/6 browser runs on all four surfaces).
- `CAIN-A75-064.json`: the same proof for CAIN-A75-064 (22/22 cases through the public route on clawx.click, 6/6 browser runs on all four surfaces).
- `CAIN-A75-065.json`: the same proof for CAIN-A75-065 (26/26 cases through the public route on mcpgate.online, 6/6 browser runs on all four surfaces).
- `CAIN-A75-066.json`: the same proof for CAIN-A75-066 (23/23 cases through the public route on cainstudio.online, 6/6 browser runs on all four surfaces).
- `CAIN-A75-067.json`: the same proof for CAIN-A75-067 (23/23 cases through the public route on clawx.click, 6/6 browser runs on all four surfaces).
- `CAIN-A75-068.json`: the same proof for CAIN-A75-068 (23/23 cases through the public route on mcpgate.online, 6/6 browser runs on all four surfaces).
- `CAIN-A75-069.json`: the same proof for CAIN-A75-069 (23/23 cases through the public route on clawx.click, 6/6 browser runs on all four surfaces).
- `CAIN-A75-070.json`: the same proof for CAIN-A75-070 (21/21 cases through the public route on cainstudio.online, 6/6 browser runs on all four surfaces).
- `CAIN-A75-073.json`: the same proof for CAIN-A75-073 (22/22 cases through the public route on mcpgate.online, 6/6 browser runs on all four surfaces).
- `CAIN-A75-074.json`: the same proof for CAIN-A75-074 (22/22 cases through the public route on clawx.click, 6/6 browser runs on all four surfaces).
- `CAIN-A75-071.json`: the same proof for CAIN-A75-071 (22/22 cases through the public route on cainstudio.online, 6/6 browser runs on all four surfaces).
- `CAIN-A75-075.json`: the same proof for CAIN-A75-075 (22/22 cases through the public route on mcpgate.online, 6/6 browser runs on all four surfaces).
- `CAIN-A75-001.json`: the same proof for CAIN-A75-001 (27/27 cases through the public route on cainstudio.online, 6/6 browser runs on all four surfaces).
- `browser_test.py`: the browser harness (Chrome over CDP; imports no CAIN code).

Limits: the result is an UNSIGNED trial of the rules on the record you send. It reviews that record only; it does not
connect to your systems or prove the record is true. Signed deliveries come from the operator CLI; signed samples and
offline verifiers are in `../agentic-75-products-2026-11-12/deliveries/`.

## Completion, 2026-11-13

All 75 products now have a dedicated engine package with published `rules.py`, a signed sample and a public try-it route.
`COMPLETION.json` records the state, the test/selftest/bundle results and the Hugging Face Space commit
`efb6f04881a62b4492f54666aed64054f25a93ae`. The try index on cainstudio.online reports 75. Older entries above were
recorded when those products shipped; they are kept as point-in-time evidence.
