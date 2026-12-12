# Authenticated Hickory demo: 20261016T150226Z-5c8ea9

Modified resolver checks: **15/15 passed**.
Independent fixture checks: **23/23 passed**.

| Mode | Case | DNS result | Outbound port 53 packets | Outbound port 853 packets | Result |
|---|---|---|---:|---:|---|
| authenticated | valid | NOERROR | 0 | 12 | PASS |
| authenticated | wrong-name | SERVFAIL | 0 | 21 | PASS |
| authenticated | untrusted | SERVFAIL | 0 | 21 | PASS |
| authenticated | expired | SERVFAIL | 0 | 21 | PASS |
| authenticated | secondary | NOERROR | 0 | 10 | PASS |
| authenticated | plaintext | SERVFAIL | 0 | 3 | PASS |
| authenticated | authenticated-nxdomain | NXDOMAIN | 0 | 12 | PASS |
| opportunistic | valid | NOERROR | 0 | 12 | PASS |
| opportunistic | wrong-name | SERVFAIL | 0 | 21 | PASS |
| opportunistic | untrusted | SERVFAIL | 0 | 21 | PASS |
| opportunistic | expired | SERVFAIL | 0 | 21 | PASS |
| opportunistic | secondary | NOERROR | 0 | 10 | PASS |
| opportunistic | plaintext | SERVFAIL | 0 | 3 | PASS |
| opportunistic | authenticated-nxdomain | NXDOMAIN | 0 | 12 | PASS |
| wrong-anchor | valid | SERVFAIL | 0 | 21 | PASS |

Baseline evidence: `/home/ca0977/ece498-acme-lab/auth-dot-fixture/results/20261016T150226Z-75d882`.
Modified image: `sha256:2b4beffe2e560c948a3d63aa8d0d63e0c063ac7c3a7c0fb6b4f46f588b24129c`.
Binary SHA-256: `5daa41b28438f0f27a028b54e1396beaee9484705db581f1d3ff6df78430150c`.

Each modified resolver is restarted before its test group. Queries use fresh names. Captures require zero kernel drops.
Certificate failures require the corresponding Rustls error in Hickory's own logs; a timeout alone does not pass.

This demonstrates endpoint authentication and no plaintext fallback to the configured endpoints.
Root/TLD referrals are plaintext. Strict-zone sibling enforcement, authenticated referrals, ACME issuance and performance remain later milestones.
