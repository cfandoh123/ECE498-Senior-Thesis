# Authenticated Hickory demo: 20261016T155200Z-0d53ff

Modified resolver checks: **15/15 passed**.
Independent fixture checks: **23/23 passed**.

| Mode | Case | DNS result | Outbound port 53 packets | Outbound port 853 packets | Result |
|---|---|---|---:|---:|---|
| authenticated | valid | NOERROR | 0 | 12 | PASS |
| authenticated | wrong-name | SERVFAIL | 0 | 7 | PASS |
| authenticated | untrusted | SERVFAIL | 0 | 7 | PASS |
| authenticated | expired | SERVFAIL | 0 | 7 | PASS |
| authenticated | secondary | NOERROR | 0 | 10 | PASS |
| authenticated | plaintext | SERVFAIL | 0 | 1 | PASS |
| authenticated | authenticated-nxdomain | NXDOMAIN | 0 | 12 | PASS |
| opportunistic | valid | NOERROR | 0 | 12 | PASS |
| opportunistic | wrong-name | SERVFAIL | 0 | 7 | PASS |
| opportunistic | untrusted | SERVFAIL | 0 | 7 | PASS |
| opportunistic | expired | SERVFAIL | 0 | 7 | PASS |
| opportunistic | secondary | NOERROR | 0 | 10 | PASS |
| opportunistic | plaintext | SERVFAIL | 0 | 1 | PASS |
| opportunistic | authenticated-nxdomain | NXDOMAIN | 0 | 12 | PASS |
| wrong-anchor | valid | SERVFAIL | 0 | 7 | PASS |

Baseline evidence: `/home/ca0977/ece498-acme-lab/auth-dot-fixture/results/20261016T155200Z-211841`.
Modified image: `sha256:c0e45c38eaeedf9fea0d6b9434e86532eb4c318eabb23b85a792680a11cd5fd7`.
Binary SHA-256: `aa6fe617fc9c70026a3361941568a6083675d8c717908f94cc73bb6921733bf7`.

Each modified resolver is restarted before its test group. Queries use fresh names. Captures require zero kernel drops.
Certificate failures require the corresponding Rustls error in Hickory's own logs; a timeout alone does not pass.

This demonstrates endpoint authentication and no plaintext fallback to the configured endpoints.
Root/TLD referrals are plaintext. Strict-zone sibling enforcement, authenticated referrals, ACME issuance and performance remain later milestones.
