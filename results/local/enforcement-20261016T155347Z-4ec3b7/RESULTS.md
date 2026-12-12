# Security enforcement: 20261016T155347Z-4ec3b7

**16/16 checks passed.**

| Mode | Case | DNS result | Outbound port 53 | Unlisted sibling packets | Result |
|---|---|---|---:|---:|---|
| strict | valid | NOERROR | 0 | 0 | PASS |
| strict-opportunistic | valid | NOERROR | 0 | 0 | PASS |
| strict | protected-cname | NOERROR | 0 | 0 | PASS |
| strict-opportunistic | protected-cname | NOERROR | 0 | 0 | PASS |
| strict | cname-escape | SERVFAIL | 0 | 0 | PASS |
| strict-opportunistic | cname-escape | SERVFAIL | 0 | 0 | PASS |
| strict | tls-down-plaintext-up | SERVFAIL | 0 | 0 | PASS |
| strict-opportunistic | tls-down-plaintext-up | SERVFAIL | 0 | 0 | PASS |
| strict | unlisted-sibling | SERVFAIL | 0 | 0 | PASS |
| strict-opportunistic | unlisted-sibling | SERVFAIL | 0 | 0 | PASS |
| strict | approved-backup | NOERROR | 0 | 0 | PASS |
| strict-opportunistic | approved-backup | NOERROR | 0 | 0 | PASS |
| strict | all-approved-down | SERVFAIL | 0 | 0 | PASS |
| strict-opportunistic | all-approved-down | SERVFAIL | 0 | 0 | PASS |
| strict | parents-offline | NOERROR | 0 | 0 | PASS |
| strict-opportunistic | parents-offline | NOERROR | 0 | 0 | PASS |

Every case starts with a restarted resolver and a separate capture requiring zero kernel drops.
Plaintext UDP and TCP controls independently confirm the insecure alternatives remain available.
Local bindings choose approved addresses directly, so protected lookups bypass parent referrals.
This does not implement automatic authenticated delegation discovery, DNSSEC dependency discovery, or ACME issuance.
