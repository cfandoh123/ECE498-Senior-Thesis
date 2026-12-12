# Certificate issuance integration: 20261016T205028Z-e7f33c

**21/21 issuance cases passed.**
Independent fixture controls: 21 passed.

| Case | Expected | Certificate saved | Verified chain | Outbound port 53 | Result |
|---|---|---|---|---:|---|
| baseline-valid | issue | True | True | 14 | PASS |
| baseline-wrong-name | issue | True | True | 14 | PASS |
| baseline-plaintext | issue | True | True | 14 | PASS |
| strict-valid | issue | True | True | 0 | PASS |
| strict-wrong-name | reject | False | False | 0 | PASS |
| strict-untrusted | reject | False | False | 0 | PASS |
| strict-expired | reject | False | False | 0 | PASS |
| strict-wrong-anchor | reject | False | False | 0 | PASS |
| strict-plaintext | reject | False | False | 0 | PASS |
| strict-backup | issue | True | True | 0 | PASS |
| strict-all-down | reject | False | False | 0 | PASS |
| strict-insecure-sibling | reject | False | False | 0 | PASS |
| strict-missing-proof | reject | False | False | 0 | PASS |
| strict-web-down | reject | False | False | 0 | PASS |
| strict-missing-domain | reject | False | False | 0 | PASS |
| strict-protected-cname | issue | True | True | 0 | PASS |
| strict-cname-escape | reject | False | False | 0 | PASS |
| strict-recovered | issue | True | True | 0 | PASS |
| opportunistic-valid | issue | True | True | 0 | PASS |
| opportunistic-wrong-name | reject | False | False | 0 | PASS |
| opportunistic-plaintext | reject | False | False | 0 | PASS |

Each case uses a new domain, a new Certbot account, a fresh Pebble process, and a restarted resolver.
Authorization reuse is disabled. Successful certificates must verify against that case's current Pebble root.
Rejected orders require an invalid ACME authorization and no certificate, plus DNS/TLS or HTTP evidence explaining the failure.
Private account and website keys stay in runtime/clients and are not copied into these results.
This is an HTTP-01 integration experiment. Static DNS bindings bypass referrals, and the HTTP challenge remains plain HTTP.
No domain-owner Crypto-DV CAA policy or complete Crypto-DV implementation is claimed.
