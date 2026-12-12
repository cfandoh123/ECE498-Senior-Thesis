# Certificate issuance through authenticated referrals

**6/6 cases passed.**

| Case | Expected | Certificate saved | Chain verified | Plaintext packets | Result |
|---|---|---|---|---:|---|
| valid | issue | True | True | 0 | PASS |
| glueless | issue | True | True | 0 | PASS |
| wrong-parent | reject | False | False | 0 | PASS |
| wrong-leaf | reject | False | False | 0 | PASS |
| plaintext | reject | False | False | 0 | PASS |
| bad-dependency | reject | False | False | 0 | PASS |

Each request has a fresh domain, account, Pebble CA process and empty resolver caches.
Successful orders require a verified certificate chain and HTTP proof. Rejections require an invalid authorization, no certificate, a DNS SERVFAIL and the expected TLS failure.
All cases require TLS traffic to the listed referral/dependency hops and zero outbound plaintext DNS. Packet captures require zero kernel drops.
This is HTTP-01 issuance through a curated authenticated DNS hierarchy; it does not implement signed SVCB/DELEG discovery, DNSSEC record signing or full Crypto-DV.
Private operational keys stay in runtime/clients. Repository TLS test keys in source-extra are explicitly public test fixtures.
