# Authenticated referral tests

**17/17 checks passed; 18/18 independent controls passed.**

| Case | DNS result | Plaintext packets | Result |
|---|---|---:|---|
| valid | NOERROR | 0 | PASS |
| glueless | NOERROR | 0 | PASS |
| cname | NOERROR | 0 | PASS |
| cname-insecure-dependency | SERVFAIL | 0 | PASS |
| wrong-leaf-name | SERVFAIL | 0 | PASS |
| untrusted-leaf | SERVFAIL | 0 | PASS |
| plaintext-leaf | SERVFAIL | 0 | PASS |
| wrong-referral-address | SERVFAIL | 0 | PASS |
| wrong-referral-name | SERVFAIL | 0 | PASS |
| bad-address-dependency | SERVFAIL | 0 | PASS |
| wrong-root-ca | SERVFAIL | 0 | PASS |
| wrong-parent-ca | SERVFAIL | 0 | PASS |
| parent-unavailable | SERVFAIL | 0 | PASS |
| root-unavailable | SERVFAIL | 0 | PASS |
| opportunistic-valid | NOERROR | 0 | PASS |
| opportunistic-no-downgrade | SERVFAIL | 0 | PASS |
| recovered | NOERROR | 0 | PASS |

Each case restarts Hickory and requires a separate capture with zero kernel drops.
Successful cases require TLS traffic to root, parent and leaf; glueless cases also require the nameserver provider.
No customer-zone local bindings are used. Server identities, addresses and CA roots are curated locally.
Wrong referral identity/address cases are altered test-parent responses, not an on-path attack emulator.
This implements controlled authenticated channel traversal, not signed SVCB/DELEG discovery or DNSSEC record signing.
These are DNS-level tests; the previous HTTP-01 integration remains separate.
