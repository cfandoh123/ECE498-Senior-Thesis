# Authentication fixture results: 20261016T150226Z-75d882

Fixture checks: **23/23 passed**.

These checks validate the test fixture and independent clients. They do not show Hickory enforcement.

| Check | Result | Expected |
|---|---|---|
| valid-udp | PASS | plaintext authoritative answer available |
| valid-tcp | PASS | plaintext authoritative answer available |
| valid-authenticated-dot | PASS | accept |
| wrong-name-udp | PASS | plaintext authoritative answer available |
| wrong-name-tcp | PASS | plaintext authoritative answer available |
| wrong-name-authenticated-dot | PASS | hostname |
| wrong-name-encryption-only-control | PASS | DNS works over TLS when verification is explicitly disabled (control only) |
| untrusted-udp | PASS | plaintext authoritative answer available |
| untrusted-tcp | PASS | plaintext authoritative answer available |
| untrusted-authenticated-dot | PASS | issuer |
| untrusted-encryption-only-control | PASS | DNS works over TLS when verification is explicitly disabled (control only) |
| expired-udp | PASS | plaintext authoritative answer available |
| expired-tcp | PASS | plaintext authoritative answer available |
| expired-authenticated-dot | PASS | expired |
| expired-encryption-only-control | PASS | DNS works over TLS when verification is explicitly disabled (control only) |
| secondary-udp | PASS | plaintext authoritative answer available |
| secondary-tcp | PASS | plaintext authoritative answer available |
| secondary-authenticated-dot | PASS | accept |
| plaintext-udp | PASS | plaintext authoritative answer available |
| plaintext-tcp | PASS | plaintext authoritative answer available |
| plaintext-authenticated-dot | PASS | no_tls |
| valid-server-wrong-client-anchor | PASS | issuer |
| authenticated-nxdomain | PASS | authenticated NXDOMAIN remains a normal DNS response |

## Unchanged Grace branch

Policy load confirmed in logs: **True**.

| Endpoint | DNS answer | Outbound port 53 packets | Outbound port 853 packets |
|---|---|---|---|
| valid | True | 3 | 0 |
| wrong-name | True | 3 | 0 |
| untrusted | True | 3 | 0 |
| expired | True | 3 | 0 |
| secondary | True | 3 | 0 |
| plaintext | True | 3 | 0 |

A successful answer with port 53 traffic despite the loaded required-DoT policy is an observed security gap.
The TLS certificates are not tested by Hickory when it uses plaintext DNS.

## Evidence

- summary.json: complete results and commands
- checks.csv: fixture test matrix
- hickory-baseline.pcap: capture from the Hickory network namespace
- capture-log.json: capture status and packet-drop counters
- baseline-observations.json: measured baseline transport behavior
- hickory-log.json and server-logs.json: resolver and authoritative logs
- manifest.json and binary-sha256.json: image/certificate/binary identities

No Hickory source edits, enforcement tests, issuance tests, or performance claims are part of this run.
