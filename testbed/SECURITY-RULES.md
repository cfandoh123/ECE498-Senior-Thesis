# Security rules for the authenticated-DoT implementation

October 16 referral extension: the optional `authenticated_referrals` mode
authenticates root, parent and child channels and follows real referrals. It
requires configured endpoint identities and addresses and rejects local zone
bindings in the same policy. Address dependencies, CNAME targets and DS parent
queries keep the same protection. See [the referral runbook](demo/REFERRALS.md).
This is a controlled hierarchy, not automatic signed SVCB/DELEG discovery. The
original endpoint and binding experiments described below retain their original
scope.

Date: October 9, 2026

Status: Design contract for implementation. The unchanged Grace branch does not enforce these rules.

October 16 implementation update: the modified branch implements endpoint
authentication and static zone enforcement, including approved secure failover,
typed security errors, response-cache separation and trust-aware connection reuse.
See [the enforcement runbook](demo/ENFORCEMENT.md) for policy syntax and tests.
Trusted local bindings bypass parent referrals. Fresh HTTP-01 ACME integration
now passes the [issuance matrix](demo/ISSUANCE.md), including authentication
rejection, downgrade prevention and approved failover. Dynamic authenticated
delegation, full-path dependency discovery and complete Crypto-DV remain separate work.

## Scope and trust assumptions

The first implementation protects the connection from Hickory's recursive resolver to a configured authoritative DNS endpoint. DoT is the initial protocol; DoQ is deferred.

The attacker may observe, redirect, modify, inject, or drop network traffic. The resolver, its local policy file, trusted private keys, and authoritative server software are not compromised. Availability under deliberate traffic blocking is not guaranteed.

Policy and CA certificates are supplied out of band. A TLS certificate authenticates the configured nameserver identity. It does not, by itself, prove that the nameserver is authorized for the queried zone: that also requires an authenticated delegation or a trusted local zone-to-server binding.

The first fixture leaves root and TLD referrals in plaintext. Its claims are limited to independent endpoint authentication and characterization of the unchanged Hickory policy path. It is not a full-path DNS security demonstration.

## Required endpoint authentication

1. Preserve the nameserver's DNS name, expected TLS identity, endpoint address/port, required transport, and trust policy throughout resolver construction.
2. Use the configured CA trust anchor rather than silently trusting all public Web PKI roots. In this initial mode the anchor is a CA certificate, not an exact leaf-certificate pin.
3. Require a valid certificate chain, matching DNS SAN, valid leaf-certificate dates, acceptable TLS algorithms, and proof of the matching private key.
4. Do not use `insecure_skip_verify` or the opportunistic verifier for strict connections.
5. Reject missing/malformed trust material, conflicting policy entries, invalid TLS names, and unsupported required transports at startup.
6. Make policy immutable for the first version; restart with fresh connection and response caches when changing it.

## Transport and retry decisions

| Condition | Required result after enforcement is implemented |
|---|---|
| Valid certificate, expected identity, configured issuer | Accept the authenticated DoT answer |
| Wrong identity, wrong issuer, or expired certificate | Reject that endpoint |
| DoT unavailable but UDP/TCP DNS available | No plaintext fallback to the protected endpoint |
| Another approved authenticated endpoint works | Retry it and permit success |
| All approved authenticated endpoints fail | Return SERVFAIL after bounded attempts/timeouts |
| Secure endpoint fails but an insecure sibling responds | Do not use the insecure sibling for a strict zone |
| Valid authenticated NXDOMAIN or NODATA | Preserve the DNS result; do not treat it as a TLS failure |
| Unlisted server outside required scope | Preserve ordinary behavior, label it unprotected |
| Required scope has no approved endpoint | Fail; absence must not silently disable the requirement |

The strict-zone requirement must come from trusted configuration or authenticated delegation metadata. Merely checking whether the currently received, potentially forged NS list happens to contain a listed server is insufficient. Removing a listed server from a plaintext referral must not be presented as a solved attack in milestone A.

Filter eligible servers before parallel selection or retries. Persist the requirement for the lookup across timeouts, retry ordering, and CNAME/dependency traversal. A security failure must not be swallowed as "no zone cut found."

## Cache and status rules

- A connection-cache key must distinguish protocol, port, server identity, and trust policy, in addition to IP address.
- A weak or opportunistic connection must not be reused for a strict query.
- Do not satisfy a newly strict experiment from a previously insecure response cache. The initial fixture uses isolated resolver instances and restarts.
- A previously authenticated, still-valid cached DNS answer may legitimately avoid a new handshake. Use fresh names/empty caches when testing live certificate failure.
- DoT authentication is not DNSSEC validation. Do not set the DNS AD bit solely because transport authentication succeeded.
- Keep DNSSEC trust anchors and TLS CA certificates conceptually and programmatically distinct.

## Evidence and acceptance rules

Use an independently verified TLS client before testing the resolver. Every invalid-certificate fixture must still answer plaintext DNS, and must answer encrypted DNS when verification is explicitly disabled. This distinguishes intentional authentication rejection from a broken server.

Require the expected failure reason: hostname mismatch, untrusted issuer, or expiry. A generic timeout is not sufficient evidence for a certificate-negative control.

For downgrade tests, keep UDP and TCP port 53 reachable at the protected endpoint. Capture Hickory's outgoing packets and verify no plaintext DNS is sent once enforcement is implemented. Retain command exit codes, DNS answers, TLS error categories, server/resolver logs, certificate fingerprints, image/binary identifiers, and packet-drop statistics.

Report current baseline acceptance over port 53 as a security gap, not a successful authentication test. Do not claim secure server failover, authenticated referrals, ACME security, or performance results until those separate tests have been performed.

## Later implementation acceptance matrix

- Valid DoT succeeds.
- Wrong hostname, wrong issuer, expired certificate, and wrong client trust anchor fail.
- DoT-down/plaintext-up fails without any plaintext query to the protected endpoint.
- A second approved secure nameserver permits failover.
- A plaintext sibling cannot rescue a strict-zone lookup.
- Cache entries do not cross incompatible identities or trust policies.
- Malformed policy fails startup.
- Strict requirements prevail even when opportunistic mode is enabled elsewhere.
- Valid authenticated negative DNS responses remain valid negative responses.
- Unlisted nameservers remain explicitly outside milestone A's security claim.

## References

- [Pinned Grace implementation](https://github.com/gcimaszewski/hickory-dns/tree/c8dcdf866aa76dc21adeadb56f9428e366bf09bb)
- [RFC 9539: opportunistic recursive-to-authoritative encryption](https://www.rfc-editor.org/rfc/rfc9539.html)
- [CoreDNS TLS configuration](https://coredns.io/plugins/tls/)
