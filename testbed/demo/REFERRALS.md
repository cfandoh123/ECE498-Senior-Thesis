# Authenticated referrals and dependency lookups

This extends the earlier authenticated DoT work beyond direct local customer-zone bindings. Hickory follows actual root → parent → child referrals over authenticated DoT. Nameserver addresses and CNAME targets use the same protection.

## Design and scope

This is the controlled-lab form of Grace's Chapter 5, §5.4.2 (secure channels to parent nameservers), with the curated trust configuration described in §5.3.3. We authenticate the root channel too. The lab does not rely on DNSSEC signing.

The new JSON setting is opt-in:

```json
{
  "authenticated_referrals": true,
  "servers": [
    {
      "name": "ns.root.test",
      "address": "172.31.100.40",
      "protocol": "dot",
      "trust_anchor": "-----BEGIN CERTIFICATE-----\n...actual lab CA certificate...\n-----END CERTIFICATE-----\n"
    }
  ]
}
```

The real generated policy includes every participating endpoint. The example above is incomplete and is not a runnable configuration.

- Every root-hint address must have a configured server identity and CA.
- The `servers` list identifies authenticated endpoints. It does not directly bind customer zones to servers.
- `zones` must be absent or empty in this mode, ensuring that local customer-zone bindings cannot bypass referrals.
- The authenticated parent response identifies the child's nameserver. Its NS name and selected address must match the configured endpoint before Hickory connects.
- An unknown or mismatched endpoint makes that referral fail. The current policy conservatively rejects the referral if any selected glue address is unapproved, even if another address is approved.
- Every resulting server pool requires authentication. Global opportunistic settings cannot permit plaintext.
- Referral records and final answers use the authenticated cache, separate from ordinary responses. Cached pools are safe to share within the resolver because this mode and its policy are immutable.
- Out-of-zone nameserver-address dependencies go through authenticated recursion and CNAME handling. In-bailiwick missing-glue cycles fail if no authenticated address can be obtained; recursion limits bound external dependency cycles.
- CNAME targets are resolved again under authenticated recursion; inline addresses cannot replace that lookup. Revalidated NODATA also removes the original inline address.
- DS queries are sent to the authenticated parent. This does not add DNSSEC signatures or implement a new DNSSEC validator.
- Existing policies behave as before when `authenticated_referrals` is absent or false.

This protects against network attackers altering a channel and against following unconfigured referral identities/addresses. It still trusts the configured servers and CA. A malicious authenticated parent can authorize a different configured child; channel authentication does not make a dishonest parent truthful.

Still outside this implementation: DNSSEC-validated SVCB discovery, `_deleg`/DELEG processing, automatic endpoint/key discovery or rotation, arbitrary public Internet coverage, and all possible DNS dependency mechanisms. The earlier 21-case HTTP-01 integration tested direct local zone bindings. A new six-case integration below tests issuance through this referral mode.

## Verified results — October 16, 2026

- **17/17 DNS cases passed**, with **18/18 independent UDP/TCP controls**.
- **6/6 fresh HTTP-01 issuance cases passed**: two issued verified certificates, four correctly rejected.
- **184 Rust library tests passed**, with five existing tests ignored. TLS-disabled tests, QUIC-enabled recursive tests, builds without Serde, metrics, formatting and whitespace checks also passed.
- All automated packet captures reported zero kernel drops and zero outbound plaintext DNS.

Final evidence:

- DNS: `results/referrals-20261016T214138Z-cd835a/RESULTS.md`
- Issuance: `results/referral-issuance-20261016T214245Z-0048b3/RESULTS.md`

The implementation is now committed and published on
[thesis/authenticated-dot](https://github.com/cfandoh123/hickory-dns/tree/thesis/authenticated-dot)
as nine focused commits ending at `9dbfca1f6`. These experimental results were
captured before publication and retain the full source snapshot and a
`referral-change.patch` showing the extension relative to the earlier code.
The later documentation cleanup preserves executable behavior. The performance
experiment subsequently identified the glueless-backup discovery limitation
described in [the performance runbook](PERFORMANCE.md).

## Isolated setup

Docker project: `ece498-auth-referrals`; subnet: `172.31.100.0/24`.

| Component | Address | Role |
|---|---|---|
| CoreDNS root | .40 | Refers `test` to the parent |
| CoreDNS parent | .41 | Refers customer zones and provider zones to their servers |
| CoreDNS valid leaf | .53 | Answers for `valid.test` |
| CoreDNS wrong-name / untrusted leaf | .54 / .55 | Certificate rejection controls |
| CoreDNS provider | .57 | Resolves the glueless nameserver's address |
| CoreDNS plaintext server | .58 | Plaintext remains reachable while required DoT fails |
| CoreDNS glueless leaf | .60 | Answers for `glueless.test` |
| CoreDNS bad provider | .61 | Invalid certificate on an address dependency |
| Modified Hickory | .30–.33 | Strict, opportunistic-enabled, wrong-root-CA, wrong-parent-CA modes |

CoreDNS is authoritative in this experiment. Hickory is the recursive resolver. The resolver client uses ordinary TCP DNS; Hickory's outbound authoritative connections use DoT.

Existing trusted and rogue CAs and endpoint certificates are reused. OpenSSL creates three additional server certificates (root, parent, glueless leaf), signed with the existing trusted lab CA, without changing previous certificates or the CA serial file. Private keys stay under the WSL runtime directory. This runner needs only Python's standard library.

## Run the demo

From Ubuntu/WSL:

```bash
cd ~/ece498-acme-lab/auth-dot-fixture
python3 -S demo/referrals.py prepare
python3 -S demo/referrals.py run
```

Preparation builds the current resolver, snapshots source changes, creates a separate Docker image and starts the isolated lab. It does not replace the preserved Grace baseline or the prior issuance lab.

Short version:

```bash
python3 -S demo/referrals.py run \
  --case valid --case glueless --case wrong-parent-ca \
  --case cname-insecure-dependency
```

Manual queries after preparation:

```bash
# Actual authenticated referrals: root -> parent -> leaf
dig -r @127.0.0.1 -p 19740 probe.valid.test A +tcp +noall +answer +comments

# Adds authenticated lookup of the nameserver's address at another provider
dig -r @127.0.0.1 -p 19740 probe.glueless.test A +tcp +noall +answer +comments

# Parent authentication fails, so the child must not be contacted
dig -r @127.0.0.1 -p 19743 probe.valid.test A +tcp +noall +answer +comments
```

Expected: the first two return `NOERROR` and `192.0.2.20`; the last returns `SERVFAIL`. Manual queries can use cached results. The automated runner restarts the selected resolver before each case to clear caches and connections.

Stop only this lab:

```bash
python3 -S demo/referrals.py stop
```

## Certificate issuance through referrals

After preparing the referral lab, add its separate Pebble CA and Nginx web server:

```bash
python3 -S demo/referral_issuance.py prepare
python3 -S demo/referral_issuance.py run
```

This reuses the earlier issuance runner's packet decoder, capture helpers and ACME-log parser. It does not change the original issuance experiment. The new CA listens at localhost port **19810**, its management endpoint at **19850**, and Nginx at **19880**. DNS records under `*.issuance` point to Nginx at `172.31.100.20`; the earlier `probe` records still return `192.0.2.20`.

| Request | Expected result |
|---|---|
| Valid root → parent → leaf | Certificate issued |
| Valid chain with an extra nameserver-address lookup | Certificate issued |
| Wrong CA for the parent | Rejected before contacting the child |
| Wrong leaf certificate name | Rejected |
| Leaf only offers plaintext | Rejected |
| Wrong certificate on the nameserver-address dependency | Rejected before contacting the child |

Every case uses a fresh hostname, Certbot account, Pebble process and issuing root, and a restarted resolver. Pebble authorization reuse is disabled and its actual resolver setting is checked. Success requires an HTTP proof fetch, a valid ACME order, and a certificate chain verified with that case's current CA root. Failure requires an invalid authorization, no certificate, a captured DNS SERVFAIL, the expected TLS error and no HTTP proof fetch. Both outcomes require TLS traffic at the expected hops and no outbound port-53 traffic.

The HTTP-01 challenge itself still uses HTTP. This demonstrates the DNS part of issuance protection; it is not complete Crypto-DV.

## What is tested

Seventeen cases cover the complete authenticated chain, glueless resolution, CNAME resolution, certificate failures at different hops, an insecure CNAME dependency, wrong referral names/addresses, an invalid address-provider certificate, unavailable parents/roots, opportunistic mode, and recovery.

Each case requires the expected DNS result, TLS traffic to the expected hops, zero outbound port-53 packets, no traffic to explicitly forbidden endpoints, and zero capture kernel drops. Certificate rejection cases additionally require the actual name or issuer error in resolver logs. Modified parent responses test name/address rejection; this is not an on-path attack emulator.

Eighteen independent UDP/TCP DNS controls show that authoritative servers, including insecure alternatives, are reachable. Results retain queries, resolver logs, packet captures, source snapshot, image/binary hashes, policies and public certificates. Private operational keys are not copied into results. The source snapshot may contain the repository's explicitly public, test-only Rust TLS key.

Rust regression tests additionally cover ordinary-cache isolation, unrelated referral records, CNAME inline data, DS parent routing and feature compatibility.

Evidence is saved in `results/referrals-<UTC timestamp>-<suffix>/RESULTS.md`.
