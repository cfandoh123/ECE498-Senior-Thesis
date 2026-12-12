# ECE 498 authenticated DNS issuance on five EC2 hosts

**Result: pass.** At 07:33:56 UTC on December 4, 2026, the private Pebble CA issued a certificate for `www.lab.test` after a fresh HTTP-01 order. The client verified the server hostname and chain against this run’s Pebble issuing root. The same public chain passed independent OpenSSL verification on the workstation at the issuance time.

## What ran

Five Ubuntu hosts ran in AWS Ohio. Hickory and Pebble shared `10.49.1.10`. The root (`a.root`, `10.49.1.40`), parent (`ns.test`, `10.49.1.41`), and leaf authority (`ns.lab.test`, `10.49.1.53`) each ran CoreDNS 1.12.0. Nginx and Certbot ran on `10.49.1.20`. The test used the private DNS-over-TLS hierarchy and the HTTP-01 challenge. The DNS trust anchor, Pebble’s HTTPS API trust anchor, and its ACME issuing root served separate purposes.

Hickory was built from commit `cd9c3c3374df4efcbbb25d5f28ee5116bcbf241b` with `cargo build --locked -j 2 -p hickory-dns --no-default-features --features recursor,tls-ring` using Rust 1.90. The deployed executable’s SHA-256 was `4664877da36126519fa76ae45d9ae93ce32642403bccb13ef9cb187e8d8f8e63`. The assertion uses the debug build for functional behavior. Logs record the builder and service image digests. [Build record](records/resolver-build.json) · [Resolver connections and build environment](records/resolver-log.json)

## Evidence

| Check | Observation | Record |
|---|---|---|
| DNS identification and resolution | All three names verified under TLS 1.3. Hickory returned `10.49.1.20` for `www.lab.test`. | [DNS preflight](records/dns-preflight.json) |
| Cold-cache issuance path | Hickory restarted before a fresh Certbot account and order. During issuance Hickory logged authenticated DoT connections for all three expected names. | [Capture start](records/second-capture.json) · [Hickory log](records/resolver-log.json) |
| Transport | A local parse of the 130 captured frames counted 10, 30, and 32 outbound TCP/853 packets to the root, parent, and authority respectively. The capture contained zero TCP or UDP port-53 packets in either direction between the resolver and these peers. | [Packet capture](issuance.pcap) · [Server-side counts and CA log](records/transport-and-ca.json) |
| HTTP-01 and issuance | Nginx logged HTTP 200 from Pebble for the challenge token. Pebble logged valid authorization, finalized order `-iBpuACK56oWWILrSG_wxFhQC-toqifhopFCN9w8aIE`, and issued serial `6C2EC77F9DBF5155`. | [Certbot, Nginx, and OpenSSL](records/verified-issuance.json) |
| Trust-anchor control | A second loopback-only resolver on port 5301 ran the same binary and policy with the root server’s trust anchor replaced by the unrelated API CA. It logged `UnknownIssuer` and answered `SERVFAIL` with zero answers. The original resolver still returned the expected address. | [Control result](records/trust-control.json) |

This demonstrates the configured DoT referral path and trust enforcement for this checkout and topology. The control exercised DNS resolution. Only the successful configuration was used for the completed ACME order. This run provides no DoQ, failover, public-CA issuance, or performance measurements.

## Recheck the evidence

The [deployed configuration](config/) includes the three zone files, Corefiles, recursive policy, root hints, and Pebble settings. The exported files matched their on-host SHA-256 hashes. The leaf, intermediate, and issuing root are public certificates. Private keys stayed on their respective lab hosts.

From this folder, OpenSSL can verify the saved chain using the time of the successful run. The recorded packet capture is restricted to traffic on ports 53 and 853 between Hickory and the three authoritative peers. It preserves the first 96 bytes of each frame.

```sh
openssl verify -attime 1796369640 -purpose sslserver -verify_hostname www.lab.test -CAfile root.pem -untrusted intermediate.pem leaf.pem
tcpdump -nn -r issuance.pcap 'port 53'
tcpdump -nn -r issuance.pcap 'src host 10.49.1.10 and tcp dst port 853'
sha256sum -c SHA256SUMS
```

## Setup corrections

The DoT-only build rejected a QUIC-only configuration field. Removing that field let Hickory start. The first ACME order reached Nginx’s old listener and received HTTP 404. Restarting Nginx applied the intended private listener. A test file was then fetched successfully from the resolver before the second, fresh order. Both initial failures are included in the records. [Resolver startup](records/check-resolver.json) · [First order](records/first-order-http404.json) · [Nginx diagnostic](records/http-diagnostic.json)

The existing host stop timers remain scheduled for December 5, 2026. The resolver stops at 2:03 a.m. Eastern and the four supporting hosts stop around 2:20 a.m. Eastern. The evidence in this folder remains available after the instances stop.

