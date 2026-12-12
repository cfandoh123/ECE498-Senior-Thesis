# Authenticated DNS-over-QUIC issuance on AWS

**Fresh issuance passed.** On December 4, 2026 at 12:58:53 UTC (7:58:53 a.m. Eastern), the private Pebble CA issued certificate serial `2FE4A92385CB834F` for `www.lab.test` using a fresh Certbot account, HTTP-01 order, and cold Hickory resolver. A later lookup on the running resolver failed after delegation cache expiry. Restarting the resolver with the same configuration restored service.

## What this run established

| Check | Result | Evidence |
|---|---|---|
| Code under test | Clean tracked tree at `cd9c3c3374df4efcbbb25d5f28ee5116bcbf241b`, Rust 1.90 debug build, locked dependencies, features `recursor,dnssec-ring,quic-ring`. Deployed executable SHA-256 `369e8417e7156bd93cbea71b59bc4eab27a2da78a7e939a7ed13337dbf970b65`. | [Build and preflight](records/build-preflight.json) |
| Authenticated recursion | During issuance Hickory recorded authenticated DoQ connections for `a.root`, `ns.test`, and `ns.lab.test`. The three CoreDNS hosts used their existing private addresses, DNS certificates, and zone contents. | [Hickory and Pebble logs](records/transport.json) · [Authority configs](records/authorities.json) · [Resolver policy](config/servers.json) |
| Transport | The 188-frame issuance capture includes 16, 46, and 50 outbound UDP/853 packets to the root, parent, and authority. Zero packets used TCP/853 or TCP/UDP port 53 between the resolver and these peers in either direction. | [Issuance capture](issuance.pcap) · [Local recount](records/workstation-checks.txt) |
| HTTP-01 and certificate | Pebble used the dedicated resolver on 127.0.0.1:5302. The web host returned HTTP 200 for the current challenge. The CA authorized and finalized the fresh order. OpenSSL verified the hostname, server purpose, and chain on the client and independently on the workstation. | [Certbot and Nginx](records/new-order.json) · [CA and transport](records/transport.json) · [Public leaf](leaf.pem) |
| Wrong root trust anchor | An isolated copy of the resolver policy changed only the root DNS server’s trust anchor. It logged `UnknownIssuer` and returned `SERVFAIL` with zero answers. Its capture shows two outbound UDP/853 packets to the root and zero observed fallback packets. This was a DNS lookup control. | [Control policy](config/control-servers.json) · [Control log](records/control-recheck.json) · [Control capture](control.pcap) |

## Follow-up observation

In the first control attempt, DNS rejection was visible in the journal but the capture did not record the outbound packets. A second run used immediate packet capture and a flush delay. Its authentication and transport checks passed. The command then exited with status 1 on a **separate recheck of the correctly configured resolver**. That process logged an expired delegation pool and a QUIC timeout to the root and returned `SERVFAIL` again on a diagnostic query. A process restart with the same policy returned `10.49.1.20` and logged authenticated connections to all three authorities. The cause of the timeout remains open. [Initial attempt](records/trust-control.json) · [Diagnostic query and journal](records/restore-check.json) · [Fresh-process recovery](records/fresh-positive.json)

## Verification and lab state

Both captures use a 96-byte snapshot length on the resolver’s lab interface and filter on the three authoritative addresses and ports 53 and 853. Packet counts alone do not identify a TLS peer. The authenticated connection logs and trust control provide that evidence. This was a functional experiment. No performance or failover measurements were taken.

The captures, exported configs, and public certificate files matched their on-host hashes. The overall manifest covers the local evidence files. From this directory:

```sh
sha256sum -c SHA256SUMS
openssl verify -attime 1796389140 -purpose sslserver -verify_hostname www.lab.test -CAfile root.pem -untrusted intermediate.pem leaf.pem
tcpdump -nn -r issuance.pcap 'port 53 or tcp port 853'
tcpdump -nn -r control.pcap 'port 53 or tcp port 853'
```

The experiment used the five existing Ohio hosts and a temporary access rule for the web client to reach the separate Pebble instance on TCP/14001. The rule was revoked and the experimental CA and resolver were stopped after verification. The earlier DoT resolver and CA were healthy at cleanup. The existing host stop timers remain in place. [Cleanup check](records/finish.json)
