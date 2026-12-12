# Authenticated DoQ failover on AWS — December 4, 2026

**Result: mixed.** During a controlled outage of the primary authority’s DoQ listener, a fresh Hickory process discovered and authenticated the backup through the parent delegation and completed private ACME HTTP-01 issuance. An already-running resolver failed to answer an uncached A query during the handoff, including in a timed trial where it authenticated the backup successfully.

## Results

| Phase | Observation |
|---|---|
| Primary-only baseline | `before.lab.test` returned `10.49.1.20`. Hickory logged authenticated DoQ connections to the root, parent and primary `ns.lab.test` at `10.49.1.53`. [Baseline](records/baseline.json) |
| Established process after an idle interval | With the backup listener ready and the primary listener stopped, `after.lab.test` returned SERVFAIL. The journal showed an upstream QUIC timeout while resolving `test. NS`. [Outage query](records/outage-query.json) |
| Fresh process, primary offline | Pebble validated a fresh HTTP-01 order for `www.lab.test`. The backup authority served the A lookup and the web host logged HTTP 200. Certificate serial `19F5C965D0786B71` verified on the client and independently on the workstation at the time of issuance. [Issuance](records/fresh-order.json) · [Backup authority](records/backup-evidence.json) · [CA and resolver logs](records/outage-record.json) |
| Timed handoff, same resolver process | PID 12114 resolved `before.lab.test` through the primary. The backup started, then the primary listener stopped. Seven seconds after the first query began, the same PID queried the uncached `after.lab.test`. Hickory authenticated `ns2.lab.test` and the backup logged an NS query. The client A request ultimately returned SERVFAIL in 5.008 seconds. [Full resolver record](records/timed-resolver.json) · [Timed host transitions](records/timed-hosts.json) |
| Primary recovery | After restoring the primary and stopping the backup, a fresh resolver returned `10.49.1.20` for `recovery.lab.test` through the authenticated primary. This verifies recovery with a fresh process. [Recovery query](records/recovery.json) |

The running-process failure is a limitation observed in these trials. The logs identify the timed-out request; they do not establish the underlying cause. The test used a delegation with nameserver address records supplied by the parent. Glueless discovery, uninterrupted failback, DoT failover and repeated-trial reliability remain outside this result.

## Setup and evidence

The six existing EC2 hosts ran in Ohio. The parent advertised the two authorities; the primary and backup served zone files with matching SHA-256 hashes. The backup certificate named `ns2.lab.test` and used the private DNS CA. The active resolver policy named four approved DoQ endpoints. The source checkout reported revision `cd9c3c3374df4efcbbb25d5f28ee5116bcbf241b`; the deployed resolver executable reported SHA-256 `5f49b61f4ef314473f918f0e1f6b5a4b1e79f015362e2f44079edc8ca4804d19`. This run used the installed executable. [Zone configuration](records/zone-fixtures.json) · [Policy](servers.json) · [Binary and checkout](records/ca-check.json)

The [219-frame packet capture](outage.pcap) covers the initial outage query and fresh order, before the timed handoff trial. The capture was filtered to ports 53 and 853 between the resolver and the four authoritative peers, with 96 bytes per frame. Workstation parsing confirmed 17 outbound UDP/853 packets to the root, 48 to the parent, 14 to the offline primary, and 59 to the backup. Transmissions to the offline primary represent attempts. The capture contained zero port-53 or TCP/853 packets. The resolver journal independently identified the authenticated backup by name. [Workstation verification](records/workstation-verification.txt)

To verify from the evidence directory:

```sh
sha256sum -c SHA256SUMS
openssl verify -attime 1796399400 -purpose sslserver -verify_hostname www.lab.test -CAfile root.pem -untrusted chain.pem leaf.pem
tcpdump -nn -r outage.pcap 'port 53 or tcp port 853'
```

The original parent and primary DoQ listeners were restored, the DoT listeners remained available, and the temporary resolver and backup listener were stopped. The existing EC2 stop timers were preserved. [Listener restoration](records/restore-listeners.json) · [Backup cleanup](records/backup-stop.json)
