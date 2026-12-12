# Authenticated DoQ failover with the retry-budget fix

On December 4, 2026, the Ohio ECE 498 lab repeated the seven-second handoff from the [original trial](../aws-failover-20261204-session1/README.md). The patched resolver returned the uncached A record from the authenticated backup while the primary's DoQ listener was offline.

| Observation | Original trial | Patched trial |
|---|---|---|
| Baseline, primary serving | 10.49.1.20 in 622 ms | 10.49.1.20 in 320 ms |
| Handoff, same resolver process within each trial | SERVFAIL in 5.008 s | NOERROR, 10.49.1.20 in 2.510 s |
| Backup authority log during handoff | NS query | NS and A queries, both answered |

The patched process ran as PID 13606 for both queries. The primary stopped at 17:01:41.098 UTC. At 17:01:44.022 UTC the resolver authenticated ns2.lab.test over DoQ. For the A lookup, it selected the offline primary at 17:01:44.023368, selected the backup 2.501021 seconds later, and logged a successful answer at 17:01:46.527470. The primary restarted at 17:01:53.136. This was one timed, warm-resolver DNS handoff. The original trial's idle-root and ACME cases were outside this repeat.

The deployed binary at `/usr/local/bin/ece498-hickory-doq` and the executable of PID 13606 had SHA-256 `ea2bdb302874cc545152cb15816896f5584384b4cdc2319be5e24aa0278bedf6`. The build used revision `cd9c3c3374df4efcbbb25d5f28ee5116bcbf241b` with the [retry patch](retry-budget.patch), the original locked dependencies and the earlier Rust image digest. The hashes of the resolver config, endpoint policy and root hints matched the archived original fixtures.

The previous executable is available at `/usr/local/bin/ece498-hickory-doq-prev-5f49b61f`. The temporary test resolver and backup listener stopped. The original parent and primary listeners resumed, the standard resolver service was active, and all four participating hosts reported active shutdown timers.

## Evidence

- [Build](build-i-0341ebaee4f783a99.json) and [installation](deploy-i-0341ebaee4f783a99.json)
- [Client results, PID and executable hash](handoff-i-0341ebaee4f783a99.json)
- [Primary outage timestamps](handoff-i-0e71afe66b16976c6.json) and [backup authority responses](handoff-i-02088f85b84e4db2f.json)
- [Full resolver journal](resolver.log), SHA-256 `45e48a580615f423865a40e4b6d4df45e128e7aa42052a2da7fb0e93b9cb2c8b`, verified against the [remote digest](verify-i-0341ebaee4f783a99.json)
- [Test commands and schedule](handoff-request.json) and [local regression results](../aws-failover-20261204-diagnosis/retry-budget-tests.json)
