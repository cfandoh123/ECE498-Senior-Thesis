# DNS performance and availability — local pilot

All modes use the same optimized Hickory binary, root/parent/leaf hierarchy, TTLs, cache sizes, logging and CPU/memory limits.
These are measurements on one Windows/WSL/Docker laptop, not Internet-scale or production performance claims.

Run settings: {'quick': False, 'rate_qps': 200, 'duration_seconds': 8, 'repeats': 3, 'cold_repeats': 9, 'seed': 498, 'sample_interval_seconds': 0.25}.

| Workload | Mode | Median response ms | Median trial p95 ms | Resolver CPU ms / 1,000 attempts | Resolver mean MiB | Sampled peak MiB |
|---|---|---:|---:|---:|---:|---:|
| cold | plaintext | 10.060 | 12.272 | — | 2.37 | 3.29 |
| cold | opportunistic | 16.068 | 20.253 | — | 2.38 | 3.44 |
| cold | authenticated | 16.332 | 22.888 | — | 2.49 | 3.85 |
| cached | plaintext | 1.260 | 1.852 | 364.49 | 2.58 | 2.66 |
| cached | opportunistic | 1.280 | 1.922 | 377.92 | 2.41 | 2.89 |
| cached | authenticated | 1.268 | 1.898 | 369.19 | 2.40 | 3.14 |
| unique | plaintext | 2.290 | 3.787 | 1267.26 | 5.22 | 7.39 |
| unique | opportunistic | 2.058 | 3.306 | 1023.97 | 5.22 | 7.57 |
| unique | authenticated | 2.057 | 3.327 | 1051.81 | 5.27 | 7.27 |

Each warm result is the median across repeated trials, not a pooled percentile. Cold p50/p95 are calculated across independent first lookups; their resource windows are too short for a useful CPU comparison.
Memory is container usage minus inactive file cache, sampled every approximately 250 ms. It is not process RSS or a guaranteed instantaneous peak. CPU counters measure gross container CPU time during the enclosing measurement window; idle overhead is not subtracted and 100% means one logical core.
The CSV also records combined DNS-server CPU and memory. Raw query samples, Docker counters and generator scheduling lag are retained.
Capture runs are separate from timed trials. Opportunistic encryption can mix plaintext discovery and TLS; it does not authenticate server certificates.

| Failure scenario | Mode | Correct answers | SERVFAIL | Timeouts | Expected behavior matched |
|---|---|---:|---:|---:|---|
| healthy | plaintext | 6/6 | 0 | 0 | True |
| healthy | opportunistic | 6/6 | 0 | 0 | True |
| healthy | authenticated | 6/6 | 0 | 0 | True |
| bad-certificate | plaintext | 6/6 | 0 | 0 | True |
| bad-certificate | opportunistic | 6/6 | 0 | 0 | True |
| bad-certificate | authenticated | 0/6 | 6 | 0 | True |
| tls-off | plaintext | 6/6 | 0 | 0 | True |
| tls-off | opportunistic | 6/6 | 0 | 0 | True |
| tls-off | authenticated | 0/6 | 6 | 0 | True |
| primary-down-backup | plaintext | 6/6 | 0 | 0 | True |
| primary-down-backup | opportunistic | 6/6 | 0 | 0 | True |
| primary-down-backup | authenticated | 0/6 | 6 | 0 | False |
| all-down | plaintext | 0/6 | 6 | 0 | True |
| all-down | opportunistic | 0/6 | 6 | 0 | True |
| all-down | authenticated | 0/6 | 6 | 0 | True |

Rejecting a bad certificate or refusing plaintext is an intentional security result, not an implementation defect. The availability table measures answers under each condition; it does not estimate long-term uptime.
All failures use fresh names and a restarted resolver to avoid cached answers masking outages. The backup scenario has two configured approved servers.
Limitations: local network with no WAN delay/loss, one laptop, shared host background load, small samples, fixed offered rate, and no saturation/maximum-throughput, continuous recovery-time or certificate-issuance latency claim. Do not generalize CPU/memory differences below measurement noise.

## Availability finding

Authenticated address discovery stops at the failed first NS dependency before trying the reachable backup.
Direct DNS and independent CA/name-verified TLS controls confirm the backup is available. The earlier direct-binding failover experiment bypassed this address-discovery path.
This is a limitation of the current authenticated-referral dependency handling. A follow-up fix should try other authenticated NS candidates and fail closed only when no complete authenticated path succeeds. The measured resolver source was kept unchanged.
