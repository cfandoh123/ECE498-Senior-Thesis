# Performance findings

Changes below compare matching repetition numbers against plaintext. Positive latency/CPU values mean more cost; negative values mean less in this run. These are descriptive measurements, not statistically established effects.

| Workload | Mode | Median latency change | Range across pairs | Median CPU change | Memory difference MiB |
|---|---|---:|---|---:|---:|
| cold | opportunistic | +55.0% | -2.7% to +165.1% | — | +0.13 |
| cold | authenticated | +80.9% | +1.5% to +147.7% | — | +0.28 |
| cached | opportunistic | +1.5% | +1.0% to +1.6% | +3.1% | -0.24 |
| cached | authenticated | -0.7% | -0.9% to +1.5% | +0.8% | -0.23 |
| unique | opportunistic | -11.1% | -11.1% to -9.9% | -19.0% | -0.00 |
| unique | authenticated | -11.0% | -11.3% to -7.7% | -16.1% | +0.16 |

## Measurement checks

- Completed 45/45 timed trials.
- Healthy queries: 28827/28827 correct answers.
- Warm trials reaching at least 95% of the offered rate: 18/18.
- Warm trials with p95 generator scheduling lag below 5 ms: 18/18.
- Resolver CPU throttling: 0.000 ms across the warm measurement windows.
- Availability expectations matched: 14/15 profile/scenario combinations.

The 95%-rate and 5-ms scheduling checks are diagnostic thresholds, not proof of an unbiased or saturated benchmark. Raw per-query scheduling delays and per-container throttling counters remain available.

The cold sample is small and warm comparisons have only the recorded repetition count. Ranges show variability rather than confidence intervals. Shared-laptop scheduling, Docker networking, background work and the resource sampler can affect results.
Cold recursion/connection setup and warm connection reuse are different workloads. A warm TLS result can be similar to, or faster than, UDP on this local setup; it must not be presented as a general Internet performance claim.

## Availability limitation

With the primary paused, authenticated-referral resolution stopped at the primary nameserver-address dependency rather than trying the reachable, independently authenticated backup. The other two profiles returned answers. This needs a follow-up resolver fix and a rerun of the affected scenario.
Certificate rejection and refusing plaintext are intentional security behavior. They must be reported separately from the backup-discovery limitation.
