# DNS performance and availability measurements

This experiment measures the cost of the implemented DNS security modes. It uses a separate Docker lab and leaves the previous correctness and certificate-issuance experiments intact.

## Completed local run — October 16, 2026

The full run completed **45/45 timed trials** with **28,827/28,827 healthy requests** returning the expected answer. All 18 warm trials achieved at least 95% of the offered 200 queries/second, p95 generator scheduling lag was below 5 ms in every warm trial, and resolver CPU throttling was zero in those windows.

| Profile | First lookup median | New-name median with reused connections | Resolver CPU seconds / 1,000 new-name requests | Resolver mean working set for new names |
|---|---:|---:|---:|---:|
| Plaintext | 10.06 ms | 2.29 ms | 1.27 s | 5.22 MiB |
| Opportunistic | 16.07 ms | 2.06 ms | 1.02 s | 5.22 MiB |
| Authenticated | 16.33 ms | 2.06 ms | 1.05 s | 5.27 MiB |

Cached-answer medians were 1.26, 1.28 and 1.27 ms respectively. Cold setup is visibly more expensive here; reused TLS connections were efficient in this local workload. The small sample and local networking do not establish an Internet-wide speed advantage or a negligible resource cost at scale.

Availability matched **14/15** profile/scenario expectations. The exception was authenticated backup discovery: it returned six SERVFAIL responses despite a reachable, independently verified backup. This is disclosed below and in the results; it is not marked as a passed failover test.

Evidence: `results/performance-20261016T215506Z-af5ce6/RESULTS.md`, with paired comparisons and quality checks in `FINDINGS.md`. The earlier short pilot is a separate record and is not mixed into these numbers.

## Comparison

All three profiles run the **same optimized release binary** of the modified Hickory checkout:

| Profile | Outbound DNS behavior |
|---|---|
| Plaintext | Ordinary UDP/TCP; opportunistic encryption disabled; no endpoint policy |
| Opportunistic | TLS probing enabled; certificate authentication not required; plaintext allowed |
| Authenticated | Required DoT at root, parent and leaf; names and CAs verified; real referrals; no plaintext fallback |

The strict profile includes both TLS and its authentication/enforcement logic. The measurements do not isolate cryptographic computation alone. The original Grace debug binary is not used as a performance baseline because comparing different build profiles would confound the result.

The profiles share root, parent, primary and backup CoreDNS servers, DNS records, 300-second TTLs, 4,096-entry NS caches, 16,384-entry response caches, 300 ms connection budgets, two resolver workers and error-only resolver logging. No profile has a direct customer-zone binding. CoreDNS query logging is disabled in this lab.

Docker project: `ece498-performance`, subnet `172.31.101.0/24`. The resolver limit is two CPUs and 512 MiB; each authoritative server has one CPU and 256 MiB. Those are limits, not reserved or dedicated cores.

## Workloads

1. **Cold first lookup:** restart the DNS servers and resolver, then time one previously unused name. Default: nine independent first lookups per profile. This includes recursion and connection setup; it is not pure TLS-handshake latency. Process startup and policy parsing finish before the query timer starts and are not timed.
2. **Cached answer:** restart, warm connections and prime one answer, then repeatedly request that answer. Default: three eight-second trials per profile at 200 offered queries/second.
3. **New names, reused connections:** restart and warm the resolver, then query distinct wildcard names. This avoids final-answer cache hits while allowing delegation caches and connections to be reused. Default: three eight-second trials per profile at the same offered rate.

Profile order is randomized within each repetition using a recorded seed. Each profile receives the same names and rate. The full run has **45 timed trials and 28,827 healthy query attempts**, plus transport-audit and warm-up traffic. Warm-up queries are excluded from reported timing/resource windows. The full run takes several minutes because it restarts services between trials.

Cold means empty resolver caches and fresh connections, not a flushed operating-system page cache. The two multi-server conditions pause the primary alone or both servers; the all-down case queries the single-server `valid.test` zone, while backup discovery queries `multi.test`.

The standard-library Python driver sends UDP DNS directly and validates the response ID, question, status and expected address. It does not start `dig` for each timed request. It schedules requests at a fixed offered rate, allows at most 32 in flight, and saves both service latency and latency from the intended schedule. Scheduling lag is retained so generator delays are visible. This is a fixed-rate comparison, not a maximum-throughput test.

The client-to-Hickory hop is ordinary UDP over localhost's Docker port mapping. Only the outbound authoritative transport differs between profiles.

## Measurements

| Quantity | How it is measured |
|---|---|
| Latency | Monotonic time from starting a client request to receiving and checking its DNS response |
| Tail latency | p95/p99 of successful requests in each trial; raw samples retained |
| Success rate | Correct expected A answers divided by all attempts; SERVFAIL and client timeout counted separately |
| Resolver CPU | Docker cumulative CPU-time counter difference for Hickory, reported as CPU ms per 1,000 attempts and percent of one core |
| DNS-server CPU | The same counters, separately for root, parent, primary and backup; also summed |
| Memory | Docker container usage minus inactive file cache, sampled approximately every 250 ms; baseline, mean, end and sampled peak retained |
| Network bytes | Docker RX/TX counter differences during each measurement window |
| Throttling | Docker cumulative CPU throttling-time difference |

Memory is **not process RSS**, and a sampled peak can miss a short spike. CPU is gross container CPU over the enclosing sampling window; idle costs are not subtracted. The very short cold runs are useful for latency but too short for a reliable CPU-cost comparison. Resource windows also include the short workload-driver launch and result-file handoff interval; exact durations are saved.

Capture traffic is collected in a **separate transport audit**, avoiding packet-capture overhead in the timed trials. The audit checks zero TLS for plaintext, successful TLS probing for opportunistic mode, and TLS at all three hops with zero outbound port 53 for authenticated mode. Captures require zero kernel drops. Opportunistic cold discovery can legitimately mix plaintext and TLS.

## Availability scenarios

Each scenario starts with fresh names and a restarted resolver so cached answers cannot hide the failure. Six requests per profile characterize behavior; these small samples are not an estimate of production uptime.

| Condition | Question answered |
|---|---|
| Healthy | Do all profiles return correct answers? |
| Wrong server certificate name | Does authenticated DNS reject it while ordinary/opportunistic DNS still answers? |
| TLS listener removed, plaintext available | Does authenticated DNS refuse downgrade? |
| Primary paused, approved backup running | Can the resolver discover and use another authenticated server? |
| Both servers paused | What response/timeouts occur when the authoritative service is unavailable? |

The runner verifies the certificate fault and removed TLS listener with an independent Python TLS client. It checks the backup directly using DNS and a CA/name-verified TLS handshake. After every failure phase it restores the original certificate, listeners and paused services.

**Pilot finding:** authenticated-referral mode failed the backup scenario even though the backup was reachable. The diagnostic trace shows it stopping at a failed lookup of the primary nameserver's hostname before trying the backup's dependency. Plaintext and opportunistic profiles could use the backup. The earlier direct-binding failover test bypassed this discovery path.

The benchmark records this as an availability limitation; it does not alter the resolver to remove it before measuring. A follow-up fix should try other fully authenticated candidates and fail closed when no complete authenticated path succeeds. Security rejection of invalid certificates or plaintext remains intentional.

## Run

From Ubuntu/WSL:

```bash
cd ~/ece498-acme-lab/hickory-dns
cargo build --release --locked --offline -p hickory-dns \
  --no-default-features --features recursor,tls-ring

cd ~/ece498-acme-lab/auth-dot-fixture
python3 -S demo/performance.py prepare
python3 -S demo/performance.py run
```

Keep the laptop plugged in and avoid other heavy work during measurements. The runner records the host CPU, memory, running containers, load averages, Docker version, binary/image hashes, source changes, settings and randomized trial order. The existing labs remain running, and this shared-host condition must be reported.

Short pilot:

```bash
python3 -S demo/performance.py run --quick
```

Longer/custom run:

```bash
python3 -S demo/performance.py run \
  --duration 20 --repeats 5 --cold-repeats 20 --rate 200 --seed 498
```

Stop only this experiment:

```bash
python3 -S demo/performance.py stop
```

Results are saved under `results/performance-<UTC timestamp>-<suffix>/`:

- `RESULTS.md`: readable tables and scope.
- `measurements.csv` / `aggregates.json`: aggregated latency, CPU and memory.
- Per-trial `queries.json`: every request, failure and scheduling delay.
- Per-trial `resource-samples.json` / `resources.json`: raw and summarized counters.
- `availability/`: failure-scenario observations and independent controls.
- `transport-audit/`: packet captures from separate audit runs.
- `backup-diagnostic.json`: trace for the observed failover limitation.
- Source/configuration snapshots and build/environment records.

To regenerate paired comparisons and measurement-quality checks from an existing run:

```bash
python3 -S demo/performance_analyze.py \
  results/performance-20261016T215506Z-af5ce6
```

Operational private keys are excluded from copied evidence. The source snapshot includes the repository's explicitly public TLS test key.

## How to present the results

Compare cold and warm cases separately. A larger cold cost followed by similar warm costs would show that setup is amortized through connection reuse; state what the measured data actually shows. Cached-answer costs mostly describe Hickory's cache path, not repeated TLS work.

Compare CPU and memory for both the resolver and authoritative servers. Report the range between repetitions and avoid interpreting small differences as established performance gains or losses.

Describe availability as a tradeoff: refusing a forged identity or plaintext connection protects issuance but can prevent resolution. Separately disclose the backup-discovery limitation, which is an implementation issue rather than a necessary security tradeoff.

This first run measures a local Docker network. It does not measure WAN delay/loss, large deployment scale, maximum throughput, sustained uptime, continuous recovery time or fresh certificate-issuance latency. Later thesis evaluation can add controlled network delay/loss, offered-rate sweeps, longer repetitions and issuance timing after the failover issue is addressed.
