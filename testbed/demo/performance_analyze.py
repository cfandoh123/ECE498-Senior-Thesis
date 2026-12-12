#!/usr/bin/env python3
"""Summarize paired performance trials and measurement-quality limits."""
import argparse
import csv
import json
from pathlib import Path
import statistics


def analyze(directory):
    """Compare matching repetition numbers with plaintext and expose variability/quality
    checks.

    A median paired percentage differs from a percentage of aggregate medians. Ranges
    describe observed variation, not confidence intervals; negative costs are local
    measurements rather than a general TLS speed claim.
    """
    data=json.loads((directory/'summary.json').read_text())
    trials=data['trials']
    pairs=[]
    for workload in ['cold','cached','unique']:
        for mode in ['opportunistic','authenticated']:
            baseline={r['repeat']:r for r in trials if r['mode']=='plaintext' and r['workload']==workload}
            compared=[r for r in trials if r['mode']==mode and r['workload']==workload]
            latency=[];cpu=[];memory=[];authority_cpu=[]
            for row in compared:
                plain=baseline[row['repeat']]
                latency.append(100*(row['queries']['success_p50_ms']/plain['queries']['success_p50_ms']-1))
                memory.append(row['resolver']['working_set_mean_mib']-plain['resolver']['working_set_mean_mib'])
                if workload!='cold':
                    cpu.append(100*(row['resolver']['cpu_ms_per_1000_attempts']/plain['resolver']['cpu_ms_per_1000_attempts']-1))
                    authority_cpu.append(row['authorities']['cpu_ms_per_1000_attempts']-plain['authorities']['cpu_ms_per_1000_attempts'])
            pairs.append(dict(workload=workload,mode=mode,paired_repeats=len(compared),
                latency_change_percent_median=statistics.median(latency),
                latency_change_percent_min=min(latency),latency_change_percent_max=max(latency),
                resolver_cpu_change_percent_median=statistics.median(cpu) if cpu else None,
                resolver_cpu_change_percent_min=min(cpu) if cpu else None,resolver_cpu_change_percent_max=max(cpu) if cpu else None,
                resolver_memory_delta_mib_median=statistics.median(memory),
                authorities_cpu_delta_ms_per_1000_median=statistics.median(authority_cpu) if authority_cpu else None))
    quality=[]
    for row in trials:
        if row['workload']=='cold':continue
        q=row['queries']
        quality.append(dict(mode=row['mode'],workload=row['workload'],repeat=row['repeat'],
            offered_rate=data['settings']['rate_qps'],achieved_rate=q['achieved_success_qps'],
            send_lag_p95_ms=q['send_lag_p95_ms'],resolver_throttle_ms=row['resolver']['throttle_ms'],
            rate_at_least_95_percent=q['achieved_success_qps']>=.95*data['settings']['rate_qps'],
            scheduling_p95_under_5ms=q['send_lag_p95_ms']<5))
    (directory/'paired-comparisons.json').write_text(json.dumps(pairs,indent=2)+'\n')
    (directory/'measurement-quality.json').write_text(json.dumps(quality,indent=2)+'\n')
    with (directory/'paired-comparisons.csv').open('w',newline='') as stream:
        writer=csv.DictWriter(stream,fieldnames=list(pairs[0]));writer.writeheader();writer.writerows(pairs)
    lines=['# Performance findings','',
        'Changes below compare matching repetition numbers against plaintext. Positive latency/CPU values mean more cost; negative values mean less in this run. These are descriptive measurements, not statistically established effects.','',
        '| Workload | Mode | Median latency change | Range across pairs | Median CPU change | Memory difference MiB |',
        '|---|---|---:|---|---:|---:|']
    for r in pairs:
        cpu='—' if r['resolver_cpu_change_percent_median'] is None else f'{r["resolver_cpu_change_percent_median"]:+.1f}%'
        lines.append(f'| {r["workload"]} | {r["mode"]} | {r["latency_change_percent_median"]:+.1f}% | '
            f'{r["latency_change_percent_min"]:+.1f}% to {r["latency_change_percent_max"]:+.1f}% | {cpu} | {r["resolver_memory_delta_mib_median"]:+.2f} |')
    faults=data['availability']
    lines += ['','## Measurement checks','',
        f'- Completed {data["completed_trials"]}/{data["expected_trials"]} timed trials.',
        f'- Healthy queries: {sum(r["queries"]["successful"] for r in trials)}/{sum(r["queries"]["attempted"] for r in trials)} correct answers.',
        f'- Warm trials reaching at least 95% of the offered rate: {sum(r["rate_at_least_95_percent"] for r in quality)}/{len(quality)}.',
        f'- Warm trials with p95 generator scheduling lag below 5 ms: {sum(r["scheduling_p95_under_5ms"] for r in quality)}/{len(quality)}.',
        f'- Resolver CPU throttling: {sum(r["resolver_throttle_ms"] for r in quality):.3f} ms across the warm measurement windows.',
        f'- Availability expectations matched: {sum(r["passed"] for r in faults)}/{len(faults)} profile/scenario combinations.','',
        'The 95%-rate and 5-ms scheduling checks are diagnostic thresholds, not proof of an unbiased or saturated benchmark. Raw per-query scheduling delays and per-container throttling counters remain available.','',
        'The cold sample is small and warm comparisons have only the recorded repetition count. Ranges show variability rather than confidence intervals. Shared-laptop scheduling, Docker networking, background work and the resource sampler can affect results.',
        'Cold recursion/connection setup and warm connection reuse are different workloads. A warm TLS result can be similar to, or faster than, UDP on this local setup; it must not be presented as a general Internet performance claim.','',
        '## Availability limitation','',
        'With the primary paused, authenticated-referral resolution stopped at the primary nameserver-address dependency rather than trying the reachable, independently authenticated backup. The other two profiles returned answers. This needs a follow-up resolver fix and a rerun of the affected scenario.',
        'Certificate rejection and refusing plaintext are intentional security behavior. They must be reported separately from the backup-discovery limitation.']
    (directory/'FINDINGS.md').write_text('\n'.join(lines)+'\n')
    print('\n'.join(lines))


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory',type=Path)
    analyze(parser.parse_args().directory)
