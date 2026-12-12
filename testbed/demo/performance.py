#!/usr/bin/env python3
"""Repeatable DNS latency, container-resource and availability measurements."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import csv
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import platform
import random
import re
import shutil
import socket
import ssl
import statistics
import subprocess
import sys
import threading
import time
import uuid

import demo as common
import issuance as capture_tools
from performance_load import percentile

BASE,RUNTIME,REPO=common.BASE,common.RUNTIME,common.REPO
WORK=RUNTIME/'performance'
PREFIX='172.31.101'
PROJECT='ece498-performance'
MODES={'plaintext':(30,19940),'opportunistic':(31,19941),'authenticated':(32,19942)}
DNS=['root','parent','leaf','secondary']
command,save=common.command,common.save


def compose():
    """Address only the isolated performance project."""
    return ['docker','compose','-f',WORK/'compose.json']


class UnixHTTP(http.client.HTTPConnection):
    """Use Docker HTTP APIs over the local Unix socket without installing an SDK."""
    def connect(self):
        """Open a bounded local daemon connection for this HTTP request."""
        self.sock=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect('/var/run/docker.sock')


def api(path):
    """Read one Docker JSON endpoint; infrastructure errors must abort measurement."""
    connection=UnixHTTP('localhost',timeout=10)
    try:
        connection.request('GET',path)
        result=connection.getresponse()
        data=result.read()
        if result.status!=200: raise RuntimeError(f'Docker API {result.status}: {data[:200]!r}')
        return json.loads(data)
    finally: connection.close()


def stats(cid):
    """Read cumulative CPU/network counters and sampled container memory.

    Working set is usage minus inactive file cache, not process RSS. Preserve raw daemon
    fields so the calculation can be audited.
    """
    data=api('/containers/'+cid+'/stats?stream=false&one-shot=true')
    memory=data['memory_stats']
    if 'usage' not in memory or 'total_usage' not in data['cpu_stats']['cpu_usage']:
        raise RuntimeError('Docker resource counters unavailable')
    inactive=memory.get('stats',{}).get('inactive_file',memory.get('stats',{}).get('total_inactive_file',0))
    return dict(monotonic=time.monotonic(),cpu_ns=data['cpu_stats']['cpu_usage']['total_usage'],
        memory_usage_bytes=memory['usage'],working_set_bytes=max(0,memory['usage']-inactive),
        throttle_ns=data['cpu_stats'].get('throttling_data',{}).get('throttled_time',0),
        rx_bytes=sum(n['rx_bytes'] for n in data.get('networks',{}).values()),
        tx_bytes=sum(n['tx_bytes'] for n in data.get('networks',{}).values()),raw=data)


class Sampler:
    """Collect resolver and authoritative-server counters outside the workload event loop.
    """
    def __init__(self,containers):
        """Bind service names to immutable container IDs for one measurement window."""
        self.containers=containers
        self.samples=[]
        self.errors=[]
        self.stop_event=threading.Event()
    def sample(self):
        """Read the five containers concurrently and retain a timestamped snapshot."""
        with ThreadPoolExecutor(max_workers=len(self.containers)) as executor:
            values=list(executor.map(stats,self.containers.values()))
        row=dict(zip(self.containers,values))
        self.samples.append(row)
    def start(self):
        """Take an initial counter snapshot before starting periodic sampling."""
        self.sample()
        self.thread=threading.Thread(target=self.loop,daemon=True)
        self.thread.start()
    def loop(self):
        """Sample approximately every 250 ms and retain sampling failures for the caller.
        """
        while not self.stop_event.wait(.25):
            try: self.sample()
            except Exception as exc:
                self.errors.append(repr(exc));return
    def finish(self,directory,attempted):
        """Take the final snapshot and derive CPU time, memory and byte deltas.

        CPU ms per 1,000 attempts equals CPU seconds times 1,000,000 divided by
        attempted queries. Reject counter resets; report a sampled memory peak rather
        than claiming an instantaneous maximum.
        """
        self.stop_event.set();self.thread.join();self.sample()
        save(directory/'resource-samples.json',self.samples)
        if self.errors: raise RuntimeError('Resource sampling failed: '+str(self.errors))
        results={}
        for name in self.containers:
            records=[s[name] for s in self.samples]
            first,last=records[0],records[-1]
            duration=last['monotonic']-first['monotonic']
            cpu=(last['cpu_ns']-first['cpu_ns'])/1e9
            if cpu<0: raise RuntimeError('Resource counters reset during measurement')
            memory=[r['working_set_bytes']/1048576 for r in records]
            results[name]=dict(cpu_seconds=cpu,cpu_percent_one_core=100*cpu/duration,
                cpu_ms_per_1000_attempts=cpu*1e6/attempted,measurement_window_seconds=duration,
                working_set_baseline_mib=memory[0],working_set_mean_mib=statistics.mean(memory),
                working_set_sampled_peak_mib=max(memory),working_set_end_mib=memory[-1],
                throttle_ms=(last['throttle_ns']-first['throttle_ns'])/1e6,
                rx_bytes=last['rx_bytes']-first['rx_bytes'],tx_bytes=last['tx_bytes']-first['tx_bytes'])
        authority_memory=[sum(sample[name]['working_set_bytes'] for name in DNS)/1048576 for sample in self.samples]
        results['authorities_combined']=dict(cpu_seconds=sum(results[n]['cpu_seconds'] for n in DNS),
            cpu_ms_per_1000_attempts=sum(results[n]['cpu_ms_per_1000_attempts'] for n in DNS),
            working_set_mean_mib=statistics.mean(authority_memory),working_set_sampled_peak_mib=max(authority_memory))
        save(directory/'resources.json',results)
        return results


def header(zone,ns):
    """Render common zone metadata with equal TTLs for all measured profiles."""
    return f'$ORIGIN {zone if zone=="." else zone+"."}\n$TTL 300\n@ IN SOA {ns}. hostmaster.test. (1 60 30 3600 300)\n@ IN NS {ns}.\n'


def prepare():
    """Package one release binary into all three profiles and prepare a common DNS
    topology.

    The caller must build the current release binary first. Keep logging, limits, data
    and cache capacities equal so the comparison changes security mode rather than build
    profile.
    """
    WORK.mkdir(parents=True,exist_ok=True)
    for network in api('/networks'):
        for item in network.get('IPAM',{}).get('Config',[]) or []:
            if item.get('Subnet') and ipaddress.ip_network(PREFIX+'.0/24').overlaps(ipaddress.ip_network(item['Subnet'])):
                if network['Name']!=PROJECT+'_lab': raise RuntimeError('Network overlap: '+network['Name'])
    binary=REPO/'target/release/hickory-dns'
    if not binary.exists(): raise RuntimeError('Build the release binary first; see PERFORMANCE.md')
    manifest=json.loads((RUNTIME/'manifest.json').read_text())
    image_dir=WORK/'image';image_dir.mkdir(exist_ok=True)
    shutil.copy2(binary,image_dir/'hickory-dns')
    base_tag='ece498-hickory:performance-base-'+manifest['images']['hickory'].split(':')[1][:12]
    command(['docker','tag',manifest['images']['hickory'],base_tag],check=True)
    (image_dir/'Dockerfile').write_text(f'FROM {base_tag}\nCOPY hickory-dns /usr/local/bin/hickory-dns\n')
    tag='ece498-hickory:performance-'+common.sha(binary)[:12]
    command(['docker','build','-t',tag,image_dir],timeout=120,check=True)
    image=command(['docker','image','inspect',tag,'--format','{{.Id}}'],check=True)['stdout'].strip()
    zones=WORK/'zones';zones.mkdir(exist_ok=True)
    (zones/'db.root').write_text(header('.','ns.root.test')+f'ns.root.test. IN A {PREFIX}.40\ntest. IN NS ns.tld.test.\nns.tld.test. IN A {PREFIX}.41\n')
    (zones/'db.test').write_text(header('test','ns.tld.test')+f'ns.tld IN A {PREFIX}.41\nvalid IN NS ns.valid.test.\nmulti IN NS ns.valid.test.\nmulti IN NS ns.secondary.test.\nns.valid IN A {PREFIX}.53\nns.secondary IN A {PREFIX}.57\n')
    for zone in ['valid.test','multi.test']:
        extra='@ IN NS ns.secondary.test.\n' if zone=='multi.test' else ''
        (zones/('db.'+zone)).write_text(header(zone,'ns.valid.test')+extra+'*.probes IN A 192.0.2.20\n')
    active=WORK/'leaf-cert';active.mkdir(exist_ok=True)
    for name in ['server.crt','server.key']: shutil.copy2(RUNTIME/'pki/valid'/name,active/name)
    (active/'server.key').chmod(0o600)
    config={'name':PROJECT,'services':{},'networks':{'lab':{'ipam':{'config':[{'subnet':PREFIX+'.0/24'}]}}}}
    endpoints=[('root',40,'ns.root.test',RUNTIME/'authenticated-referrals/pki/root',['.']),
        ('parent',41,'ns.tld.test',RUNTIME/'authenticated-referrals/pki/parent',['test']),
        ('leaf',53,'ns.valid.test',active,['valid.test','multi.test']),
        ('secondary',57,'ns.secondary.test',RUNTIME/'pki/secondary',['multi.test'])]
    ca=(RUNTIME/'pki/ca/trusted-ca.pem').read_text()
    policy_servers=[]
    for service,ip,ns,pki,served in endpoints:
        command(['openssl','x509','-in',pki/'server.crt','-checkend','3600','-noout'],check=True)
        directory=WORK/service;directory.mkdir(exist_ok=True)
        blocks=[]
        for zone in served:
            file='db.root' if zone=='.' else 'db.'+zone
            for tls in [False,True]:
                blocks.append(f'{"tls://" if tls else ""}{zone}:{853 if tls else 53} {{\n errors\n'+(' tls /certs/server.crt /certs/server.key\n' if tls else '')+f' file /zones/{file} {zone}\n}}\n')
        corefile=''.join(blocks)
        (directory/'Corefile').write_text(corefile)
        if service=='leaf': (directory/'Corefile.normal').write_text(corefile)
        config['services'][service]={'image':manifest['images']['coredns'],'pull_policy':'never','user':'0:0',
            'command':['-conf','/etc/coredns/Corefile'],'cpus':1.0,'mem_limit':'256m',
            'volumes':[f'{directory / "Corefile"}:/etc/coredns/Corefile:ro',f'{zones}:/zones:ro',f'{pki}:/certs:ro'],
            'ports':[f'127.0.0.1:{19980 if service=="root" else 19981 if service=="parent" else 19900+ip}:53/udp',
                     f'127.0.0.1:{19980 if service=="root" else 19981 if service=="parent" else 19900+ip}:53/tcp']
                    +([f'127.0.0.1:{18953 if service=="leaf" else 18957}:853/tcp'] if service in ['leaf','secondary'] else []),
            'networks':{'lab':{'ipv4_address':PREFIX+'.'+str(ip)}}}
        policy_servers.append(dict(name=ns,address=f'{PREFIX}.{ip}',protocol='dot',trust_anchor=ca))
    for mode,(suffix,port) in MODES.items():
        directory=WORK/mode;directory.mkdir(exist_ok=True)
        policy={'servers':policy_servers,'authenticated_referrals':True} if mode=='authenticated' else {'servers':[]}
        save(directory/'servers.json',policy)
        (directory/'root.hints').write_text(f'. 3600 IN NS ns.root.test.\nns.root.test. 3600 IN A {PREFIX}.40\n')
        toml=(RUNTIME/'hickory/hickory.toml').read_text()
        toml=re.sub(r'allow_server = \[.*\]',f'allow_server = ["{PREFIX}.0/24"]',toml)
        toml=toml.replace('ns_cache_size = 1024','ns_cache_size = 4096').replace('response_cache_size = 4096','response_cache_size = 16384')
        toml+='\nconnect_timeout_ms = 300\n'
        if mode=='opportunistic': toml=toml.replace('opportunistic_encryption = "disabled"',
            'opportunistic_encryption = { enabled = { max_concurrent_probes = 10 } }')
        (directory/'hickory.toml').write_text(toml)
        config['services'][mode]={'image':image,'pull_policy':'never','cpus':2.0,'mem_limit':'512m',
            'command':['--config','/etc/hickory/hickory.toml','--workers','2'],'environment':{'RUST_LOG':'error'},
            'volumes':[f'{directory}:/etc/hickory:ro'],'ports':[f'127.0.0.1:{port}:5300/udp',f'127.0.0.1:{port}:5300/tcp'],
            'networks':{'lab':{'ipv4_address':f'{PREFIX}.{suffix}'}}}
    save(WORK/'compose.json',config)
    (WORK/'source.patch').write_text(command(['git','-C',REPO,'diff','--binary'],check=True)['stdout'])
    extras={}
    # Evidence export also runs when the committed source has no untracked files.
    (WORK/'source-extra').mkdir(parents=True,exist_ok=True)
    for relative in command(['git','-C',REPO,'ls-files','--others','--exclude-standard','-z'],check=True)['stdout'].split('\0'):
        if not relative: continue
        source=REPO/relative;target=WORK/'source-extra'/relative
        target.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(source,target);extras[relative]=common.sha(source)
    save(WORK/'state.json',dict(prepared_utc=datetime.now(timezone.utc).isoformat(),image_id=image,
        binary_sha256=common.sha(binary),build_profile='release',features=['recursor','tls-ring'],
        source_commit=command(['git','-C',REPO,'rev-parse','HEAD'],check=True)['stdout'].strip(),
        source_patch_sha256=common.sha(WORK/'source.patch'),source_extra_sha256=extras))
    build_log=Path('/tmp/ece498-performance-release-build.log')
    if build_log.exists(): shutil.copy2(build_log,WORK/'release-build.log')
    command(compose()+['up','-d'],timeout=90,check=True)
    print('Performance lab ready: plaintext 19940; opportunistic 19941; authenticated 19942.',flush=True)


def reset(mode):
    """Restart DNS services and the selected resolver to clear per-trial connections and
    caches.
    """
    command(compose()+['restart',*DNS,mode],timeout=45,check=True)
    for port in [19980,19981,19953,19957,MODES[mode][1]]: common.wait_listener(port)


def load(mode,directory,count,rate,prefix,unique=True,zone='valid.test',timeout=8):
    """Run the standalone workload process and read its complete query summary."""
    args=[sys.executable,'-S',Path(__file__).with_name('performance_load.py'),'--port',MODES[mode][1],
        '--count',count,'--rate',rate,'--prefix',prefix,'--zone',zone,'--timeout',timeout,'--output',directory/'queries.json']
    if unique: args.append('--unique')
    data=command(args,timeout=count/rate+timeout+20,check=True)
    save(directory/'driver.json',data)
    return json.loads((directory/'queries.json').read_text())['summary']


def warm(mode,directory,prefix):
    """Prime delegation state and allow opportunistic TLS probes to finish before timed
    warm trials.
    """
    warmup=directory/'warmup';warmup.mkdir()
    summary=load(mode,warmup,40,100,prefix+'-warm',True)
    if summary['successful']!=40: raise RuntimeError('Warm-up queries failed')
    time.sleep(.25)


def ids(mode):
    """Resolve current container IDs after restarts/recreation for resource sampling."""
    return {name:command(compose()+['ps','-q',name],check=True)['stdout'].strip() for name in [mode,*DNS]}


def trial(out,mode,workload,repeat,count,rate):
    """Measure one cold, cached or unique-name trial; reject failed healthy requests.

    Warm-up is excluded from counter windows. Short cold trials retain raw counters but
    their CPU extrapolation is not used as a headline cost estimate.
    """
    directory=out/f'{workload}-{repeat}-{mode}';directory.mkdir()
    reset(mode)
    prefix=f'q-{repeat}-{out.name[-6:]}'
    if workload!='cold':
        warm(mode,directory,prefix)
        if workload=='cached':
            pre=directory/'prime';pre.mkdir();load(mode,pre,1,1,prefix,False)
    containers=ids(mode)
    sampler=Sampler(containers);sampler.start()
    try: summary=load(mode,directory,count,rate,prefix,workload!='cached')
    finally: resources=sampler.finish(directory,count)
    row=dict(mode=mode,workload=workload,repeat=repeat,queries=summary,
        resolver=resources[mode],authorities=resources['authorities_combined'])
    save(directory/'summary.json',row)
    if summary['successful']!=count: raise RuntimeError('Healthy performance trial had failed queries: '+str(directory))
    cpu_text='n/a (single query)' if workload=='cold' else f'{resources[mode]["cpu_ms_per_1000_attempts"]:.2f} ms/1000'
    print(f'{workload:7} {mode:14} repeat={repeat} p50={summary["success_p50_ms"]:.3f} ms '
          f'p95={summary["success_p95_ms"]:.3f} ms CPU={cpu_text}',flush=True)
    return row


def audit(out,manifest):
    """Verify actual outbound transports in separate captures, outside timed measurements.
    """
    rows=[]
    for mode in MODES:
        directory=out/'transport-audit'/mode;directory.mkdir(parents=True)
        reset(mode)
        cid=ids(mode)[mode]
        capture=capture_tools.start_capture(directory,cid,manifest['images']['capture'])
        try:
            warm(mode,directory,'audit')
            summary=load(mode,directory,20,100,'audit-measured',True)
        finally: capture_tools.stop_capture(capture,directory)
        def packets(expr): return len(command(['tcpdump','-nn','-r',directory/'resolver.pcap',expr],check=True)['stdout'].splitlines())
        address=f'{PREFIX}.{MODES[mode][0]}'
        plain=packets(f'src host {address} and dst port 53')
        tls={ip:packets(f'src host {address} and dst host {PREFIX}.{ip} and dst port 853') for ip in [40,41,53]}
        # Capture includes cold discovery: opportunistic mode may legitimately
        # mix plaintext with TLS. Do not label it authenticated or TLS-only.
        passed=summary['successful']==20
        passed=passed and (plain>0 and not any(tls.values()) if mode=='plaintext' else
            plain==0 and all(tls.values()) if mode=='authenticated' else all(tls.values()))
        rows.append(dict(mode=mode,passed=passed,plaintext_packets=plain,tls_packets=tls))
        if not passed: raise RuntimeError('Actual transport audit failed: '+str(rows[-1]))
    save(out/'transport-audit.json',rows)


def leaf_state(state):
    """Apply or restore a certificate/listener fault using private copies of lab
    credentials.
    """
    normal=(WORK/'leaf/Corefile.normal').read_text()
    (WORK/'leaf/Corefile').write_text(normal if state!='tls-off' else re.sub(r'tls://[^}]+}\n','',normal))
    cert='wrong-name' if state=='bad-certificate' else 'valid'
    for name in ['server.crt','server.key']: shutil.copy2(RUNTIME/'pki'/cert/name,WORK/'leaf-cert'/name)
    (WORK/'leaf-cert/server.key').chmod(0o600)
    command(compose()+['unpause','leaf','secondary'])
    command(compose()+['up','-d','leaf','secondary'],timeout=45,check=True)
    command(compose()+['restart','leaf'],check=True)
    common.wait_listener(19953)


def availability(out):
    """Measure answers under each failure and verify the injected TLS fault independently.

    Record an unmet backup expectation as a finding rather than changing the measured
    implementation or relabeling the scenario as passed.
    """
    rows=[]
    for scenario in ['healthy','bad-certificate','tls-off','primary-down-backup','all-down']:
        leaf_state(scenario)
        if scenario in ['bad-certificate','tls-off']:
            context=ssl.create_default_context(cafile=str(RUNTIME/'pki/ca/trusted-ca.pem'))
            try:
                with socket.create_connection(('127.0.0.1',18953),timeout=2) as raw:
                    with context.wrap_socket(raw,server_hostname='ns.valid.test'):
                        observed='valid'
            except ssl.SSLCertVerificationError as exc:
                observed='wrong-name' if exc.verify_code==62 else str(exc)
            except OSError:
                observed='unavailable'
            expected='wrong-name' if scenario=='bad-certificate' else 'unavailable'
            save(out/('availability-control-'+scenario+'.json'),dict(expected=expected,observed=observed))
            if observed!=expected: raise RuntimeError('TLS fault injection control failed: '+observed)
        zone='multi.test' if scenario=='primary-down-backup' else 'valid.test'
        for mode in MODES:
            directory=out/'availability'/(scenario+'-'+mode);directory.mkdir(parents=True)
            command(compose()+['restart',mode],check=True);common.wait_listener(MODES[mode][1])
            paused=['leaf','secondary'] if scenario=='all-down' else ['leaf'] if scenario=='primary-down-backup' else []
            # Prove insecure alternatives still answer when authentication fails.
            if scenario in ['bad-certificate','tls-off']:
                control=command(['dig','-r','@127.0.0.1','-p','19953','control.probes.valid.test','A','+tcp','+noall','+answer'])
                save(directory/'plaintext-control.json',control)
                if not common.answer_received(control): raise RuntimeError('Plaintext availability control failed')
            if scenario=='primary-down-backup':
                control=command(['dig','-r','@127.0.0.1','-p','19957','control.probes.multi.test','A','+tcp','+noall','+answer'])
                save(directory/'backup-dns-control.json',control)
                if not common.answer_received(control): raise RuntimeError('Backup DNS control failed')
                context=ssl.create_default_context(cafile=str(RUNTIME/'pki/ca/trusted-ca.pem'))
                with socket.create_connection(('127.0.0.1',18957),timeout=2) as raw:
                    with context.wrap_socket(raw,server_hostname='ns.secondary.test') as tls:
                        save(directory/'backup-tls-control.json',dict(verified=True,version=tls.version(),
                            certificate_sha256=hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest()))
            try:
                if paused: command(compose()+['pause',*paused],check=True)
                summary=load(mode,directory,6,20,'availability-'+scenario,True,zone,timeout=12)
            finally:
                if paused: command(compose()+['unpause',*paused],check=True)
            expected=not (scenario=='all-down' or mode=='authenticated' and scenario in ['bad-certificate','tls-off'])
            passed=summary['successful']==(6 if expected else 0)
            finding=('Authenticated address discovery stops at the failed first NS dependency before trying the reachable backup.'
                if scenario=='primary-down-backup' and mode=='authenticated' and not passed else None)
            row=dict(scenario=scenario,mode=mode,expected_success=expected,passed=passed,queries=summary,finding=finding)
            rows.append(row);save(directory/'summary.json',row)
            print(f'availability {scenario:20} {mode:14}: {summary["successful"]}/6 answers; '
                  f'SERVFAIL={summary["servfail"]} timeouts={summary["timeouts"]}',flush=True)
    leaf_state('healthy')
    save(out/'availability.json',rows)
    return rows


def report(out,rows,faults,settings):
    """Aggregate repeated trials and write readable/CSV results with measurement
    limitations.

    Warm p95 is the median of per-trial p95 values; cold p95 is computed across
    independent first lookups. Neither is a confidence interval.
    """
    aggregates=[]
    for workload in ['cold','cached','unique']:
        for mode in MODES:
            trials=[r for r in rows if r['mode']==mode and r['workload']==workload]
            if not trials: continue
            med=lambda field,group='queries':statistics.median(r[group][field] for r in trials)
            cold_latencies=[r['queries']['success_p50_ms'] for r in trials]
            aggregates.append(dict(mode=mode,workload=workload,repeats=len(trials),
                p50_ms=med('success_p50_ms'),p95_ms=percentile(cold_latencies,95) if workload=='cold' else med('success_p95_ms'),
                resolver_cpu_ms_per_1000=med('cpu_ms_per_1000_attempts','resolver'),
                resolver_memory_mean_mib=med('working_set_mean_mib','resolver'),
                resolver_memory_peak_mib=max(r['resolver']['working_set_sampled_peak_mib'] for r in trials),
                authorities_cpu_ms_per_1000=med('cpu_ms_per_1000_attempts','authorities'),
                authorities_memory_mean_mib=med('working_set_mean_mib','authorities'),
                send_lag_p95_ms=med('send_lag_p95_ms'),success_rate=med('success_rate')))
    save(out/'aggregates.json',aggregates)
    with (out/'measurements.csv').open('w',newline='') as stream:
        writer=csv.DictWriter(stream,fieldnames=list(aggregates[0]));writer.writeheader();writer.writerows(aggregates)
    lines=['# DNS performance and availability — local pilot','',
        'All modes use the same optimized Hickory binary, root/parent/leaf hierarchy, TTLs, cache sizes, logging and CPU/memory limits.',
        'These are measurements on one Windows/WSL/Docker laptop, not Internet-scale or production performance claims.','',
        f'Run settings: {settings}.','',
        '| Workload | Mode | Median response ms | Median trial p95 ms | Resolver CPU ms / 1,000 attempts | Resolver mean MiB | Sampled peak MiB |',
        '|---|---|---:|---:|---:|---:|---:|']
    for r in aggregates:
        cpu='—' if r['workload']=='cold' else f'{r["resolver_cpu_ms_per_1000"]:.2f}'
        lines.append(f'| {r["workload"]} | {r["mode"]} | {r["p50_ms"]:.3f} | {r["p95_ms"]:.3f} | {cpu} | {r["resolver_memory_mean_mib"]:.2f} | {r["resolver_memory_peak_mib"]:.2f} |')
    lines += ['','Each warm result is the median across repeated trials, not a pooled percentile. Cold p50/p95 are calculated across independent first lookups; their resource windows are too short for a useful CPU comparison.',
        'Memory is container usage minus inactive file cache, sampled every approximately 250 ms. It is not process RSS or a guaranteed instantaneous peak. CPU counters measure gross container CPU time during the enclosing measurement window; idle overhead is not subtracted and 100% means one logical core.',
        'The CSV also records combined DNS-server CPU and memory. Raw query samples, Docker counters and generator scheduling lag are retained.',
        'Capture runs are separate from timed trials. Opportunistic encryption can mix plaintext discovery and TLS; it does not authenticate server certificates.','',
        '| Failure scenario | Mode | Correct answers | SERVFAIL | Timeouts | Expected behavior matched |',
        '|---|---|---:|---:|---:|---|']
    lines += [f'| {r["scenario"]} | {r["mode"]} | {r["queries"]["successful"]}/6 | {r["queries"]["servfail"]} | {r["queries"]["timeouts"]} | {r["passed"]} |' for r in faults]
    lines += ['','Rejecting a bad certificate or refusing plaintext is an intentional security result, not an implementation defect. The availability table measures answers under each condition; it does not estimate long-term uptime.',
        'All failures use fresh names and a restarted resolver to avoid cached answers masking outages. The backup scenario has two configured approved servers.',
        'Limitations: local network with no WAN delay/loss, one laptop, shared host background load, small samples, fixed offered rate, and no saturation/maximum-throughput, continuous recovery-time or certificate-issuance latency claim. Do not generalize CPU/memory differences below measurement noise.']
    findings=[r for r in faults if r.get('finding')]
    if findings:
        lines += ['','## Availability finding','',findings[0]['finding'],
            'Direct DNS and independent CA/name-verified TLS controls confirm the backup is available. The earlier direct-binding failover experiment bypassed this address-discovery path.',
            'This is a limitation of the current authenticated-referral dependency handling. A follow-up fix should try other authenticated NS candidates and fail closed only when no complete authenticated path succeeds. The measured resolver source was kept unchanged.']
    (out/'RESULTS.md').write_text('\n'.join(lines)+'\n')


def run(args):
    """Run balanced randomized trials, retain raw evidence and restore healthy DNS services
    in cleanup.
    """
    state=json.loads((WORK/'state.json').read_text())
    if common.sha(REPO/'target/release/hickory-dns')!=state['binary_sha256']: raise RuntimeError('Release binary changed; prepare again')
    command(compose()+['up','-d'],timeout=90,check=True)
    run_id=datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')+'-'+uuid.uuid4().hex[:6]
    out=BASE/'results'/('performance-'+run_id);out.mkdir(parents=True)
    settings=dict(quick=args.quick,rate_qps=args.rate,duration_seconds=args.duration or (3 if args.quick else 8),
        repeats=args.repeats or (1 if args.quick else 3),cold_repeats=args.cold_repeats or (2 if args.quick else 9),
        seed=args.seed,sample_interval_seconds=.25)
    save(out/'settings.json',settings)
    save(out/'environment.json',dict(platform=platform.platform(),python=sys.version,cpu_count=os.cpu_count(),
        docker_version=api('/version'),docker_info=api('/info'),running_containers=api('/containers/json'),
        load_before=os.getloadavg(),kernel=command(['uname','-a'])['stdout'],
        cpu=command(['lscpu'])['stdout'],memory=command(['free','-b'])['stdout']))
    manifest=json.loads((RUNTIME/'manifest.json').read_text())
    rows=[];faults=[]
    rng=random.Random(settings['seed'])
    try:
        audit(out,manifest)
        for repeat in range(settings['cold_repeats']):
            order=list(MODES);rng.shuffle(order)
            for mode in order: rows.append(trial(out,mode,'cold',repeat,1,1))
        for repeat in range(settings['repeats']):
            for workload in ['cached','unique']:
                order=list(MODES);rng.shuffle(order)
                for mode in order:
                    rows.append(trial(out,mode,workload,repeat,settings['duration_seconds']*settings['rate_qps'],settings['rate_qps']))
        faults=availability(out)
    except Exception as exc:
        (out/'ERROR.txt').write_text(repr(exc)+'\n');raise
    finally:
        leaf_state('healthy')
        save(out/'summary.json',dict(build=state,settings=settings,trials=rows,availability=faults,
            completed_trials=len(rows),expected_trials=3*settings['cold_repeats']+6*settings['repeats'],
            availability_expectations_matched=sum(r['passed'] for r in faults),load_after=os.getloadavg()))
        for name in ['compose.json','state.json','source.patch','release-build.log']:
            if (WORK/name).exists(): shutil.copy2(WORK/name,out/name)
        for name in ['source-extra','zones',*MODES]: shutil.copytree(WORK/name,out/'configuration'/name)
        for name in ['performance.py','performance_load.py','pcap_dns.py','issuance.py','demo.py']:
            shutil.copy2(Path(__file__).with_name(name),out/name)
        if (WORK/'backup-diagnostic.json').exists(): shutil.copy2(WORK/'backup-diagnostic.json',out/'backup-diagnostic.json')
        if rows: report(out,rows,faults,settings)
        print('Evidence: '+str(out),flush=True)
    if len(faults)!=15: raise RuntimeError('Availability measurements incomplete')
    save(WORK/('latest-quick.json' if args.quick else 'latest-results.json'),dict(path=str(out)))


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=['prepare','run','stop'])
    parser.add_argument('--quick',action='store_true')
    parser.add_argument('--rate',type=int,default=200,help='Offered queries per second')
    parser.add_argument('--duration',type=int,help='Seconds per warm trial (default 8, quick 3)')
    parser.add_argument('--repeats',type=int,help='Warm repetitions (default 3, quick 1)')
    parser.add_argument('--cold-repeats',type=int,help='Independent first lookups (default 9, quick 2)')
    parser.add_argument('--seed',type=int,default=498)
    args=parser.parse_args()
    if args.rate<1 or any(value is not None and value<1 for value in [args.duration,args.repeats,args.cold_repeats]):
        parser.error('Rate, duration and repetition counts must be positive')
    if args.rate*(args.duration or (3 if args.quick else 8))>100000:
        parser.error('Keep each trial at or below 100000 requests')
    if args.action=='prepare': prepare()
    elif args.action=='run': run(args)
    else: command(compose()+['down'],timeout=90,check=True)
