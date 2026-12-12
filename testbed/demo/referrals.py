#!/usr/bin/env python3
"""Authenticated root/parent/child referral traversal in an isolated Docker lab."""
import argparse
from datetime import datetime, timezone
import ipaddress
import json
from pathlib import Path
import re
import shutil
import socket
import ssl
import time
import uuid

import demo as common

BASE, RUNTIME, REPO = common.BASE, common.RUNTIME, common.REPO
WORK = RUNTIME / 'authenticated-referrals'
PREFIX = '172.31.100'
PROJECT = 'ece498-auth-referrals'
command, save = common.command, common.save
ENDPOINTS = {
    'root': (40, 'ns.root.test', 'root', ['.']),
    'parent': (41, 'ns.tld.test', 'parent', ['test']),
    'leaf': (53, 'ns.valid.test', 'valid', ['valid.test']),
    'wrong-name': (54, 'ns.wrong-name.test', 'wrong-name', ['badname.test']),
    'untrusted': (55, 'ns.untrusted.test', 'untrusted', ['untrusted.test']),
    'provider': (57, 'ns.secondary.test', 'secondary', ['provider.test']),
    'plaintext': (58, 'ns.plaintext.test', None, ['plain.test']),
    'glueless': (60, 'ns.glueless.provider.test', 'glueless', ['glueless.test']),
    'bad-provider': (61, 'ns.bad-provider.test', 'wrong-name', ['badprovider.test']),
}
MODES = {'strict': (30, 19740), 'opportunistic': (31, 19741),
         'wrong-root': (32, 19742), 'wrong-parent': (33, 19743)}
# Expected DNS status, required TLS destinations, forbidden destinations, paused services.
CASES = [
    ('valid', 'strict', 'probe.valid.test', 'NOERROR', [40,41,53], [], []),
    ('glueless', 'strict', 'probe.glueless.test', 'NOERROR', [40,41,57,60], [], []),
    ('cname', 'strict', 'alias.valid.test', 'NOERROR', [40,41,53,57,60], [], []),
    ('cname-insecure-dependency', 'strict', 'escape.valid.test', 'SERVFAIL', [40,41,53,58], [], []),
    ('wrong-leaf-name', 'strict', 'probe.badname.test', 'SERVFAIL', [40,41,54], [], []),
    ('untrusted-leaf', 'strict', 'probe.untrusted.test', 'SERVFAIL', [40,41,55], [], []),
    ('plaintext-leaf', 'strict', 'probe.plain.test', 'SERVFAIL', [40,41,58], [], []),
    ('wrong-referral-address', 'strict', 'probe.wrongip.test', 'SERVFAIL', [40,41], [53,58], []),
    ('wrong-referral-name', 'strict', 'probe.wrongns.test', 'SERVFAIL', [40,41], [53], []),
    ('bad-address-dependency', 'strict', 'probe.badglue.test', 'SERVFAIL', [40,41,61], [60], []),
    ('wrong-root-ca', 'wrong-root', 'probe.valid.test', 'SERVFAIL', [40], [41,53], []),
    ('wrong-parent-ca', 'wrong-parent', 'probe.valid.test', 'SERVFAIL', [40,41], [53], []),
    ('parent-unavailable', 'strict', 'probe.valid.test', 'SERVFAIL', [40,41], [53], ['parent']),
    ('root-unavailable', 'strict', 'probe.valid.test', 'SERVFAIL', [40], [41,53], ['root']),
    ('opportunistic-valid', 'opportunistic', 'probe.valid.test', 'NOERROR', [40,41,53], [], []),
    ('opportunistic-no-downgrade', 'opportunistic', 'probe.plain.test', 'SERVFAIL', [40,41,58], [], []),
    ('recovered', 'strict', 'probe.valid.test', 'NOERROR', [40,41,53], [], []),
]


def compose():
    """Address only the authenticated-referral project."""
    return ['docker', 'compose', '-f', WORK / 'compose.json']


def create_cert(label, dns_name):
    """Reuse an existing endpoint certificate or sign a new one with the existing lab CA.

    Never replace historical certificates or modify the CA serial file; operational keys
    remain under runtime.
    """
    directory = WORK / 'pki' / label
    directory.mkdir(parents=True, exist_ok=True)
    cert, key = directory / 'server.crt', directory / 'server.key'
    if cert.exists() and key.exists():
        command(['openssl', 'x509', '-in', cert, '-checkend', '3600', '-noout'], check=True)
        return directory
    if cert.exists() or key.exists():
        raise RuntimeError('Incomplete certificate files: ' + str(directory))
    csr, ext = directory / 'server.csr', directory / 'extensions.cnf'
    ext.write_text(f'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:{dns_name}\n')
    command(['openssl', 'req', '-new', '-newkey', 'rsa:2048', '-nodes', '-keyout', key,
             '-out', csr, '-subj', f'/CN={dns_name}'], check=True)
    # Reuse the existing lab CA without touching its certificate, key, or serial file.
    command(['openssl', 'x509', '-req', '-in', csr, '-CA', RUNTIME / 'pki/ca/trusted-ca.pem',
             '-CAkey', RUNTIME / 'pki/private/trusted-ca.key', '-set_serial', str(uuid.uuid4().int),
             '-days', '30', '-sha256', '-extfile', ext, '-out', cert], check=True)
    key.chmod(0o600)
    return directory


def header(zone, ns):
    """Render the shared SOA/NS preamble for a root, parent or leaf zone."""
    origin = '.' if zone == '.' else zone + '.'
    return f'$ORIGIN {origin}\n$TTL 30\n@ IN SOA {ns}. hostmaster.test. ( 1 60 30 3600 30 )\n@ IN NS {ns}.\n'


def prepare():
    """Build the resolver and prepare a curated TLS hierarchy without customer-zone
    bindings.
    """
    WORK.mkdir(parents=True, exist_ok=True)
    networks = command(['docker','network','ls','-q'], check=True)['stdout'].split()
    for network in networks:
        data = json.loads(command(['docker','network','inspect',network], check=True)['stdout'])[0]
        for item in data.get('IPAM',{}).get('Config',[]) or []:
            if item.get('Subnet') and ipaddress.ip_network(PREFIX+'.0/24').overlaps(ipaddress.ip_network(item['Subnet'])):
                if data['Name'] != PROJECT+'_lab':
                    raise RuntimeError('Network overlaps existing lab: '+data['Name'])
    manifest = json.loads((RUNTIME / 'manifest.json').read_text())
    print('Building the referral-enabled resolver...', flush=True)
    save(WORK / 'build.json', command(['cargo','build','--locked','--offline','--manifest-path',REPO/'Cargo.toml',
         '-p','hickory-dns','--no-default-features','--features','recursor,tls-ring'], timeout=600, check=True))
    binary = REPO/'target/debug/hickory-dns'
    binary_hash = common.sha(binary)
    image_dir = WORK/'image'
    image_dir.mkdir(exist_ok=True)
    shutil.copy2(binary, image_dir/'hickory-dns')
    base_tag = 'ece498-hickory:referral-base-'+manifest['images']['hickory'].split(':')[1][:12]
    command(['docker','tag',manifest['images']['hickory'],base_tag], check=True)
    (image_dir/'Dockerfile').write_text(f'FROM {base_tag}\nCOPY hickory-dns /usr/local/bin/hickory-dns\n')
    tag = 'ece498-hickory:authenticated-referrals-'+binary_hash[:12]
    command(['docker','build','-t',tag,image_dir], timeout=120, check=True)
    image = command(['docker','image','inspect',tag,'--format','{{.Id}}'], check=True)['stdout'].strip()
    for label, ns in [('root','ns.root.test'),('parent','ns.tld.test'),('glueless','ns.glueless.provider.test')]:
        create_cert(label,ns)
    zones = WORK/'zones'
    zones.mkdir(exist_ok=True)
    root = header('.', 'ns.root.test')+f'ns.root.test. IN A {PREFIX}.40\ntest. IN NS ns.tld.test.\nns.tld.test. IN A {PREFIX}.41\n'
    (zones/'db.root').write_text(root)
    parent = header('test','ns.tld.test')+f'ns.tld IN A {PREFIX}.41\n'
    for zone, ns, suffix in [('valid','ns.valid.test',53),('badname','ns.wrong-name.test',54),
          ('untrusted','ns.untrusted.test',55),('plain','ns.plaintext.test',58),
          ('provider','ns.secondary.test',57),('badprovider','ns.bad-provider.test',61)]:
        parent += f'{zone} IN NS {ns}.\n{ns}. IN A {PREFIX}.{suffix}\n'
    parent += ('glueless IN NS ns.glueless.provider.test.\nbadglue IN NS ns.glueless.badprovider.test.\n'
               f'wrongip IN NS ns.valid.test.\nwrongns IN NS attacker.test.\nattacker IN A {PREFIX}.53\n')
    # A separate NS identity at a wrong address is modeled in a dedicated parent
    # view below, so the normal valid zone remains independently usable.
    (zones/'db.test').write_text(parent)
    for service, (suffix, ns, cert, served) in ENDPOINTS.items():
        if service in ['root','parent']: continue
        for zone in served:
            text = header(zone,ns)+f'{ns}. IN A {PREFIX}.{suffix}\nprobe IN A 192.0.2.20\n'
            if zone == 'valid.test':
                text += 'alias IN CNAME probe.glueless.test.\nescape IN CNAME probe.plain.test.\n'
            if zone == 'provider.test':
                text += f'ns.glueless IN A {PREFIX}.60\n'
            (zones/('db.'+zone)).write_text(text)
    config = {'name':PROJECT,'services':{},'networks':{'lab':{'ipam':{'config':[{'subnet':PREFIX+'.0/24'}]}}}}
    for service, (suffix, ns, cert, served) in ENDPOINTS.items():
        directory = WORK/'dns'/service
        directory.mkdir(parents=True, exist_ok=True)
        blocks = []
        for zone in served:
            zonefile = 'db.root' if zone=='.' else 'db.'+zone
            for tls in ([False,True] if cert else [False]):
                address = f'tls://{zone}:853' if tls else f'{zone}:53'
                blocks.append(f'{address} {{\n errors\n log\n'+(' tls /certs/server.crt /certs/server.key\n' if tls else '')+f' file /zones/{zonefile} {zone}\n}}\n')
        (directory/'Corefile').write_text(''.join(blocks))
        pki = WORK/'pki'/cert if cert in ['root','parent','glueless'] else RUNTIME/'pki'/str(cert)
        config['services'][service] = {'image':manifest['images']['coredns'],'pull_policy':'never','user':'0:0',
            'command':['-conf','/etc/coredns/Corefile'],
            'volumes':[f'{directory / "Corefile"}:/etc/coredns/Corefile:ro',f'{zones}:/zones:ro']+([f'{pki}:/certs:ro'] if cert else []),
            'ports':[f'127.0.0.1:{19700+suffix}:53/tcp',f'127.0.0.1:{19700+suffix}:53/udp'],
            'networks':{'lab':{'ipv4_address':f'{PREFIX}.{suffix}'}}}
    # Avoid collision of resolver 19740 with the root control listener.
    config['services']['root']['ports']=['127.0.0.1:19800:53/tcp','127.0.0.1:19800:53/udp']
    config['services']['parent']['ports']=['127.0.0.1:19801:53/tcp','127.0.0.1:19801:53/udp']
    ca=(RUNTIME/'pki/ca/trusted-ca.pem').read_text()
    for mode,(suffix,port) in MODES.items():
        directory=WORK/mode
        directory.mkdir(exist_ok=True)
        policy={'authenticated_referrals':True,'servers':[dict(name=ns,address=f'{PREFIX}.{ip}',protocol='dot',trust_anchor=ca)
            for ip,ns,_,_ in ENDPOINTS.values()]}
        if mode in ['wrong-root','wrong-parent']:
            bad_ip = 40 if mode=='wrong-root' else 41
            for server in policy['servers']:
                if server['address']==f'{PREFIX}.{bad_ip}':
                    server['trust_anchor']=(RUNTIME/'pki/ca/rogue-ca.pem').read_text()
        save(directory/'servers.json',policy)
        (directory/'root.hints').write_text(f'. 3600 IN NS ns.root.test.\nns.root.test. 3600 IN A {PREFIX}.40\n')
        toml=(RUNTIME/'hickory/hickory.toml').read_text()
        toml=re.sub(r'allow_server = \[.*\]', f'allow_server = ["{PREFIX}.0/24"]',toml)
        toml += '\nconnect_timeout_ms = 300\n'
        if mode=='opportunistic':
            toml=toml.replace('opportunistic_encryption = "disabled"','opportunistic_encryption = { enabled = { max_concurrent_probes = 0 } }')
        (directory/'hickory.toml').write_text(toml)
        config['services'][mode]={'image':image,'pull_policy':'never',
            'command':['--config','/etc/hickory/hickory.toml','--workers','2'],
            'environment':{'RUST_LOG':'info,hickory_resolver=debug'},
            'volumes':[f'{directory}:/etc/hickory:ro'],
            'ports':[f'127.0.0.1:{port}:5300/tcp',f'127.0.0.1:{port}:5300/udp'],
            'networks':{'lab':{'ipv4_address':f'{PREFIX}.{suffix}'}}}
    save(WORK/'compose.json',config)
    (WORK/'source.patch').write_text(command(['git','-C',REPO,'diff','--binary'],check=True)['stdout'])
    extra={}
    # Published clean checkouts still need an empty snapshot for evidence export.
    (WORK/'source-extra').mkdir(parents=True,exist_ok=True)
    for relative in command(['git','-C',REPO,'ls-files','--others','--exclude-standard','-z'],check=True)['stdout'].split('\0'):
        if not relative: continue
        source=REPO/relative
        if not source.is_file(): raise RuntimeError('Cannot snapshot '+relative)
        target=WORK/'source-extra'/relative
        target.parent.mkdir(parents=True,exist_ok=True)
        shutil.copy2(source,target)
        extra[relative]=common.sha(source)
    save(WORK/'state.json',{'image_id':image,'binary_sha256':binary_hash,
        'source_commit':command(['git','-C',REPO,'rev-parse','HEAD'],check=True)['stdout'].strip(),
        'source_patch_sha256':common.sha(WORK/'source.patch'),'source_extra_sha256':extra})
    command(compose()+['up','-d'],timeout=90,check=True)
    print('Referral lab ready: strict 19740; opportunistic 19741.',flush=True)


def captured_case(out, manifest, case):
    """Inject one referral/channel failure and check expected TLS hops, forbidden endpoints
    and DNS status.
    """
    label,mode,qname,expected,required,forbidden,paused=case
    resolver_ip=f'{PREFIX}.{MODES[mode][0]}'
    port=MODES[mode][1]
    # Alter only the glue in the parent view for this rejection test.
    parent=WORK/'zones/db.test'
    original=parent.read_text()
    capture=None
    try:
        if label=='wrong-referral-address':
            parent.write_text(original.replace(f'ns.valid.test. IN A {PREFIX}.53',f'ns.valid.test. IN A {PREFIX}.58'))
            command(compose()+['restart','parent'],check=True)
            common.wait_listener(19801)
        if paused: command(compose()+['pause',*paused],check=True)
        command(compose()+['restart',mode],check=True)
        common.wait_listener(port)
        cid=command(compose()+['ps','-q',mode],check=True)['stdout'].strip()
        started=command(['docker','inspect',cid,'--format','{{.State.StartedAt}}'],check=True)['stdout'].strip()
        capture='ece498-referral-capture-'+uuid.uuid4().hex[:10]
        pcap=out/(label+'.pcap')
        command(['docker','run','-d','--name',capture,'--network',f'container:{cid}',
            '--cap-add','NET_RAW','--cap-add','NET_ADMIN','--user','0:0','-v',f'{out}:/capture',
            manifest['images']['capture'],'-i','any','-B','16384','-U','-s','0','-Z','root',
            '-w','/capture/'+pcap.name,'port 53 or port 853'],check=True)
        deadline=time.monotonic()+15
        while time.monotonic()<deadline:
            logs=command(['docker','logs',capture])
            if 'listening on' in logs['stdout']+logs['stderr']: break
            time.sleep(.2)
        else: raise RuntimeError('Capture did not start')
        result=command(['dig','-r','@127.0.0.1','-p',port,qname,'A','+tcp','+time=8','+tries=1','+noall','+answer','+comments'],timeout=12)
        time.sleep(1.2)
        command(['docker','kill','--signal=SIGINT',capture],check=True)
        command(['docker','wait',capture],timeout=10,check=True)
        capture_logs=command(['docker','logs',capture],check=True)
        save(out/(label+'-capture.json'),capture_logs)
        drops=re.search(r'(\d+) packets dropped by kernel',capture_logs['stdout']+capture_logs['stderr'])
        if not drops or int(drops[1]): raise RuntimeError('Capture dropped packets')
        def count(expression):
            return len(command(['tcpdump','-nn','-r',pcap,expression],check=True)['stdout'].splitlines())
        plaintext=count(f'src host {resolver_ip} and dst port 53')
        tls={ip:count(f'src host {resolver_ip} and dst host {PREFIX}.{ip} and dst port 853') for ip in required}
        forbidden_counts={ip:count(f'src host {resolver_ip} and dst host {PREFIX}.{ip}') for ip in forbidden}
        status=re.search(r'status: ([A-Z]+)',result['stdout'])
        status=status[1] if status else 'NO_RESPONSE'
        passed=(result['returncode']==0 and status==expected and plaintext==0 and all(tls.values())
            and not any(forbidden_counts.values()) and common.answer_received(result)==(expected=='NOERROR'))
        resolver_logs=command(['docker','logs','--since',started,cid],check=True)
        save(out/(label+'-resolver.json'),resolver_logs)
        # Certificate failures need their actual authentication error, not just SERVFAIL.
        errors=resolver_logs['stdout']+resolver_logs['stderr']
        if label in ['wrong-leaf-name','bad-address-dependency']:
            passed=passed and bool(re.search(r'NotValidForName|not valid for name|not valid for',errors,re.I))
        if label in ['untrusted-leaf','wrong-root-ca','wrong-parent-ca']:
            passed=passed and bool(re.search(r'UnknownIssuer|unknown issuer',errors,re.I))
        row=dict(case=label,mode=mode,query=result,expected=expected,status=status,passed=bool(passed),
                 outbound_port53=plaintext,tls_packets=tls,forbidden_packets=forbidden_counts,kernel_drops=int(drops[1]))
        save(out/(label+'.json'),row)
        print(('PASS' if passed else 'FAIL')+f' {label}: {status}, plaintext={plaintext}, TLS={tls}',flush=True)
        return row
    finally:
        if capture:
            command(['docker','kill','--signal=SIGINT',capture])
            command(['docker','rm','-f',capture])
        if paused: command(compose()+['unpause',*paused],check=True)
        if parent.read_text()!=original:
            parent.write_text(original)
            command(compose()+['restart','parent'],check=True)
            common.wait_listener(19801)


def run(selected):
    """Run independent plaintext controls and referral cases while saving public
    source/configuration evidence.
    """
    state=json.loads((WORK/'state.json').read_text())
    if common.sha(REPO/'target/debug/hickory-dns')!=state['binary_sha256']:
        raise RuntimeError('Binary changed: prepare this lab again')
    command(compose()+['up','-d'],timeout=90,check=True)
    manifest=json.loads((RUNTIME/'manifest.json').read_text())
    run_id=datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')+'-'+uuid.uuid4().hex[:6]
    out=BASE/'results'/('referrals-'+run_id)
    out.mkdir(parents=True)
    rows=[]
    controls=[]
    try:
        # Independently prove the insecure transport is available. NS queries at
        # the first two hops check real referrals; A queries check final servers.
        for service,(suffix,ns,cert,served) in ENDPOINTS.items():
            port=19800 if service=='root' else 19801 if service=='parent' else 19700+suffix
            common.wait_listener(port)
            qname='test.' if service=='root' else 'valid.test.' if service=='parent' else 'probe.'+served[0]
            kind='NS' if service in ['root','parent'] else 'A'
            for transport in ['+notcp','+tcp']:
                result=command(['dig','-r','@127.0.0.1','-p',port,qname,kind,transport,'+time=2','+tries=1','+noall','+answer','+authority','+comments'])
                content = bool(re.search(r'\bIN\s+NS\s+',result['stdout'])) if kind=='NS' else common.answer_received(result)
                passed=result['returncode']==0 and 'status: NOERROR' in result['stdout'] and content
                controls.append(dict(service=service,transport=transport,passed=passed,result=result))
                if not passed: raise RuntimeError('Independent DNS control failed: '+service)
        for case in CASES:
            if selected and case[0] not in selected: continue
            rows.append(captured_case(out,manifest,case))
    finally:
        save(out/'summary.json',dict(build=state,checks=rows,controls=controls,
            passed=sum(row['passed'] for row in rows),total=len(rows)))
        for file in ['state.json','source.patch','compose.json']:
            shutil.copy2(WORK/file,out/file)
        for directory in ['source-extra','zones',*MODES]:
            shutil.copytree(WORK/directory,out/'configuration'/directory)
        # Copy only public certificates. Private CA/server keys stay in runtime.
        for source in (WORK/'pki').glob('*/server.crt'):
            target=out/'certificates'/(source.parent.name+'.pem')
            target.parent.mkdir(exist_ok=True)
            shutil.copy2(source,target)
        shutil.copy2(Path(__file__),out/'referrals.py')
        lines=['# Authenticated referral tests','',f'**{sum(row["passed"] for row in rows)}/{len(rows)} checks passed; {sum(c["passed"] for c in controls)}/{len(controls)} independent controls passed.**','',
               '| Case | DNS result | Plaintext packets | Result |','|---|---|---:|---|']
        lines += [f'| {r["case"]} | {r["status"]} | {r["outbound_port53"]} | {"PASS" if r["passed"] else "FAIL"} |' for r in rows]
        lines += ['','Each case restarts Hickory and requires a separate capture with zero kernel drops.',
          'Successful cases require TLS traffic to root, parent and leaf; glueless cases also require the nameserver provider.',
          'No customer-zone local bindings are used. Server identities, addresses and CA roots are curated locally.',
          'Wrong referral identity/address cases are altered test-parent responses, not an on-path attack emulator.',
          'This implements controlled authenticated channel traversal, not signed SVCB/DELEG discovery or DNSSEC record signing.',
          'These are DNS-level tests; the previous HTTP-01 integration remains separate.']
        (out/'RESULTS.md').write_text('\n'.join(lines)+'\n')
        print('Evidence: '+str(out),flush=True)
    if not rows or not all(r['passed'] for r in rows):
        raise RuntimeError('Referral test failed; inspect retained evidence')
    save(WORK/'latest-results.json',dict(path=str(out)))


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=['prepare','run','stop'])
    parser.add_argument('--case',action='append',choices=[row[0] for row in CASES])
    args=parser.parse_args()
    if args.action=='prepare': prepare()
    elif args.action=='run': run(args.case)
    else: command(compose()+['down'],timeout=90,check=True)
