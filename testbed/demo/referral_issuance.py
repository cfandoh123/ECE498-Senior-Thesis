#!/usr/bin/env python3
"""Fresh HTTP-01 requests through the authenticated referral lab."""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import shutil
import time
import uuid

import referrals as lab
import issuance as acme

command, save = lab.command, lab.save
WORK = lab.WORK
WEB = lab.PREFIX+'.20'
CASES = [
    ('valid','strict','valid.test',True,[40,41,53],None),
    ('glueless','strict','glueless.test',True,[40,41,57,60],None),
    ('wrong-parent','wrong-parent','valid.test',False,[40,41],'UnknownIssuer|unknown issuer'),
    ('wrong-leaf','strict','badname.test',False,[40,41,54],'NotValidForName|not valid for name'),
    ('plaintext','strict','plain.test',False,[40,41,58],'refused|reset|unreachable'),
    ('bad-dependency','strict','badglue.test',False,[40,41,61],'NotValidForName|not valid for name'),
]


def prepare():
    """Add a separate Pebble and Nginx to the referral lab, preserving existing probe
    answers.
    """
    config=json.loads((WORK/'compose.json').read_text())
    old=json.loads((lab.RUNTIME/'authenticated-issuance/compose.json').read_text())
    for name in ['webroot','wrong-webroot']:
        (WORK/name).mkdir(exist_ok=True)
    (WORK/'webroot/health.txt').write_text('referral-issuance-ready\n')
    shutil.copy2(lab.RUNTIME/'authenticated-issuance/nginx.conf',WORK/'nginx.conf')
    shutil.copy2(lab.RUNTIME/'authenticated-issuance/pebble.json',WORK/'pebble.json')
    web=json.loads(json.dumps(old['services']['web']))
    web['volumes']=[f'{WORK / "nginx.conf"}:/etc/nginx/conf.d/default.conf:ro',f'{WORK / "webroot"}:/usr/share/nginx/html:ro']
    web['ports']=['127.0.0.1:19880:80']
    web['networks']={'lab':{'ipv4_address':WEB}}
    config['services']['web']=web
    pebble=json.loads(json.dumps(old['services']['pebble']))
    pebble['volumes']=[f'{WORK / "pebble.json"}:/lab/pebble.json:ro',f'{lab.BASE.parent / "pebble/test/certs"}:/test/certs:ro']
    pebble['ports']=['127.0.0.1:19810:14000','127.0.0.1:19850:15000']
    pebble['networks']={'lab':{'ipv4_address':lab.PREFIX+'.10'}}
    pebble['command'][-1]=lab.PREFIX+'.30:5300'
    config['services']['pebble']=pebble
    save(WORK/'compose.json',config)
    # Keep probe.* answers and earlier DNS-only tests unchanged.
    for zone in ['valid.test','glueless.test','badname.test','plain.test']:
        file=WORK/'zones'/('db.'+zone)
        line=f'*.issuance IN A {WEB}\n'
        if line not in file.read_text(): file.write_text(file.read_text()+line)
    command(lab.compose()+['up','-d'],timeout=90,check=True)
    command(lab.compose()+['restart','leaf','glueless','wrong-name','plaintext'],check=True)
    lab.common.wait_listener(19880)
    control=command(['curl','--noproxy','*','--fail','--silent','http://127.0.0.1:19880/health.txt'],check=True)
    if control['stdout']!='referral-issuance-ready\n': raise RuntimeError('Web control failed')
    save(WORK/'web-control.json',control)
    print('Referral issuance ready: Pebble 19810; web server 19880.',flush=True)


def run_case(out,run_id,case,manifest):
    """Attempt HTTP-01 issuance through real authenticated referrals with a fresh account
    and CA root.

    Require the expected TLS hops and certificate/authorization outcome; private Certbot
    state stays in runtime.
    """
    label,mode,zone,issue,hops,pattern=case
    directory=out/label
    directory.mkdir()
    domain=f'{label}-{run_id.lower()}.issuance.{zone}'
    resolver_ip=f'{lab.PREFIX}.{lab.MODES[mode][0]}'
    config=json.loads((WORK/'compose.json').read_text())
    config['services']['pebble']['command'][-1]=resolver_ip+':5300'
    save(directory/'compose.json',config)
    command(lab.compose()+['restart',mode],check=True)
    lab.common.wait_listener(lab.MODES[mode][1])
    command(['docker','compose','-f',directory/'compose.json','up','-d','--force-recreate','pebble'],timeout=45,check=True)
    lab.common.wait_listener(19810)
    deadline=time.monotonic()+15
    while True:
        try:
            root=acme.get_https('https://localhost:19850/roots/0')
            acme.get_https('https://localhost:19810/dir')
            break
        except OSError:
            if time.monotonic()>deadline: raise
            time.sleep(.2)
    (directory/'issuing-root.pem').write_bytes(root)
    pebble_id=command(lab.compose()+['ps','-q','pebble'],check=True)['stdout'].strip()
    inspected=json.loads(command(['docker','inspect',pebble_id],check=True)['stdout'])[0]
    env=dict(item.split('=',1) for item in inspected['Config']['Env'] if '=' in item)
    if env.get('PEBBLE_AUTHZREUSE')!='0' or env.get('PEBBLE_VA_ALWAYS_VALID','0').lower() not in ['0','false']:
        raise RuntimeError('Challenge validation must be enabled and authorization reuse disabled')
    if inspected['Config']['Cmd'][-1]!=resolver_ip+':5300': raise RuntimeError('Wrong DNS resolver')
    save(directory/'pebble-settings.json',dict(command=inspected['Config']['Cmd'],environment={k:v for k,v in env.items() if k.startswith('PEBBLE_')}))
    cid=command(lab.compose()+['ps','-q',mode],check=True)['stdout'].strip()
    started=command(['docker','inspect',cid,'--format','{{.State.StartedAt}}'],check=True)['stdout'].strip()
    capture=acme.start_capture(directory,cid,manifest['images']['capture'])
    client=WORK/'clients'/run_id/label
    client.mkdir(parents=True,mode=0o700)
    try:
        result=command(['env','TZ=UTC','REQUESTS_CA_BUNDLE='+str(acme.PEBBLE_CA),'certbot','certonly',
            '--non-interactive','--agree-tos','--register-unsafely-without-email','--server','https://localhost:19810/dir',
            '--preferred-challenges','http','--webroot','-w',WORK/'webroot','--config-dir',client/'config',
            '--work-dir',client/'work','--logs-dir',client/'logs','--cert-name',domain,'-d',domain],timeout=90)
        save(directory/'certbot.json',result)
    finally:
        acme.stop_capture(capture,directory)
    logs={}
    for name,service in [('hickory',mode),('pebble','pebble'),('nginx','web')]:
        service_id=command(lab.compose()+['ps','-q',service],check=True)['stdout'].strip()
        data=command(['docker','logs','--since',started,service_id],check=True)
        save(directory/(name+'.json'),data)
        logs[name]=data['stdout']+data['stderr']
    debug=(client/'logs/letsencrypt.log').read_text()
    (directory/'acme-debug.log').write_text(debug)
    statuses=acme.status_objects(debug)
    save(directory/'acme-statuses.json',statuses)
    leaf=client/'config/live'/domain/'cert.pem'
    chain=client/'config/live'/domain/'chain.pem'
    verified=False
    if leaf.exists():
        verify=command(['openssl','verify','-purpose','sslserver','-verify_hostname',domain,
            '-CAfile',directory/'issuing-root.pem','-untrusted',chain,leaf])
        save(directory/'chain-verification.json',verify)
        verified=verify['returncode']==0
        shutil.copy2(leaf,directory/'issued-cert.pem')
        shutil.copy2(chain,directory/'issued-chain.pem')
    messages=acme.read_dns_tcp(directory/'resolver.pcap')
    save(directory/'ca-dns-messages.json',messages)
    def packets(expression):
        return len(command(['tcpdump','-nn','-r',directory/'resolver.pcap',expression],check=True)['stdout'].splitlines())
    plaintext=packets(f'src host {resolver_ip} and dst port 53')
    tls={hop:packets(f'src host {resolver_ip} and dst host {lab.PREFIX}.{hop} and dst port 853') for hop in hops}
    hits=[line for line in logs['nginx'].splitlines() if f'host={domain} ' in line and '/.well-known/acme-challenge/' in line]
    checks={
        'fresh_account':'Account registered.' in result['stdout']+result['stderr'],
        'ca_used_hickory':any(not m['response'] and m['source']==lab.PREFIX+'.10' and m['destination']==resolver_ip and m['name']==domain+'.' for m in messages),
        'authenticated_chain':all(tls.values()),'no_plaintext':plaintext==0,
        'certificate_outcome':(result['returncode']==0 and verified and any(v.get('status')=='valid' and 'certificate' in v for v in statuses)) if issue
            else (result['returncode']!=0 and not leaf.exists() and any(v.get('status')=='invalid' and 'challenges' in v for v in statuses)),
        'http_proof':any('status=200 ' in line for line in hits) if issue else not hits,
    }
    if not issue:
        checks['dns_servfail']=any(m['response'] and m['source']==resolver_ip and m['destination']==lab.PREFIX+'.10' and m['name']==domain+'.' and m['rcode']==2 for m in messages)
        checks['specific_tls_error']=bool(re.search(pattern,logs['hickory'],re.I))
    if label=='wrong-parent':
        checks['child_not_contacted']=packets(f'src host {resolver_ip} and dst host {lab.PREFIX}.53')==0
    if label=='bad-dependency':
        checks['child_not_contacted']=packets(f'src host {resolver_ip} and dst host {lab.PREFIX}.60')==0
    row=dict(case=label,domain=domain,expected='issue' if issue else 'reject',passed=all(checks.values()),
        checks=checks,certificate_saved=leaf.exists(),chain_verified=verified,plaintext_packets=plaintext,tls_packets=tls)
    save(directory/'summary.json',row)
    print(('PASS' if row['passed'] else 'FAIL')+f' {label}: certificate={leaf.exists()}, plaintext={plaintext}, TLS={tls}',flush=True)
    return row


def run():
    """Save the six-case referral issuance matrix and restore the default Pebble resolver
    configuration.
    """
    manifest=json.loads((lab.RUNTIME/'manifest.json').read_text())
    state=json.loads((WORK/'state.json').read_text())
    if lab.common.sha(lab.REPO/'target/debug/hickory-dns')!=state['binary_sha256']:
        raise RuntimeError('Resolver changed: prepare the referral lab again')
    run_id=datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')+'-'+uuid.uuid4().hex[:6]
    out=lab.BASE/'results'/('referral-issuance-'+run_id)
    out.mkdir(parents=True)
    rows=[]
    try:
        for case in CASES: rows.append(run_case(out,run_id,case,manifest))
    except Exception as error:
        (out/'ERROR.txt').write_text(repr(error)+'\n')
        raise
    finally:
        command(lab.compose()+['up','-d','pebble'],timeout=45,check=True)
        save(out/'summary.json',dict(build=state,checks=rows,passed=sum(r['passed'] for r in rows),total=len(rows),requested_total=len(CASES)))
        for file in ['state.json','source.patch','compose.json','web-control.json']:
            shutil.copy2(WORK/file,out/file)
        for directory in ['source-extra','zones',*lab.MODES]:
            shutil.copytree(WORK/directory,out/'configuration'/directory)
        for name in ['referral_issuance.py','referrals.py','issuance.py','pcap_dns.py','demo.py']:
            shutil.copy2(Path(__file__).with_name(name),out/name)
        lines=['# Certificate issuance through authenticated referrals','',f'**{sum(r["passed"] for r in rows)}/{len(rows)} cases passed.**','',
            '| Case | Expected | Certificate saved | Chain verified | Plaintext packets | Result |',
            '|---|---|---|---|---:|---|']
        lines += [f'| {r["case"]} | {r["expected"]} | {r["certificate_saved"]} | {r["chain_verified"]} | {r["plaintext_packets"]} | {"PASS" if r["passed"] else "FAIL"} |' for r in rows]
        lines += ['','Each request has a fresh domain, account, Pebble CA process and empty resolver caches.',
            'Successful orders require a verified certificate chain and HTTP proof. Rejections require an invalid authorization, no certificate, a DNS SERVFAIL and the expected TLS failure.',
            'All cases require TLS traffic to the listed referral/dependency hops and zero outbound plaintext DNS. Packet captures require zero kernel drops.',
            'This is HTTP-01 issuance through a curated authenticated DNS hierarchy; it does not implement signed SVCB/DELEG discovery, DNSSEC record signing or full Crypto-DV.',
            'Private operational keys stay in runtime/clients. Repository TLS test keys in source-extra are explicitly public test fixtures.']
        (out/'RESULTS.md').write_text('\n'.join(lines)+'\n')
        print('Evidence: '+str(out),flush=True)
    if len(rows)!=len(CASES) or not all(r['passed'] for r in rows): raise RuntimeError('Issuance tests failed: inspect retained evidence')
    save(WORK/'latest-issuance-results.json',dict(path=str(out)))


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=['prepare','run'])
    args=parser.parse_args()
    prepare() if args.action=='prepare' else run()
