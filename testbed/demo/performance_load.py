#!/usr/bin/env python3
"""Standard-library DNS load generator; no dig subprocess per timed request."""
import argparse
import asyncio
import json
import math
from pathlib import Path
import resource
import socket
import struct
import time

from pcap_dns import dns_name


def percentile(values, percent):
    """Return a linearly interpolated percentile, or None when there are no samples."""
    if not values:
        return None
    values = sorted(values)
    index = (len(values)-1)*percent/100
    low, high = math.floor(index), math.ceil(index)
    return values[low]+(values[high]-values[low])*(index-low)


def packet(name, identifier):
    """Encode one recursive A query with a caller-selected ID; reject invalid label
    lengths.
    """
    labels = name.rstrip('.').encode('ascii').split(b'.')
    if any(not label or len(label)>63 for label in labels):
        raise ValueError('Invalid test DNS name')
    return (struct.pack('!6H',identifier,0x0100,1,0,0,0)
            +b''.join(bytes([len(label)])+label for label in labels)+b'\0'+struct.pack('!HH',1,1))


def response(data, identifier, expected_name):
    """Validate a DNS reply and return its rcode plus A addresses owned by the queried
    name.

    Reject mismatched IDs/questions and truncation so malformed traffic cannot count as
    a fast success.
    """
    if len(data)<12:
        raise ValueError('Short DNS response')
    ident, flags, questions, answers, _, _ = struct.unpack_from('!6H',data)
    if ident!=identifier or not flags&0x8000 or flags&0x0200 or questions!=1:
        raise ValueError('Mismatched or truncated response')
    name, offset = dns_name(data,12)
    qtype,qclass = struct.unpack_from('!HH',data,offset)
    if name!=expected_name.rstrip('.').lower()+'.' or (qtype,qclass)!=(1,1):
        raise ValueError('Mismatched question')
    offset+=4
    ips=[]
    for _ in range(answers):
        owner, offset = dns_name(data,offset)
        kind, cls, ttl, size = struct.unpack_from('!HHIH',data,offset)
        offset+=10
        if offset+size>len(data):
            raise ValueError('Truncated record')
        if kind==1 and cls==1 and size==4 and owner==name:
            ips.append(socket.inet_ntoa(data[offset:offset+4]))
        offset+=size
    return flags&15, ips


async def run(args):
    """Schedule a fixed-rate UDP workload and retain every request outcome and timing.

    Service latency starts after obtaining a concurrency slot; scheduled latency
    includes generator lag and queueing. Report both so a delayed sender cannot silently
    hide waiting time.
    """
    loop=asyncio.get_running_loop()
    semaphore=asyncio.Semaphore(args.concurrency)
    start=loop.time()+.05
    samples=[]
    async def one(index):
        planned=start+index/args.rate
        await asyncio.sleep(max(0,planned-loop.time()))
        async with semaphore:
            sent=loop.time()
            name=(args.prefix+'-'+str(index) if args.unique else args.prefix)+'.probes.'+args.zone
            identifier=(index+17)%65536
            sock=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
            sock.setblocking(False)
            status, ips, error = None, [], None
            try:
                sock.connect(('127.0.0.1',args.port))
                await loop.sock_sendall(sock,packet(name,identifier))
                data=await asyncio.wait_for(loop.sock_recv(sock,65535),args.timeout)
                status,ips=response(data,identifier,name)
            except TimeoutError:
                error='timeout'
            except (OSError,ValueError,struct.error) as exc:
                error=type(exc).__name__+': '+str(exc)
            finally:
                sock.close()
            ended=loop.time()
            samples.append(dict(index=index,name=name,rcode=status,success=status==0 and '192.0.2.20' in ips,
                service_ms=(ended-sent)*1000,scheduled_ms=(ended-planned)*1000,
                send_lag_ms=(sent-planned)*1000,error=error,offset_seconds=sent-start))
    await asyncio.gather(*(one(index) for index in range(args.count)))
    elapsed=loop.time()-start
    samples.sort(key=lambda row:row['index'])
    successful=[row['service_ms'] for row in samples if row['success']]
    all_times=[row['service_ms'] for row in samples]
    usage=resource.getrusage(resource.RUSAGE_SELF)
    summary=dict(attempted=len(samples),successful=len(successful),success_rate=len(successful)/len(samples),
        servfail=sum(s['rcode']==2 for s in samples),timeouts=sum(s['error']=='timeout' for s in samples),
        malformed_or_io_errors=sum(s['error'] is not None and s['error']!='timeout' for s in samples),
        elapsed_seconds=elapsed,achieved_success_qps=len(successful)/elapsed,
        success_p50_ms=percentile(successful,50),success_p95_ms=percentile(successful,95),
        success_p99_ms=percentile(successful,99),all_outcomes_p50_ms=percentile(all_times,50),
        scheduled_p95_ms=percentile([s['scheduled_ms'] for s in samples],95),
        send_lag_p95_ms=percentile([s['send_lag_ms'] for s in samples],95),
        generator_cpu_seconds=usage.ru_utime+usage.ru_stime,generator_peak_rss_kib=usage.ru_maxrss)
    Path(args.output).write_text(json.dumps(dict(settings=vars(args),summary=summary,samples=samples),indent=2)+'\n')


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--port',type=int,required=True)
    parser.add_argument('--count',type=int,required=True)
    parser.add_argument('--rate',type=float,required=True)
    parser.add_argument('--concurrency',type=int,default=32)
    parser.add_argument('--timeout',type=float,default=8)
    parser.add_argument('--prefix',required=True)
    parser.add_argument('--zone',default='valid.test')
    parser.add_argument('--unique',action='store_true')
    parser.add_argument('--output',required=True)
    args=parser.parse_args()
    if args.count<1 or args.count>100000 or args.rate<=0 or args.concurrency<1:
        parser.error('Use a positive rate/concurrency and 1..100000 requests')
    asyncio.run(run(args))
