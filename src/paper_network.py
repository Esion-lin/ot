"""Paired, single-host OT trials over Linux TCP with bidirectional tc netem."""
from contextlib import ExitStack, nullcontext
import json
import os
import argparse
import ctypes
from collections import defaultdict
from math import isclose,isfinite
from pathlib import Path
import platform
from random import Random
from statistics import median, quantiles
from paper_speed import (Group, Engine, bind, extension, fast_trial, TRACE, TIMES,
                         HERE, small, large, inputs, digest, rows, write_csv)
from paper_link import Link, cmd

SIZES = (128,512,1024,2048,4096)
RATES = (5,10,25,50,100,1000)
LOCAL = (0,0,0)
LAN = (1000,1000,2)
WAN = (10,10,40)
EXTRA = ((80,80,2),(100,100,40),(1000,1000,40),
         (10,10,80),(1000,1000,80),(50,2,40),(2,50,40))
WORKERS = 12
BOOT = 10000


def profiles(n):
    return [LOCAL]+[(v,v,2) for v in RATES]+[WAN]+(list(EXTRA) if n==128 else [])


def configs(n):
    cfg = small.plans(n) if n==128 else large.plan(n)
    tag = 'packed' if n==128 else 'tuned'
    keys = ['csw',tag+'40',tag+'128','li']+(['core'] if n==128 else [])
    return {k:cfg[k] for k in keys}


def label(p):
    return {LOCAL:'local',LAN:'LAN',WAN:'WAN'}.get(p, 'sweep')


def archive(base):
    return {(int(r['N']),r['mode'],int(r['rep'])):r
            for d in ('comparison','frontier') for r in rows(base/d/'trials.csv')
            if int(r['N']) in SIZES and (int(r['N'])==128)==(d=='comparison')}


def schedule(n,count):
    rng = Random(3185141+n)
    seed = (small.SEED if n==128 else large.SEED)+1000*n
    cfg = configs(n)
    for rep in range(-2,count):
        tasks=profiles(n)
        rng.shuffle(tasks)
        for idx,profile in enumerate(tasks):
            group=list(cfg)
            if profile in EXTRA:
                group=group[:3]
            rng.shuffle(group)
            for slot,k in enumerate(group):
                yield rep,idx,profile,slot,k,seed+rep


def run(root,quick):
    expected = archive(root.parent)
    reps = 2 if quick else 32
    sizes = SIZES[:1] if quick else SIZES
    with ExitStack() as stack:
        # All namespace helper processes exit before starting any worker thread.
        links = {p:stack.enter_context(Link(p)) for p in profiles(128) if p != LOCAL}
        calibration = []
        for p, wire in links.items():
            calibration.append(dict(profile=label(p), **wire.calibrate()))
            print('calibration',calibration[-1],flush=True)
        write_csv(root/'calibration.csv',calibration)
        stats = [dict(profile=list(p), before=w.stats()) for p,w in links.items()]
        C=Group()
        stack.callback(C.close)
        E=Engine(C,WORKERS)
        stack.callback(E.close)
        bind(E)
        v=C.lib.OpenSSL_version
        v.argtypes,v.restype=[ctypes.c_int],ctypes.c_char_p
        cpu=next(x.split(':',1)[1].strip() for x in Path('/proc/cpuinfo').read_text().splitlines()
                 if x.startswith('model name'))
        meta=dict(os=platform.system(),release=platform.release(),arch=platform.machine(),
                  cpu=cpu,logical_cpus=os.cpu_count(),python=platform.python_version(),
                  openssl=v(0).decode(),threads=WORKERS,tc=cmd('tc','-V'),
                  transport='TCP/veth/netem',mtu=1500,reps=reps,warmups=2,
                  max_N=max(sizes),boot=BOOT,clock='perf_counter_ns')
        write_csv(root/'host.csv',[meta])
        print(meta,flush=True)
        for n in sizes:
            data=[]
            cfg=configs(n)
            for rep,idx,profile,slot,k,seed in schedule(n,reps):
                if idx==slot==0 and rep%8==0:
                    print('N',n,'blocks done',rep,flush=True)
                with (nullcontext() if profile==LOCAL else links[profile].batch()) as channel:
                    if k=='csw':
                        r=extension(E,n,rep,seed,link=channel)
                    else:
                        tag=k if k in ('core','li') else 'short'
                        r=fast_trial(E,n,tag,rep,seed,cfg[k],link=channel)
                if slot==0:
                    chosen=r['out_hash']
                assert chosen==r['out_hash']
                spans=channel.spans if channel else [0]*3
                assert len(spans)==3
                if rep>=0:
                    a=expected[n,k,rep]
                    assert all(str(r[f])==a[f] for f in TRACE),(n,k,rep)
                    data.append(dict(mode=k,profile=label(profile),profile_order=idx,slot=slot,down=profile[0],
                              up=profile[1],rtt=profile[2],**{f:r[f] for f in TRACE},
                              elapsed_ms=r['elapsed_ms'],**{'wire'+str(i+1)+'_ns':x for i,x in enumerate(spans)},
                              **{'phase'+str(i+1)+'_ms':r[f] for i,f in enumerate(TIMES[:-1])}))
            write_csv(root/f'trials_{n}.csv',data)
            print('N',n,'complete',len(data),flush=True)
        for rec,w in zip(stats,links.values(),strict=True):
            rec['after']=w.stats()
        (root/'qdisc.json').write_text(json.dumps(stats,indent=2)+'\n',encoding='utf8')


def validate(root):
    host, = rows(root/'host.csv')
    assert host['transport']=='TCP/veth/netem' and host['clock']=='perf_counter_ns'
    assert [int(host[k]) for k in ('threads','mtu','boot','warmups')]==[WORKERS,1500,BOOT,2]
    reps=int(host['reps'])
    sizes={2:SIZES[:1],32:SIZES}[reps]
    assert int(host['max_N'])==max(sizes)
    settings = profiles(128)[1:]
    stats = json.loads((root/'qdisc.json').read_text(encoding='utf8'))
    for profile,rec,cal in zip(settings,stats,rows(root/'calibration.csv'),strict=True):
        assert profile==tuple(rec['profile'])==tuple(int(cal[k]) for k in ('down','up','rtt'))
        assert cal['profile']==label(profile)
        samples=list(map(int,cal['samples_ns'].split()))
        assert len(samples)==10 and float(cal['echo_ms'])==round(median(samples)/1e6,5)
        assert min(samples) >= profile[2]*1e6*.95
        for side,rate in zip(('down','up'),profile[:2]):
            assert 0<float(cal[side+'_Mbps'])<rate*1.25
            before,after=rec['before'][side],rec['after'][side]
            for q in (before,after):
                assert q['kind']=='netem' and q['root'] and q['drops']==0
                assert q['options']['rate']['rate']==rate*125000
                assert isclose(q['options']['delay']['delay'],profile[2]/2000)
            assert after['packets']>before['packets'] and after['bytes']>before['bytes']
    expected=archive(root.parent)
    groups=defaultdict(list)
    for n in sizes:
        raw=iter(rows(root/f'trials_{n}.csv'))
        last=-1
        for rep,idx,profile,slot,k,seed in schedule(n,reps):
            if rep<0:
                continue
            r=next(raw)
            if last!=rep:
                _,bits,msgs=inputs(n,seed)
                selected=digest([pair[b] for pair,b in zip(msgs,bits,strict=True)])
                last=rep
            assert tuple(int(r[f]) for f in ('profile_order','slot','seed_input'))==(idx,slot,seed)
            assert tuple(int(r[f]) for f in ('down','up','rtt'))==profile
            assert r['profile']==label(profile) and r['mode']==k and r['out_hash']==selected
            assert all(r[f]==expected[n,k,rep][f] for f in TRACE)
            a,b,total=[int(r[f]) for f in ('first','second','total')]
            sizes_B=[a,b,total-a-b]
            assert sizes_B[-1]==32*n+(16 if k=='csw' else 0)
            phases=[float(r[f'phase{i}_ms']) for i in range(1,5)]
            elapsed=float(r['elapsed_ms'])
            assert all(isfinite(x) and x>0 for x in phases) and isclose(sum(phases),elapsed)
            spans=[int(r[f'wire{i}_ns']) for i in range(1,4)]
            down,up,rtt=profile
            for span,stage in zip(spans,phases[1:],strict=True):
                assert span<stage*1e6
                if profile==LOCAL:
                    assert span==0
                else:
                    # Only check propagation. TCP serialization includes headers,
                    # ACKs, window behavior and the scheduling granularity of netem.
                    assert span>=rtt*500000*.95, (profile,k,span)
            r.update(transport=sum(spans)/1e6)
            groups[n,profile,k].append(r)
        assert next(raw,None) is None
    return groups


def pct(values,n):
    return quantiles(values,n=100,method='inclusive')[n-1]


def summary(groups):
    for (n,(down,up,rtt),k),g in sorted(groups.items()):
        times=[float(r['elapsed_ms']) for r in g]
        wire=[r['transport'] for r in g]
        yield dict(N=n,profile=label((down,up,rtt)),down=down,up=up,rtt=rtt,mode=k,reps=len(g),total=int(g[0]['total']),
                   ms=round(median(times),6),q1=round(pct(times,25),6),q3=round(pct(times,75),6),
                   p95=round(pct(times,95),6),transport_ms=round(median(wire),6),
                   local_ms=round(median([a-b for a,b in zip(times,wire,strict=True)]),6))


def paired(groups):
    for (n,profile,k),g in sorted(groups.items()):
        if k in ('li','core','csw'):
            continue
        down,up,rtt=profile
        csw=groups[n,profile,'csw']
        times=[float(r['elapsed_ms']) for r in g]
        reference=[float(r['elapsed_ms']) for r in csw]
        delta=[a-b for a,b in zip(reference,times,strict=True)]
        ratios=[a/b for a,b in zip(reference,times,strict=True)]
        percent=[100*(a-b)/a for a,b in zip(reference,times,strict=True)]
        saved=int(csw[0]['total'])-int(g[0]['total'])
        rng=Random(220918+n)
        boot=[median(rng.choices(delta,k=len(g))) for _ in range(BOOT)]
        ci=quantiles(boot,n=1000,method='inclusive')
        yield dict(N=n,profile=label((down,up,rtt)),down=down,up=up,rtt=rtt,mode=k,reps=len(g),saved_B=saved,
                   ours_ms=round(median(times),6),csw_ms=round(median(reference),6),
                   saved_ms=round(median(delta),6),low95=round(ci[24],6),high95=round(ci[974],6),
                   saved_pct=round(median(percent),5),speedup=round(median(ratios),6),
                   faster=sum(x>0 for x in delta))


def check(root,save=False):
    groups=validate(root)
    for filename,calc in [('summary',summary),('paired',paired)]:
        data=list(calc(groups))
        p=root/(filename+'.csv')
        if save:
            write_csv(p,data)
        assert rows(p)==[{k:str(v) for k,v in r.items()} for r in data]
    print('Matched',sum(len(g) for g in groups.values()),'batches and',
          sum(n*len(g) for (n,pr,k),g in groups.items()),'selected outputs.')
    print('TCP trials',sum(len(g) for (n,p,k),g in groups.items() if p!=LOCAL))


if __name__=='__main__':
    if not __debug__:
        raise SystemExit('Enable assertions for all checks.')
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root',type=Path)
    options=parser.add_mutually_exclusive_group()
    options.add_argument('--quick',action='store_true')
    options.add_argument('--audit',action='store_true')
    args=parser.parse_args()
    if not args.audit:
        args.root.mkdir(parents=True,exist_ok=False)
        run(args.root,args.quick)
    check(args.root,save=not args.audit)
