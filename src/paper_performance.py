"""Paired remeasurement of the published schedule and two compatible speedups.

Linux, local anonymous veth pairs only. No caller-supplied network endpoints.
The original network and workload series remain separate controls.
"""
import argparse
from collections import defaultdict
from contextlib import ExitStack, nullcontext
from hashlib import sha256
import ctypes, json, os, platform
from math import isclose, isfinite
from pathlib import Path
from random import Random
from statistics import median,quantiles
from time import perf_counter_ns

from paper_fast import AcceleratedEngine
from paper_garble import fixture,garble,evaluate,chosen,SIDE
from paper_network import (SIZES,LOCAL,LAN,WAN,WORKERS,BOOT,TRACE,TIMES,Group,Engine,Link,
                           configs,bind,extension,fast_trial,cmd,archive,rows,write_csv,label,
                           small,large)
LINKS=(LAN,WAN)
TARGETS=('40','128')


def schedule(n,count):
    rng=Random(814507+n)
    for rep in range(-2,count):
        tasks=[('ot',p) for p in (LOCAL,*LINKS)]
        if n==128: tasks.extend(('eq',p) for p in LINKS)
        rng.shuffle(tasks)
        for pos,(job,p) in enumerate(tasks):
            options=[('csw','base')]
            if p!=LOCAL:
                options.append(('csw','overlap'))
            for a in TARGETS:
                options.append((a,'base'))
                if job=='ot': options.append((a,'compute'))
                if p!=LOCAL: options.append((a,'overlap'))
            rng.shuffle(options)
            seed=(981200 if job=='eq' else (small.SEED if n==128 else large.SEED)+1000*n)+rep
            for slot,(a,version) in enumerate(options):
                yield rep,pos,job,p,slot,a,version,seed


def mode(n,a):
    if a=='csw': return a
    return ('packed' if n==128 else 'tuned')+a


class CircuitLink:
    def __init__(self,wire,side):
        self.wire,self.side=wire,side
        self.delivered=None
    def __call__(self,i,msg):
        return self.exchange(i,msg,None)[0]
    def exchange(self,i,msg,prepare):
        if i!=3:
            return self.wire.exchange(i,msg,prepare)
        data,prepared=self.wire.exchange(i,msg+self.side,prepare)
        self.delivered=data[len(msg):]
        return data[:len(msg)],prepared


def one(E,n,task,wire,plans):
    rep,pos,job,p,slot,a,version,seed=task
    app=job=='eq'
    k=mode(n,a)
    app_ns=0
    payload=None
    channel=wire
    if app:
        x,y=fixture(rep)
        start=perf_counter_ns()
        plain,side=garble(y,seed+9082200)
        app_ns=perf_counter_ns()-start
        payload=x,plain
        channel=CircuitLink(wire,side)
    kw=dict(application=payload,link=channel,overlap=version=='overlap')
    if k=='csw':
        r=extension(E,n,rep,seed,**kw)
    else:
        r=fast_trial(E,n,'short',rep,seed,plans[k],**kw)
    circuit=bit=''
    if app:
        start=perf_counter_ns()
        bit=evaluate(r['selected'],channel.delivered)
        app_ns+=perf_counter_ns()-start
        assert bit==int(x==y) and r['selected']==chosen(x,plain) and channel.delivered==side
        circuit=sha256(channel.delivered).hexdigest()
        r['out_hash']=sha256(r['selected']).hexdigest()
    spans=wire.spans if wire else [0]*3
    return dict(job=job,profile=label(p),position=pos,slot=slot,version=version,mode=k,
                **{f:r[f] for f in TRACE},circuit_hash=circuit,bit=bit,application_ns=app_ns,
                bytes=r['total']+(SIDE if app else 0),
                **{f'exchange{i+1}_ns':v for i,v in enumerate(spans)},
                **{f:r[f] for f in TIMES[:-1]},elapsed_ms=r['elapsed_ms']+app_ns*1e-6)


def run(root,quick):
    root.mkdir(parents=True,exist_ok=False)
    count=2 if quick else 32
    with ExitStack() as stack:
        wires={p:stack.enter_context(Link(p)) for p in LINKS}
        write_csv(root/'calibration.csv',[dict(profile=label(p),**w.calibrate()) for p,w in wires.items()])
        stats=[dict(profile=list(p),before=w.stats()) for p,w in wires.items()]
        C=Group()
        stack.callback(C.close)
        engines={}
        for version,cls in [('base',Engine),('compute',AcceleratedEngine)]:
            E=engines[version]=cls(C,WORKERS)
            stack.callback(E.close)
            bind(E)
        engines['overlap']=engines['compute']
        v=C.lib.OpenSSL_version
        v.argtypes,v.restype=[ctypes.c_int],ctypes.c_char_p
        cpu=next(x.split(':',1)[1].strip() for x in Path('/proc/cpuinfo').read_text().splitlines()
                 if x.startswith('model name'))
        host=dict(os=platform.system(),release=platform.release(),arch=platform.machine(),cpu=cpu,
                  logical_cpus=os.cpu_count(),threads=WORKERS,python=platform.python_version(),
                  openssl=v(0).decode(),tc=cmd('tc','-V'),transport='TCP/veth/netem',mtu=1500,
                  reps=count,warmups=2,boot=BOOT,clock='perf_counter_ns')
        print(host,flush=True)
        write_csv(root/'host.csv',[host])
        for n in (SIZES[:1] if quick else SIZES):
            plans=configs(n)
            data=[]
            for task in schedule(n,count):
                rep,pos,job,p,slot,a,version,seed=task
                if pos==slot==0 and rep%8==0: print('N',n,'block',rep,flush=True)
                with (wires[p].batch() if p!=LOCAL else nullcontext()) as wire:
                    r=one(engines[version],n,task,wire,plans)
                if rep>=0: data.append(r)
            write_csv(root/f'trials_{n}.csv',data)
            print('N',n,'timed',len(data),flush=True)
        for rec,wire in zip(stats,wires.values(),strict=True):
            rec['after']=wire.stats()
        (root/'qdisc.json').write_text(json.dumps(stats,indent=2)+'\n',encoding='utf8')


def validate(root,reference):
    host,=rows(root/'host.csv')
    count=int(host['reps'])
    assert count in (2,32) and int(host['warmups'])==2
    assert int(host['threads'])==WORKERS and int(host['boot'])==BOOT
    assert host['transport']=='TCP/veth/netem' and int(host['mtu'])==1500
    assert host['clock']=='perf_counter_ns'
    stats=json.loads((root/'qdisc.json').read_text(encoding='utf8'))
    for p,item,r in zip(LINKS,stats,rows(root/'calibration.csv'),strict=True):
        assert tuple(item['profile'])==p==tuple(int(r[k]) for k in ('down','up','rtt'))
        assert label(p)==r['profile']
        times=list(map(int,r['samples_ns'].split()))
        assert len(times)==10 and min(times)>=p[2]*950000
        assert round(median(times)/1e6,5)==float(r['echo_ms'])
        for side,rate in zip(('down','up'),p):
            assert 0<float(r[side+'_Mbps'])<rate*1.25
            b,e=(item[stage][side] for stage in ('before','after'))
            assert e['bytes']>b['bytes'] and e['packets']>b['packets']
            for q in (b,e):
                assert q['root'] and q['kind']=='netem' and q['drops']==0
                assert q['options']['rate']['rate']==rate*125000
                assert isclose(q['options']['delay']['delay'],p[2]/2000)
    base=archive(reference)
    app={(r['mode'],int(r['rep'])):r for r in rows(reference/'workload/trials.csv')
         if r['job']=='eq' and r['threads']=='12' and r['profile']=='LAN'}
    groups=defaultdict(list)
    for n in (SIZES[:1] if count==2 else SIZES):
        stream=iter(rows(root/f'trials_{n}.csv'))
        for rep,pos,job,p,slot,a,version,seed in schedule(n,count):
            if rep<0: continue
            r=next(stream)
            k=mode(n,a)
            assert tuple(int(r[f]) for f in ('N','rep','position','slot','seed_input'))==(n,rep,pos,slot,seed)
            assert (r['profile'],r['job'],r['mode'],r['version'])==(label(p),job,k,version)
            if job=='ot':
                assert all(r[f]==base[n,k,rep][f] for f in TRACE),(job,n,rep,k,version)
                assert r['bit']==r['circuit_hash']=='' and int(r['application_ns'])==0
                assert int(r['bytes'])==int(r['total'])
            else:
                a0=app[k,rep]
                for t,f in [('wire_hash','ot_digest'),('out_hash','selected_digest'),('bit','result'),
                            ('circuit_hash','circuit_digest'),('attempts','attempts'),('bytes','total'),
                            ('seed_input','seed'),('first','first'),('second','second')]:
                    assert r[t]==a0[f],(job,n,rep,k,version,t)
                assert int(r['total'])+SIDE==int(r['bytes']) and int(r['application_ns'])>0
            assert int(r['setup'])+32*n==int(r['total'])
            phases=[float(r[x]) for x in TIMES[:-1]]
            assert all(isfinite(x) and x>0 for x in phases)
            assert isclose(sum(phases)+int(r['application_ns'])/1e6,float(r['elapsed_ms']))
            for i in (1,2,3):
                v=int(r[f'exchange{i}_ns'])
                assert v<phases[i]*1e6 and (v==0 if p==LOCAL else v>=p[2]*475000)
            groups[job,n,label(p),k,version].append(r)
        assert next(stream,None) is None
    return groups


def summarize(groups):
    for (job,n,profile,k,version),group in sorted(groups.items()):
        times=[float(r['elapsed_ms']) for r in group]
        q=quantiles(times,n=100,method='inclusive')
        yield dict(job=job,N=n,profile=profile,mode=k,version=version,count=len(group),
                   bytes=group[0]['bytes'],ms=round(median(times),6),q1=round(q[24],6),
                   q3=round(q[74],6),p95=round(q[94],6))


def compare(groups):
    for (job,n,profile,k,version),group in sorted(groups.items()):
        if version=='base': continue
        refs=[(k,'base')]
        if k!='csw' and version=='overlap':
            if job=='ot': refs.append((k,'compute'))
            refs.append(('csw','overlap'))
        for ref,other in refs:
            control=groups[job,n,profile,ref,other]
            assert [r['rep'] for r in control]==[r['rep'] for r in group]
            x=[float(r['elapsed_ms']) for r in control]
            y=[float(r['elapsed_ms']) for r in group]
            d=[a-b for a,b in zip(x,y,strict=True)]
            percent=[100*(a-b)/a for a,b in zip(x,y,strict=True)]
            rng=Random(912012+n)
            intervals=quantiles([median(rng.choices(d,k=len(d))) for _ in range(BOOT)],
                                n=1000,method='inclusive')
            yield dict(job=job,N=n,profile=profile,mode=k,version=version,ref=ref,control=other,
                       count=len(d),before_ms=round(median(x),6),after_ms=round(median(y),6),
                       saved_ms=round(median(d),6),low95=round(intervals[24],6),
                       high95=round(intervals[974],6),saved_pct=round(median(percent),5),
                       wins=sum(t>0 for t in d))


def check(root,reference,save):
    groups=validate(root,reference)
    for name,fn in [('summary',summarize),('paired',compare)]:
        data=list(fn(groups))
        file=root/(name+'.csv')
        if save: write_csv(file,data)
        assert rows(file)==[{k:str(v) for k,v in r.items()} for r in data],name
    print('Paired performance study verified',sum(len(g) for g in groups.values()),'batches and',
          sum(n*len(g) for (_,n,_,_,_),g in groups.items()),'outputs')


if __name__=='__main__':
    if not __debug__: raise SystemExit('Enable assertions.')
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument('root',type=Path)
    cli.add_argument('--reference',type=Path,default=Path('results/unified'))
    cli.add_argument('--quick',action='store_true')
    cli.add_argument('--audit',action='store_true')
    arg=cli.parse_args()
    if not arg.audit:
        run(arg.root,arg.quick)
    check(arg.root,arg.reference,not arg.audit)
