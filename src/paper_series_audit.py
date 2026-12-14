"""Reconstruct every session and verify medians and paired prefix contrasts."""
from collections import defaultdict
from functools import lru_cache
from hashlib import sha256
from math import isclose
from pathlib import Path
from random import Random
from statistics import median, quantiles
import argparse, json

from paper_audit import rows
from paper_emp_audit import verify_sources, ms
from paper_emp_build import HERE, SOURCE, TAG, SOURCES, FLAGS
from paper_series import (REPS,WARMUPS,SIZES,EMP,OURS,PROFILES,BOOT,fixture,schedule,
                          configs,mode,label,write_csv)

def host_check(root):
    verify_sources()
    h,=rows(root/'host.csv')
    assert (h['emp_tag'],h['tool_commit'],h['ot_commit'])==(TAG,SOURCES['emp-tool'][0],SOURCES['emp-ot'][0])
    assert h['adapter_sha256']==sha256((SOURCE/'paper_emp_series.cpp').read_bytes()).hexdigest()
    assert h['flags']==' '.join(FLAGS) and len(bytes.fromhex(h['library_sha256']))==32
    assert h['workers']=='1' and h['mtu']=='1500' and h['transport']=='TCP/veth/netem'
    assert int(h['warmups'])==WARMUPS and int(h['boot'])==BOOT and int(h['reps']) in (2,REPS)
    records=json.loads((root/'qdisc.json').read_text(encoding='utf8'))
    for p,q,cal in zip(PROFILES,records,rows(root/'calibration.csv'),strict=True):
        assert tuple(q['profile'])==p==tuple(int(cal[x]) for x in ('down','up','rtt'))
        samples=[int(t) for t in cal['samples_ns'].split()]
        assert label(p)==cal['profile'] and len(samples)==10 and min(samples)>=950000*p[2]
        assert round(median(samples)/1e6,5)==float(cal['echo_ms'])
        for side,rate in zip(('down','up'),p):
            assert 0<float(cal[side+'_Mbps'])<1.25*rate
            b,a=(q[k][side] for k in ('before','after'))
            assert a['bytes']>b['bytes'] and a['packets']>b['packets']
            for item in (b,a):
                assert item['kind']=='netem' and item['root'] and item['drops']==0
                assert item['options']['rate']['rate']==rate*125000
                assert isclose(item['options']['delay']['delay'],p[2]/2000)
    return int(h['reps'])

def validate(root,sizes,reps):
    groups=defaultdict(list)
    grid=[]
    for n in sizes:
        expected={}
        wire={}
        plans=configs(n)
        for k in OURS:
            cfg,params=plans[mode(n,k)]
            assert (cfg.positions or cfg.n*cfg.m)==n
            first=33*(1+cfg.n)+36*cfg.ts
            second=33*cfg.m+cfg.tr*(37+(cfg.b*cfg.n+7)//8)
            if n!=128: assert first+second==params['predicted']
            grid.append(dict(N=n,goal=k,n=cfg.n,m=cfg.m,kR=cfg.coeff_bits,b=cfg.b,
                             tS=cfg.ts,tR=cfg.tr,retries=cfg.retries,first=first,second=second,
                             total=first+second+32*n))
            wire[k,1]=(first+32*n,second)
        trials=iter(rows(root/f'trials_{n}.csv'))
        for rep,p,slot,k,seeds in schedule(n,reps==2):
            if rep<0: continue
            elapsed=volume=0
            for call,seed in enumerate(seeds,1):
                r=next(trials)
                assert tuple(int(r[x]) for x in ('N','rep','slot','call','seed_input'))==(n,rep,slot,call,seed)
                assert (r['mode'],r['profile'])==(k,label(p))
                if seed not in expected:
                    expected[seed]=sha256(fixture(n,seed)[2]).hexdigest()
                assert r['out_hash']==expected[seed]
                f,b,total,duration,session=(int(r[x]) for x in ('sent','reverse','total','elapsed_ns','session_ns'))
                assert min(f,b,duration)>0 and f+b==total and total>=32*n
                assert wire.setdefault((k,call),(f,b))==(f,b)
                if k in OURS or k=='emp-csw': assert (f,b)==wire[k,1]
                elapsed+=duration
                volume+=total
                if call==len(seeds): assert session>=elapsed
                else: assert session==0
                g=groups[n,label(p),call,k]
                assert len(g)==rep
                g.append((elapsed/call,volume/call,duration,total,session/call))
        assert next(trials,None) is None
    assert all(len(v)==reps for v in groups.values())
    return groups,grid

@lru_cache(None)
def ranks(count):
    # Resampling sorted paired observations uniformly is equivalent to
    # resampling unsorted observations. Reuse the same ranks at all prefixes.
    rng=Random(214751)
    return sorted(median(rng.choices(range(count),k=count)) for _ in range(BOOT))

def bounds(delta):
    d=sorted(delta)
    def at(i):
        a=ranks(len(d))[i]
        return d[int(a)] if int(a)==a else (d[int(a)]+d[int(a)+1])/2
    def endpoint(p):
        x=p*(BOOT-1)
        i=int(x)
        return ms(at(i)+(x-i)*(at(i+1)-at(i)))
    return endpoint(.025),endpoint(.975)

def statistics(groups):
    summary=[]
    paired=[]
    full=[]
    for (n,p,t,k),g in sorted(groups.items()):
        ts,bs,call,cost,session=zip(*g)
        q=quantiles(ts,method='inclusive')
        key=dict(N=n,profile=p,calls=t,mode=k,workers=1,reps=len(g))
        summary.append(dict(**key,ms=ms(median(ts)),q1=ms(q[0]),q3=ms(q[2]),
                            mean_B=round(median(bs),6),call_ms=ms(median(call)),call_B=int(median(cost))))
        if session[0]:
            full.append(dict(**key,outer_ms_per_call=ms(median(session)),
                             inner_ms_per_call=ms(median(ts)),mean_B=round(median(bs),6)))
        if k not in OURS: continue
        for c in EMP:
            other=groups[n,p,t,c]
            diffs=[a[0]-b[0] for a,b in zip(other,g,strict=True)]
            lo,hi=bounds(diffs)
            paired.append(dict(**key,control=c,saved_ms=ms(median(diffs)),low95=lo,high95=hi,
                               saved_B=round(median(a[1]-b[1] for a,b in zip(other,g,strict=True)),6),
                               wins=sum(d>0 for d in diffs)))
    return summary,paired,full

def first_calls(summary):
    indexed={(r['N'],r['mode'],r['profile']):r for r in summary if r['calls']==1}
    for n in sorted({n for n,_,_ in indexed}):
        for k in EMP+OURS:
            a,b=(indexed[n,k,p] for p in ('LAN','WAN'))
            assert a['call_B']==b['call_B']
            yield dict(N=n,mode=k,workers=1,reps=a['reps'],total_B=a['call_B'],
                       overhead_B=a['call_B']-32*n,LAN_ms=a['ms'],LAN_q1=a['q1'],LAN_q3=a['q3'],
                       WAN_ms=b['ms'],WAN_q1=b['q1'],WAN_q3=b['q3'])


def crossings(paired):
    sessions=defaultdict(list)
    for r in paired:
        sessions[r['N'],r['profile'],r['mode'],r['control']].append(r)
    for (n,p,k,c),seq in sorted(sessions.items()):
        if len(seq)<2: continue
        assert [q['calls'] for q in seq]==list(range(1,len(seq)+1))
        lead=[q['saved_ms']<0 for q in seq]
        last_nonlead=max((i for i,v in enumerate(lead,1) if not v),default=0)
        yield dict(N=n,profile=p,mode=k,control=c,max_calls=len(seq),
                   first_EMP_lead=next((i+1 for i,v in enumerate(lead) if v),''),
                   lead_through_end_from=last_nonlead+1 if lead[-1] else '',
                   first_saved_ms=seq[0]['saved_ms'],final_saved_ms=seq[-1]['saved_ms'])


def check(root,save):
    reps=host_check(root)
    groups,grid=validate(root,(128,) if reps==2 else SIZES,reps)
    summary,paired,full=statistics(groups)
    for name,data in [('summary',summary),('paired',paired),('sessions',full),('grid',grid),
                      ('first',list(first_calls(summary))),('crossings',list(crossings(paired)))]:
        path=root/(name+'.csv')
        if save: write_csv(path,data)
        assert rows(path)==[{k:str(v) for k,v in r.items()} for r in data],name
    print('Verified',len(full)*reps,'sessions,',len(summary)*reps,'calls,',
          sum(r['N']*reps for r in summary),'selected outputs,',len(paired),'paired contrasts.')

if __name__=='__main__':
    if not __debug__: raise SystemExit('Enable assertions.')
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument('root',type=Path,nargs='?',default=HERE/'results/unified/series')
    cli.add_argument('--audit',action='store_true')
    args=cli.parse_args()
    check(args.root,not args.audit)
