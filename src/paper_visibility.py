"""Replay complete P-256 branches once and evaluate nested per-label caps.
All keys, coins and messages are synthetic. No timing measurement here.
"""
import argparse
from dataclasses import replace
from pathlib import Path
from random import Random
from statistics import median
from collections import defaultdict
from compact_checks import WIDE
from chained_ot import Tape, Chain, Group, Q, enc_points, insert, lin
from ot_replay_checks import fixture
from paper_audit import rows
from paper_experiments import write_csv

POLICIES = {'open':{}, 'first':{0:(7,0)}, 'last':{5:(7,0)},
            'spread':{1:(1,0),3:(1,0),5:(1,0)}, 'every':{i:(1,0) for i in range(6)}}
CAPS = (15,16,18,20,24,28,32,36,40,44,48)
ARMS = ('prefix','final')
D = WIDE.m
T = WIDE.tr

def generate(C,policy,rep):
    sid=9381200+10000*list(POLICIES).index(policy)+rep
    rng=Random(sid)
    cfg=replace(WIDE,sid=sid.to_bytes(8,'big'))
    bases,s,_,_,_=fixture(C,cfg,rng)
    witnesses=[[rng.randrange(Q)]+[rng.getrandbits(1) for _ in range(cfg.n)] for _ in range(D)]
    desc=[lin(C,w,bases) for w in witnesses]
    keep=len(C.points)
    tries=0
    while True:
        tries+=1
        tape=Tape(cfg,rng.getrandbits(256))
        first=Chain(C,cfg,bases)
        m1=enc_points(C,bases)+first.fixed_tape(rng.getrandbits(256),s)(tape.ask)
        start=len(tape.table)
        chain=Chain(C,cfg,bases,m1,desc)
        prove=chain.fixed_tape(rng.getrandbits(256),witnesses,filters=POLICIES[policy])
        proof=prove(tape.ask)
        if proof is not None:
            main=chain.verify(proof,tape.ask)
            assert main
            break
        # Release temporary curve allocations, retaining the common statement.
        for p in C.points[keep:]: C.free(p)
        del C.points[keep:]
    entries=list(tape.table.items())
    index={k:i for i,(k,_) in enumerate(entries)}
    order=[index[k] for k,_,_ in main]
    assert len(main)==T and min(order)>=start and order==sorted(set(order))
    for layer,(label,c,z) in enumerate(main):
        matrices={a:{} for a in ARMS}
        hits={a:[] for a in ARMS}
        extra=completed=0
        for b in matrices.values(): assert insert(b,c,z)
        for i in range(1,max(CAPS)+1):
            # Independent private suffixes. Both rules inspect the very same
            # branch. The expansion function remains common to all restarts.
            branch=Tape(cfg,rng.getrandbits(256),entries[:order[layer]],tape.coeff_cache)
            answer=branch.ask(label)
            visible=None
            def ask(q):
                nonlocal visible
                if visible is None: visible=chain.observe(label,q,answer)
                return branch.ask(q)
            check=chain.verify(prove(ask),ask)
            final=next((row for k,_,row in check if k==label),None) if check else None
            if final is not None: completed+=1
            if visible is not None and final is None: extra+=1
            for a,row in [('prefix',visible if visible is not None else final),('final',final)]:
                b=matrices[a]
                if row is not None and len(b)<=D and insert(b,answer[0][-D:],row):
                    hits[a].append(i)
                    if len(b)==D+1:
                        opening=[b[j][D+1:] for j in range(1,D+1)]
                        assert all(C.same(d,lin(C,v,bases)) for d,v in zip(desc,opening,strict=True))
            for p in C.points[keep:]: C.free(p)
            del C.points[keep:]
        assert list(tape.table.items())==entries
        yield dict(policy=policy,rep=rep,sid=sid,main_attempts=tries,layer=layer+1,
                   cap=max(CAPS),completed=completed,extra=extra,
                   **{a:' '.join(map(str,hits[a])) for a in ARMS})
    C.reset()

def analyze(data):
    groups=defaultdict(dict)
    for r in data:
        pol,rep,h=r['policy'],int(r['rep']),int(r['layer'])
        assert int(r['sid'])==9381200+10000*list(POLICIES).index(pol)+rep
        assert h not in groups[pol,rep] and int(r['main_attempts'])>=1
        assert int(r['cap'])==max(CAPS)
        assert 0<=int(r['completed'])<=max(CAPS)-int(r['extra'])<=max(CAPS)
        if h==T: assert int(r['extra'])==0
        hs={a:list(map(int,r[a].split())) for a in ARMS}
        for a,lst in hs.items():
            assert len(lst)<=D and lst==sorted(set(lst)) and all(1<=i<=max(CAPS) for i in lst)
        assert len(hs['final'])<=int(r['completed']) and len(hs['prefix'])<=int(r['completed'])+int(r['extra'])
        assert len(hs['prefix'])>=len(hs['final'])
        assert all(x<=y for x,y in zip(hs['prefix'],hs['final']))
        if h==T: assert hs['final']==hs['prefix']
        groups[pol,rep][h]=(int(r['main_attempts']),{a:(l[-1] if len(l)==D else max(CAPS)+1) for a,l in hs.items()})
    count=len(groups)//len(POLICIES)
    assert count>0 and count*len(POLICIES)==len(groups)
    for pol in POLICIES:
        cases=[groups[pol,i] for i in range(count)]
        assert all(set(g)==set(range(1,T+1)) and len({v[0] for v in g.values()})==1 for g in cases)
        for cap in CAPS:
            res=dict(policy=pol,cap=cap,starts=count,candidates=sum(g[1][0] for g in cases))
            for a in ARMS:
                costs=[]
                ok=0
                for g in cases:
                    cost=0
                    for h in range(1,T+1):
                        stop=g[h][1][a]
                        cost+=min(cap,stop)
                        if stop<=cap:
                            ok+=1
                            break
                    costs.append(cost)
                res[a+'_ok']=ok
                res[a+'_median']=median(costs)
                res[a+'_total']=sum(costs)
            assert res['prefix_ok']>=res['final_ok']
            if cap<D: assert res['prefix_ok']==0
            yield res

def case(pair):
    """An independent, untimed replay. No OpenSSL state crosses processes."""
    C=Group()
    try:
        return list(generate(C,*pair))
    finally:
        C.close()


def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('folder',type=Path)
    ap.add_argument('--runs',type=int,default=48)
    ap.add_argument('--audit',action='store_true')
    opt=ap.parse_args()
    raw=opt.folder/'visibility.csv'
    summary=opt.folder/'visibility_summary.csv'
    if not opt.audit:
        assert 0<opt.runs<10000
        opt.folder.mkdir(parents=True,exist_ok=True)
        data=[]
        from concurrent.futures import ProcessPoolExecutor
        from itertools import product
        with ProcessPoolExecutor(max_workers=min(6,opt.runs)) as pool:
            for i,records in enumerate(pool.map(case,product(POLICIES,range(opt.runs))),1):
                data.extend(records)
                if i%opt.runs==0:
                    print('finished',records[0]['policy'],flush=True)
        write_csv(raw,data)
    data=rows(raw)
    result=list(analyze(data))
    if opt.audit: assert rows(summary)==[{k:str(v) for k,v in r.items()} for r in result]
    else: write_csv(summary,result)
    print(len(data)//T,'accepted starts,',len(data)*max(CAPS),'private continuations')
    for s in result:
        if s['cap'] in (16,20,32,48): print(*s.values())

if __name__=='__main__':
    if not __debug__: raise SystemExit('Enable assertions.')
    main()
