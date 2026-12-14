"""Paired visibility ablation and bootstrap for the submission tables.
Only locally generated, deterministic test fixtures. No live participants.
"""
import argparse
import csv
from collections import Counter
from pathlib import Path
from random import Random
from statistics import median, quantiles
from dataclasses import replace

from chained_ot import Tape, Chain, Group, Q, enc_points, lin, replay
from compact_checks import WIDE
from paper_experiments import write_csv, params
from ot_replay_checks import fixture


class FinalOnly(Chain):
    def observe(self,pivot,child,answer):
        return None


def accepted_fixture(C,run):
    rng=Random(400002+run)
    cfg=replace(WIDE,sid=run.to_bytes(8,'big'))
    bases,s,_,_,_=fixture(C,cfg,rng)
    rows=[[rng.randrange(Q)]+[rng.getrandbits(1) for _ in range(cfg.n)] for j in range(cfg.m)]
    D=[lin(C,w,bases) for w in rows]
    # The last order string must have low three bits zero. Condition the
    # entire main execution by rejection, not by changing any oracle reply.
    tries=0
    while True:
        tries+=1
        tape=Tape(cfg,rng.getrandbits(256))
        first=Chain(C,cfg,bases)
        m1=enc_points(C,bases)+first.fixed_tape(rng.getrandbits(256),s)(tape.ask)
        start=len(tape.table)
        chain=Chain(C,cfg,bases,m1,D)
        prove=chain.fixed_tape(rng.getrandbits(256),rows,filters={cfg.tr-1:(7,0)})
        proof=prove(tape.ask)
        if proof is not None:
            records=chain.verify(proof,tape.ask)
            assert records
            break
    original=list(tape.table.items())
    pivot_seed=rng.getrandbits(256)
    result=dict(run=run,main_attempts=tries)
    for tag,verifier in [('prefix',chain),('final',FinalOnly(C,cfg,bases,m1,D))]:
        # Same starting tables and random streams, including the previously
        # materialized expansion entries. Private histories are isolated.
        copy=Tape(cfg,0,original,dict(tape.coeff_cache))
        stats=Counter()
        openings=replay(verifier,copy,start,records,prove,20,Random(pivot_seed),stats)
        if openings is not None:
            assert all(C.same(d,lin(C,w,bases)) for d,w in zip(D,openings,strict=True))
        assert list(copy.table.items())==original
        result[tag+'_ok']=int(openings is not None)
        result[tag+'_trials']=stats['forks']
        result[tag+'_partial']=stats['prefix_only']
    C.reset()
    return result


def timing_contrasts(folder):
    with (folder/'batches.csv').open(encoding='utf8') as file:
        data = {(int(r['N']),r['mode'],int(r['rep'])):r for r in csv.DictReader(file)}
    rng=Random(8964)
    result=[]
    for N,x,y in ([(n,'core','li') for n in (32,128,512,2048)]+
           [(128,'wide','one'),(128,'short','wide'),(128,'wide','core'),
            (128,'short','k30'),(128,'wide','p32')]):
        reps=sorted(i for (n,mode,i) in data if n==N and mode==x)
        diff=[]
        for i in reps:
            a,b=data[N,x,i],data[N,y,i]
            assert a['seed_input']==b['seed_input']
            diff.append(float(a['elapsed_ms'])-float(b['elapsed_ms']))
        sample=[median(rng.choices(diff,k=len(diff))) for _ in range(10000)]
        bounds=quantiles(sample,n=1000,method='inclusive')
        result.append(dict(N=N,left=x,right=y,runs=len(diff),delta=median(diff),lo=bounds[24],hi=bounds[974]))
    write_csv(folder/'paired.csv',result)
    for r in result:
        print(' '.join(str(round(v,4)) if isinstance(v,float) else str(v) for v in r.values()),flush=True)


if __name__=='__main__':
    if not __debug__:
        raise SystemExit('Enable assertions.')
    cli=argparse.ArgumentParser()
    cli.add_argument('folder',type=Path)
    cli.add_argument('--runs',type=int,default=32)
    opts=cli.parse_args()
    timing_contrasts(opts.folder)
    C=Group()
    try:
        cases=[accepted_fixture(C,j) for j in range(opts.runs)]
    finally:
        C.close()
    write_csv(opts.folder/'prefix.csv',cases)
    for key in cases[0]:
        print(key,'sum',sum(r[key] for r in cases),'median',median(r[key] for r in cases))
