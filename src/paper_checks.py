"""Cross-check the matched window runs, packed field parsing and witness recovery."""
import argparse
from collections import Counter
from dataclasses import replace
from itertools import product
from pathlib import Path
from random import Random
from math import isclose
from statistics import median,quantiles
from paper_audit import rows
from paper_experiments import Group, params, subset_tables
from paper_layouts import spec
from chained_ot import Q, Chain, Tape, lin, enc_points, replay, fixture
from paper_windows import SIZES,WIDTHS

def paired_check(root):
    data=rows(root/'submission/batches.csv')
    vals={(int(r['N']),r['mode'],int(r['rep'])):float(r['elapsed_ms']) for r in data}
    rng=Random(8964)
    for r in rows(root/'submission/paired.csv'):
        n,x,y,R=int(r['N']),r['left'],r['right'],int(r['runs'])
        diff=[vals[n,x,i]-vals[n,y,i] for i in range(R)]
        dist=[median(rng.choices(diff,k=R)) for j in range(10000)]
        q=quantiles(dist,n=1000,method='inclusive')
        assert all(isclose(v,float(r[k])) for k,v in zip(('delta','lo','hi'),(median(diff),q[24],q[974])))
    print('Serial timing contrasts and 10,000-resample intervals verified.')

def window_match(root):
    tab={}
    for r in rows(root/'extended/windows.csv'):
        key=tuple(int(r[f]) for f in ('N','rep','width'))
        assert key not in tab
        assert isclose(float(r['elapsed_ms']),sum(float(r[f]) for f in ('S1_ms','R2_ms','S3_ms','Rout_ms')))
        tab[key]=tuple(r[f] for f in ('seed_input','wire_hash','out_hash','total','attempts'))
    assert set(tab)==set(product(SIZES,range(20),WIDTHS))
    assert all(v==tab[n,i,0] for (n,i,w),v in tab.items())
    print('Matched 320 window records across widths, including wire and output digests.')

def subsets():
    class Count:
        def __init__(self): self.calls=0
        def add(self,x,y): self.calls+=1; return x+y
    tested=0
    for n in range(1,10):
        # Each row entry is a separate bit, so every subset has a unique sum.
        T=[[1<<k if i!=k else None for k in range(n)] for i in range(n)]
        m=2**n
        choices=[(j>>k)&1 for j in range(m) for k in range(n)]
        for w in range(1,9):
            C=Count()
            blocks=subset_tables(C,T,choices,n,m,w)
            lengths=[min(w,n-start) for start in range(0,n,w)]
            assert C.calls==sum((n-l)*(2**l-1-l)+l*(2**(l-1)-l) for l in lengths)
            for i,group in enumerate(blocks):
                for j in range(m):
                    assert sum(vals[masks[j]] or 0 for vals,masks in group)==j&~(1<<i)
                    tested+=1
    print(tested,'row sums across all choice masks for n = 1 through 9, widths 1 through 8.')

def replay_tests():
    C=Group()
    count=0
    try:
        for goal in (40,128):
            p,_=spec(128,8,goal,'packed')
            pad,_=spec(128,7,goal,'best')
            assert replace(pad,positions=0).ctx()!=pad.ctx()
            for cfg in [p,pad,replace(p,n=7,positions=111)]:
                for j in range(4):
                    rng=Random(401000+count)
                    cfg=replace(cfg,sid=(401000+count).to_bytes(16,'big'))
                    bases,s,*_=fixture(C,cfg,rng)
                    n,m=cfg.n,cfg.m
                    N=cfg.positions or n*m
                    xs=[[0,1,i%2,rng.getrandbits(1)][j] if i<N else 0 for i in range(n*m)]
                    ws=[[rng.randrange(Q),*xs[h*n:(h+1)*n]] for h in range(m)]
                    D=[lin(C,w,bases) for w in ws]
                    ro=Tape(cfg,rng.getrandbits(256))
                    sender=Chain(C,cfg,bases)
                    m1=enc_points(C,bases)+sender.fixed_tape(rng.getrandbits(256),s)(ro.ask)
                    start=len(ro.table)
                    rec=Chain(C,cfg,bases,m1,D)
                    prove=rec.fixed_tape(rng.getrandbits(256),ws)
                    proof=prove(ro.ask)
                    valid=rec.verify(proof,ro.ask)
                    assert valid
                    # An invalid high padding bit must be rejected by the decoder.
                    offset=cfg.head+32
                    if (cfg.n*cfg.b)%8:
                        changed=bytearray(proof); changed[offset]|=128
                        assert rec.verify(bytes(changed),ro.ask) is None
                    log=list(ro.table.items())
                    got=replay(rec,ro,start,valid,prove,64,rng,Counter())
                    assert log==list(ro.table.items()) and got==ws
                    assert all(C.same(d,lin(C,v,bases)) for d,v in zip(D,got,strict=True))
                    C.reset()
                    count+=1
    finally:C.close()
    print(count,'verified full-rank replay openings for packed, padded and non-byte-aligned fixtures.')

if __name__=='__main__':
    if not __debug__: raise SystemExit('Enable assertions.')
    ap=argparse.ArgumentParser()
    ap.add_argument('root',type=Path,nargs='?',default=Path('results/unified'))
    ap.add_argument('--replay',action='store_true')
    opt=ap.parse_args()
    paired_check(opt.root); window_match(opt.root); subsets()
    if opt.replay: replay_tests()
