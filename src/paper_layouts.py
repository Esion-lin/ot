"""Padded rectangles and fixed-width packing for P-256 batched OT.
Uses exact comparisons for the extraction, retry and expansion certificates.
These are separate error terms. There is no estimate of group hardness here.
"""
from pathlib import Path
from fractions import Fraction as F
from functools import lru_cache
from math import log2, isqrt, isclose
from random import Random
from dataclasses import replace
from statistics import median, quantiles
from collections import defaultdict
import argparse
from paper_audit import rows,minimum
from paper_experiments import trial, write_csv, Group
from chained_ot import Config

U=2**40
BUDGET=2**32
EUP=F(2718282,1000000)
GOALS=(40,128)
TESTS=(127,128,129,257,509)
WIDTHS={40:(29,37,4096,F(2)),128:(26,34,20992,F(5,4))}

def bits(p): return round(log2(p.denominator)-log2(p.numerator),5)

@lru_cache(None)
def table(m,k):
    if k==30:
        # Old Short rule with e rounded up. First locate r in logs, then
        # verify the selected threshold by an integer comparison.
        r=3584
        def bound(r):
            return (r-m)*(30-log2(float(EUP)*(U-m)/(r-m)))-m*log2(float(EUP)*U/m)
        while bound(r)<160: r+=256
        def exact(r):
            return ((2718282*U)**m*(2718282*(U-m))**(r-m)<<160) <= (
                    (1000000*m)**m*(1000000*(r-m)*2**30)**(r-m))
        assert exact(r) and (r==3584 or not exact(r-256))
        return r,round(bound(r),5)
    kr,_,r,z=next(v for v in WIDTHS.values() if v[0]==k)
    assert m==16 and k==kr
    exponent=(z-1)*U/2**k
    assert exponent.denominator==1
    bound=U**m*EUP**int(exponent)/z**(r-m)
    assert bound<F(1,2**160)
    return r,bits(bound)

@lru_cache(None)
def layers(m,goal,k=30):
    ts,es=minimum(1,F(1,2**32),BUDGET,goal)
    r,tb=table(m,k)
    tr,er=minimum(m,F(r,U),BUDGET,goal)
    return ts,tr,r,es,er,tb

def price(n,m,goal):
    ts,tr,*_=layers(m,goal)
    return 33*(n+m+1)+ts*36+tr*(37+5*n)

def sweep():
    # Check all admissible row counts. The retry cap is certified below.
    for goal in GOALS:
        for N in range(1,513):
            choices=[]
            for n in range(1,N+1):
                m=(N+n-1)//n
                cost=price(n,m,goal)
                choices.append((cost,n*m-N,n,m))
            best=min(choices)
            exact=min(x for x in choices if x[1]==0)
            bal=choices[isqrt(N-1)]
            row=dict(N=N,goal=goal)
            for name,setting in [('best',best),('square',bal),('exact',exact)]:
                for key,x in zip(('B','pad','n','m'),setting,strict=True): row[name+'_'+key]=x
            yield row

def certify_grid():
    # Exact lower bound by monotonicity: for each n, the largest
    # possible m in the sweep occurs at N=512. Covers every candidate.
    for n in range(1,513):
        m=(512+n-1)//n
        assert (1-F(m,1024))**n>=F(9,25)
    assert max(layers(m,g)[1] for g in GOALS for m in range(1,513))<=256
    assert 256*F(16,25)**224 < F(1,2**128)

def spec(N,n,g,design):
    m=(N+n-1)//n
    k,b,J=30,40,48 if N==128 else 224
    if design in ('packed','widebox'):
        assert N==128 and n==8
        k,b,*_=WIDTHS[g]
        J=128
        if design=='widebox': b=40
    ts,tr,r,es,er,tb=layers(m,g,k)
    cfg=Config(n=n,m=m,k=32,b=b,seed_bits=40,coeff_bits=k,ts=ts,tr=tr,
               retries=J,positions=N if n*m>N else 0)
    ok=(1-F(cfg.margin,2**b))**n
    fail=tr*(1-ok)**J
    assert 0<ok<=1 and fail<=F(1,2**128)
    return cfg,dict(goal=g,design=design,padding=n*m-N,tS=ts,tR=tr,r=r,kR=k,b=b,J=J,
                    ESbits=es,ERbits=er,tablebits=tb,retrybits=bits(fail),accept=round(float(ok),9))

def configs(grid):
    plans={}
    for row in grid:
        N,g=row['N'],row['goal']
        if N not in TESTS: continue
        modes={'best':row['best_n'],'square':row['square_n']}
        if N==128: modes.update(short=8,widebox=8,packed=8)
        used=set()
        for mode,n in modes.items():
            if N==128 and mode=='best' and n==8: continue
            cfg,par=spec(N,n,g,mode)
            if cfg in used: continue
            plans[N,g,mode]=(cfg,par)
            used.add(cfg)
    return plans

def codec_tests():
    # Include non-byte totals even though the timed packed sizes use n=8.
    count=bad=0
    rng=Random(44005)
    for n in range(1,17):
        for b in (34,37,40):
            cfg=Config(n=n,m=16,k=32,coeff_bits=26,b=b,seed_bits=40)
            for xs in [(cfg.margin,)*n, (2**b-1,)*n]+[tuple(rng.randrange(cfg.margin,2**b) for i in range(n)) for j in range(32)]:
                blob=cfg.short_encode(xs)
                assert cfg.short_decode(blob)==xs
                if b==40: assert blob==b''.join(x.to_bytes(5,'big') for x in xs)
                count+=1
            invalid=[bytes(cfg.packed_size),blob[:-1],b'\0'+blob]
            if n*b%8: invalid.append(bytes([blob[0]|128])+blob[1:])
            for data in invalid:
                try: cfg.short_decode(data)
                except ValueError: bad+=1
                else: raise AssertionError('non-canonical code accepted')
    print('codec vectors',count,'invalid encodings rejected',bad,flush=True)

def generate(plans,reps):
    C=Group()
    data=[]
    try:
        for N in TESTS:
            order=[key for key in plans if key[0]==N]
            rand=Random(448092+N)
            for rep in range(-2,reps):
                rand.shuffle(order)
                outputs=set()
                for key in order:
                    row=trial(C,N,'short',rep,60200000+1000*N+rep,plans[key],trace=True)
                    outputs.add(row['out_hash'])
                    if rep>=0: data.append(row)
                assert len(outputs)==1
            print('measured',N,len(order)*reps,'batches',flush=True)
    finally: C.close()
    return data

def analyze(plans,data):
    values=defaultdict(dict)
    outputs={}
    for row in data:
        N,g,i=(int(row[k]) for k in ('N','goal','rep'))
        key=N,g,row['design']
        cfg,par=plans[key]
        assert (int(row['n']),int(row['m']))==(cfg.n,cfg.m)
        assert all(str(v)==str(row[k]) for k,v in par.items())
        assert int(row['seed_input'])==60200000+1000*N+i
        assert outputs.setdefault((N,i),row['out_hash'])==row['out_hash']
        assert cfg.tr<=int(row['attempts'])<=cfg.tr*cfg.retries
        a=33*(cfg.n+1)+36*cfg.ts
        b=33*cfg.m+cfg.tr*(37+(cfg.n*cfg.b+7)//8)
        assert [int(row[k]) for k in ('first','second','setup','total')]==[a,b,a+b,a+b+32*N]
        assert isclose(float(row['elapsed_ms']),sum(float(row[k]) for k in ('S1_ms','R2_ms','S3_ms','Rout_ms')))
        assert i not in values[key]
        values[key][i]=row
    assert set(values)==set(plans)
    R=len(data)//len(plans)
    assert all(set(v)==set(range(R)) for v in values.values())
    rng=Random(621853)
    for key in sorted(values):
        N,g,d=key
        ref='short' if N==128 else ('square' if (N,g,'square') in plans else 'best')
        group=values[key]
        base=values[N,g,ref]
        t=[float(group[i]['elapsed_ms']) for i in range(R)]
        diff=[v-float(base[i]['elapsed_ms']) for i,v in enumerate(t)]
        qs=quantiles([median(rng.choices(diff,k=R)) for _ in range(10000)],n=1000,method='inclusive')
        lo,mid,hi=quantiles(t,method='inclusive')
        r=group[0]
        keys=('N','goal','design','n','m','padding','kR','b','tS','tR','J','r','setup','accept','ESbits','ERbits','retrybits','tablebits')
        yield dict(**{k:r[k] for k in keys},reps=R,attempts=sum(int(row['attempts']) for row in group.values()),
                   q1=round(lo,5),ms=round(mid,5),q3=round(hi,5),ref=ref,delta=round(median(diff),5),
                   lo=round(qs[24],5),hi=round(qs[974],5))

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('folder',type=Path)
    ap.add_argument('--reps',type=int,default=32)
    ap.add_argument('--audit',action='store_true')
    opt=ap.parse_args()
    assert 2<=opt.reps<=1000
    codec_tests()
    grid=list(sweep())
    certify_grid()
    plans=configs(grid)
    for g in GOALS:
        src=[r for r in grid if r['goal']==g]
        print(g,'improved on square',sum(r['best_B']<r['square_B'] for r in src),
              'improved on exact',sum(r['best_B']<r['exact_B'] for r in src))
        print(src[127])
    root=opt.folder
    root.mkdir(parents=True,exist_ok=True)
    def store(name,data):
        if opt.audit: assert rows(root/name)==[{k:str(v) for k,v in r.items()} for r in data],name
        else: write_csv(root/name,data)
    store('grid.csv',grid)
    if not opt.audit: write_csv(root/'layouts.csv',generate(plans,opt.reps))
    data=rows(root/'layouts.csv')
    out=list(analyze(plans,data))
    store('layout_summary.csv',out)
    print(len(data),'batches,',sum(int(r['N']) for r in data),'OTs')
    for r in out: print(*r.values())

if __name__=='__main__':
    if not __debug__:raise SystemExit('Enable assertions.')
    main()
