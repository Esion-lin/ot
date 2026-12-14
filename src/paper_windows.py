"""Matched P-256 Wide runs with direct or windowed receiver sums."""
import argparse
from collections import defaultdict
from pathlib import Path
from random import Random
from statistics import median, quantiles
from paper_experiments import Group, trial, write_csv, params
from paper_audit import rows

SIZES=(128,512,2048,8192)
WIDTHS=(0,2,4,6)


def additions(n,m,seed,w):
    rng=Random(seed)
    bits=[rng.getrandbits(1) for _ in range(n*m)]
    if not w:
        return 0,(n-1)*sum(bits)
    build=use=0
    for start in range(0,n,w):
        length=min(w,n-start)
        # In length rows, the window contains one diagonal and has one fewer point.
        build+=(n-length)*(2**length-1-length)+length*(2**(length-1)-length)
        for j in range(m):
            ones=sum(bits[j*n+start:j*n+start+length])
            use+=n if ones>1 else ((n-1) if ones==1 else 0)
    return build,use


def generate(folder,count,sizes):
    folder.mkdir(parents=True,exist_ok=True)
    C=Group()
    try:
        data=[]
        for size in sizes:
            order=list(WIDTHS)
            shuffle=Random(156700+size)
            for rep in range(-2,count):
                shuffle.shuffle(order)
                seed=80535000+100*size+rep
                matched=set()
                for w in order:
                    r=trial(C,size,'wide',rep,seed,window=w,trace=True)
                    matched.add((r['wire_hash'],r['out_hash']))
                    if rep>=0:
                        data.append(dict(width=w,**r))
                assert len(matched)==1
            print("checked",size,"OTs in each of",4*count,"measured batches",flush=True)
    finally:
        C.close()
    write_csv(folder/'windows.csv',data)
    return data


def analyze(raw):
    groups=defaultdict(dict)
    for row in raw:
        N,w,rep,seed=(int(row[x]) for x in ('N','width','rep','seed_input'))
        assert N in SIZES and w in WIDTHS and 0<=rep<1000
        assert seed==80535000+100*N+rep
        cfg,par=params(N,'wide')
        n,m=cfg.n,cfg.m
        assert n*m==N and int(row['n'])==n and int(row['m'])==m
        assert int(row['total'])==33*(n+m+1)+36*4+cfg.tr*(39+6*n)+32*N
        assert int(row['attempts'])>=cfg.tr and int(row['J'])==cfg.retries
        for k in ('tR','kR','kS','b','seed'):
            assert int(row[k])==par[k]
        assert rep not in groups[N,w]
        groups[N,w][rep]=row
    result=[]
    for N in sorted({key[0] for key in groups}):
        for w in WIDTHS:
            src=groups[N,w]
            base=groups[N,0]
            assert set(src)==set(base)==set(range(len(src)))
            R=len(src)
            calc=[]
            for i in range(R):
                row=src[i]
                assert all(row[k]==base[i][k] for k in ('wire_hash','out_hash','attempts','seed_input','total'))
                calc.append(additions(int(row['n']),int(row['m']),int(row['seed_input']),w))
            out=dict(N=N,width=w,reps=R,setup=int(src[0]['setup']),tR=int(src[0]['tR']),
                     J=int(src[0]['J']),build=calc[0][0],use=median(r[1] for r in calc))
            for col,lab in [('Rout_ms','local'),('elapsed_ms','all')]:
                times=[float(src[i][col]) for i in range(R)]
                diff=[times[i]-float(base[i][col]) for i in range(R)]
                out[lab]=round(median(times),6)
                out[lab+'_delta']=round(median(diff),6)
                rand=Random(889900+N)
                draws=[median(rand.choices(diff,k=R)) for _ in range(10000)]
                bounds=quantiles(draws,n=1000,method='inclusive')
                out[lab+'_lo']=round(bounds[24],6)
                out[lab+'_hi']=round(bounds[974],6)
            result.append(out)
    return result


if __name__=='__main__':
    if not __debug__:
        raise SystemExit('Enable assertions.')
    cli=argparse.ArgumentParser()
    cli.add_argument('folder',type=Path)
    cli.add_argument('--reps',type=int,default=20)
    cli.add_argument('--quick',action='store_true',help='test only the two smallest batch sizes')
    cli.add_argument('--audit',action='store_true')
    arg=cli.parse_args()
    data=(rows(arg.folder/'windows.csv') if arg.audit else
          generate(arg.folder,arg.reps,SIZES[:2] if arg.quick else SIZES))
    output=analyze(data)
    file=arg.folder/'window_summary.csv'
    if arg.audit:
        assert rows(file)==[{k:str(v) for k,v in r.items()} for r in output]
    else:
        write_csv(file,output)
    print(len(data),"batches",sum(int(r["N"]) for r in data),"selected outputs")
    for row in output:
        print(*row.values())
