"""Paired timing of unchanged serial traces and optional native execution.

The archive provides correctness oracles only. Each baseline is timed again.
"""
import argparse
from collections import defaultdict
import ctypes
from math import isclose, isfinite
import os
from pathlib import Path
import platform
from random import Random
from statistics import median, quantiles
import subprocess
from paper_audit import rows
from paper_baselines import inputs, digest
import paper_compare as small
import paper_frontier as large
from paper_experiments import Group, trial, write_csv
from paper_fast import Engine, fast_trial
from paper_extension import extension, bind

HERE = Path(__file__).resolve().parent.parent
SIZES = (128, 512, 2048, 4096)
SMALL = (16, 32, 64)
WORKERS = (0, 1, 4, 8, 12)   # 0 is the original serial implementation
TIMES = ('S1_ms','R2_ms','S3_ms','Rout_ms','elapsed_ms')
TRACE = ('N','rep','seed_input','n','m','first','second','setup','total','attempts',
         'wire_hash','out_hash')
RESAMPLES = 10000


def archive(root=HERE/'results/unified'):
    return {(int(r['N']),r['mode'],int(r['rep'])):r
            for d in ('comparison','frontier') for r in rows(root/d/'trials.csv')
            if int(r['N']) in SMALL+SIZES and (int(r['N'])<=128)==(d=='comparison')}


def configurations(N):
    cfg = small.plans(N) if N<=128 else large.plan(N)
    label = 'short' if N<128 else ('packed' if N==128 else 'tuned')
    return {name:cfg[name] for name in ('li',label+'40',label+'128')}


def schedule(N,reps,control=False):
    seed = (small.SEED if N<=128 else large.SEED)+1000*N
    order = [(k,t) for k in configurations(N) for t in WORKERS]
    if control:
        order = [('csw' if k=='li' else k,t) for k,t in order if t in (1,8,12)]
    random = Random((426147 if control else 216715)+N)
    for rep in range(-2,reps):
        random.shuffle(order)
        for slot,(k,t) in enumerate(order):
            yield rep,slot,k,t,seed+rep


def run(root,reps,sizes,control):
    expected = archive(root.parent)
    C = Group()
    pools = {}
    data = []
    try:
        for t in WORKERS[1:]:
            pools[t] = Engine(C,t)
            if control:
                bind(pools[t])
        version = C.lib.OpenSSL_version
        version.argtypes, version.restype = [ctypes.c_int],ctypes.c_char_p
        cc = subprocess.check_output([os.getenv('CXX','c++'),'--version'],text=True).splitlines()[0]
        meta = dict(os=platform.system(),release=platform.mac_ver()[0] or platform.release(),
                    arch=platform.machine(),logical_cpus=os.cpu_count(),python=platform.python_version(),
                    openssl=version(0).decode(),compiler=cc,reps=reps,warmups=2,
                    counter='perf_counter_ns',max_N=max(sizes),resamples=RESAMPLES)
        if control:
            meta['study'] = 'extension'
        write_csv(root/'host.csv',[meta])
        print(meta,flush=True)
        for N in sizes:
            configs = configurations(N)
            for rep,slot,k,t,seed in schedule(N,reps,control):
                tag = 'li' if k=='li' else 'short'
                args = N,tag,rep,seed,configs.get(k)
                r = (extension(pools[t],N,rep,seed) if k=='csw' else
                     trial(C,*args,trace=True) if not t else
                     fast_trial(pools[t],*args,check_reference=(rep<0)))
                if slot==0:
                    selected = r['out_hash']
                assert selected==r['out_hash']
                if rep>=0:
                    a = expected[N,k,rep]
                    assert all(str(r[f])==a[f] for f in TRACE),(N,k,t,rep)
                    data.append(dict(mode=k,threads=t,slot=slot,**{f:r[f] for f in TRACE+TIMES}))
                if slot==(8 if control else 14) and (rep+1)%8==0:
                    print(N,rep+1,len(data),'timed batches',flush=True)
            write_csv(root/f'trials_{N}.csv',data)
            data.clear()
    finally:
        for E in pools.values():
            E.close()
        C.close()


def validate(root):
    meta, = rows(root/'host.csv')
    control = meta.get('study')=='extension'
    reps = int(meta['reps'])
    assert 2<=reps<=32 and int(meta['warmups'])==2 and int(meta['resamples'])==RESAMPLES
    sizes = {64:SMALL,128:(128,),4096:SIZES}[int(meta['max_N'])]
    expected = archive(root.parent)
    groups = defaultdict(list)
    for N in sizes:
        raw = iter(rows(root/f'trials_{N}.csv'))
        for rep,slot,k,t,seed in schedule(N,reps,control):
            if rep<0:
                continue
            if slot==0:
                _,choice,msg = inputs(N,seed)
                selected = digest([pair[b] for pair,b in zip(msg,choice,strict=True)])
            r = next(raw)
            assert (r['mode'],int(r['threads']),int(r['slot']))==(k,t,slot)
            assert int(r['seed_input'])==seed and r['out_hash']==selected
            assert all(r[f]==expected[N,k,rep][f] for f in TRACE)
            ms = [float(r[f]) for f in TIMES]
            assert all(isfinite(x) and x>0 for x in ms) and isclose(sum(ms[:-1]),ms[-1])
            groups[N,k,t].append(r)
        assert next(raw,None) is None
    return groups


def extension_summary(groups):
    for (N,k,t),g in sorted(groups.items()):
        if k=='csw':
            continue
        ref = groups[N,'csw',t]
        ms = [float(r['elapsed_ms']) for r in g]
        csw = [float(r['elapsed_ms']) for r in ref]
        delta = [a-b for a,b in zip(ms,csw,strict=True)]
        saved = int(ref[0]['total'])-int(g[0]['total'])
        rng = Random(90224+N)
        boot = [median(rng.choices(delta,k=len(g))) for _ in range(RESAMPLES)]
        pct = quantiles(boot,n=1000,method='inclusive')
        yield dict(N=N,mode=k,threads=t,reps=len(g),total=g[0]['total'],csw_total=ref[0]['total'],
                   saved_B=saved,active_ms=round(median(ms),6),csw_ms=round(median(csw),6),
                   delta_ms=round(median(delta),6),low95=round(pct[24],6),high95=round(pct[974],6),
                   equal_Mbps=round(.008*saved/median(delta),5) if saved>0 and median(delta)>0 else '')


def summarize(groups):
    if any(k=='csw' for N,k,t in groups):
        yield from extension_summary(groups)
        return
    for (N,k,t),g in sorted(groups.items()):
        ref = groups[N,k,0]
        ratios = [float(a['elapsed_ms'])/float(b['elapsed_ms']) for a,b in zip(ref,g,strict=True)]
        rng = Random(54012+N)
        if t:
            boot = [median(rng.choices(ratios,k=len(g))) for _ in range(RESAMPLES)]
            pct = quantiles(boot,n=1000,method='inclusive')
            low,high = pct[24],pct[974]
        else:
            low = high = 1.
        ms = [float(r['elapsed_ms']) for r in g]
        q1,mid,q3 = quantiles(ms,method='inclusive')
        yield dict(N=N,mode=k,threads=t,reps=len(g),setup=g[0]['setup'],total=g[0]['total'],
                   **{f:round(median(float(r[f]) for r in g),6) for f in TIMES},
                   q1=round(q1,6),q3=round(q3,6),speedup=round(median(ratios),5),
                   low95=round(low,5),high95=round(high,5))


if __name__=='__main__':
    if not __debug__:
        raise SystemExit('Run without -O so that all assertions execute.')
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('root',type=Path)
    p.add_argument('--extension',action='store_true',help='paired native CSW-KOS comparison')
    p.add_argument('--small',action='store_true',help='CSW-KOS vs Short at 16, 32 and 64')
    p.add_argument('--quick',action='store_true',help='128 positions only, two measured blocks')
    p.add_argument('--audit',action='store_true',help='read and check archived files without native code')
    args = p.parse_args()
    root = args.root
    if not args.audit:
        root.mkdir(parents=True,exist_ok=False)
        if args.small:
            run(root,32,SMALL,True)
        else:
            run(root,2 if args.quick else 32,SIZES[:1] if args.quick else SIZES,args.extension)
    groups = validate(root)
    summary = list(summarize(groups))
    if not args.audit:
        write_csv(root/'summary.csv',summary)
    assert rows(root/'summary.csv')==[{k:str(x) for k,x in r.items()} for r in summary]
    print('Matched',sum(map(len,groups.values())),'batches and',
          sum(N*len(v) for (N,k,t),v in groups.items()),'selected outputs.')
