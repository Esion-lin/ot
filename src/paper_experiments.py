"""Local, variable-time academic OT benchmarks. No private inputs or networking.
Run with assertions enabled. Set LIBCRYPTO to an OpenSSL 3 library if needed.
"""
import argparse
import csv
from dataclasses import replace
from pathlib import Path
from hashlib import sha256, shake_256
from math import comb, log2, e
from random import Random
from statistics import median, quantiles
from time import perf_counter_ns
from collections import defaultdict
import ctypes
import platform
import sys

from chained_ot import Config, Chain, Group, Q, points, point, enc_points, cross_table
from pf_lab import inverse_batch
from active_ot_checks import frame


def encode(v):
    if isinstance(v,bytes):
        return b'b'+v
    if isinstance(v,str):
        return b's'+v.encode('ascii')
    if isinstance(v,int):
        return b'i'+v.to_bytes(32,'big')
    return b't'+frame(*(encode(x) for x in v))


class Hashes:
    """Concrete hashes solely for honest-path timing. No shared hash memoization."""
    def __init__(self,cfg):
        self.cfg = cfg
        self.attempts = 0
    def __call__(self,label):
        cfg = self.cfg
        if label[0]=='coeff':
            bits = cfg.m*cfg.kr
            raw = int.from_bytes(shake_256(encode(label)).digest((bits+7)//8),'big')
            return tuple((raw>>(i*cfg.kr))% (1<<cfg.kr) for i in range(cfg.m))
        assert label[0] in ('R','S')
        if label[0]=='R':
            self.attempts += 1
        bits = cfg.k if label[0]=='S' else cfg.seed_bits or cfg.kr*cfg.m
        data = shake_256(encode(label)).digest(32+(bits+7)//8)
        order = int.from_bytes(data[:32],'big')
        val = int.from_bytes(data[32:],'big') % (1<<bits)
        if label[0]=='S':
            return (val,),order
        if cfg.seed_bits:
            return (val,*self(('coeff',cfg.ctx(),val))),order
        return tuple((val>>(i*cfg.kr))% (1<<cfg.kr) for i in range(cfg.m)),order


def strength(q,d,t,alpha,budget=2**32):
    return max(0.,-log2(comb(q,t))-t*log2(d/(budget//t+1)+alpha))


def params(N,name):
    n = 1 if name=='one' else {32:4,128:8,512:16,2048:32,8192:64}[N]
    m = N//n
    cfg = Config(n=n,m=m,k=32,b=48,seed_bits=56)
    if name in ('li','core'):
        return cfg,{}
    if name=='point':
        cfg = replace(cfg,k=40,b=56,seed_bits=0)
    if name=='p32':
        cfg = replace(cfg,seed_bits=0)
    if name in ('seed40','k30','short'):
        cfg = replace(cfg,seed_bits=40)
    if name in ('k30','short'):
        cfg = replace(cfg,coeff_bits=30,retries=48,b=40 if name=='short' else 48)
    q = 2**20
    table_bits=0.
    if cfg.seed_bits:
        U=1<<cfg.seed_bits
        r = 2**26 if cfg.seed_bits==56 else (3584 if cfg.kr==30 else 1280)
        alpha = r/U
        table_bits = (r-m)*(cfg.kr-log2(e*(U-m)/(r-m))) - m*log2(e*U/m)
        assert table_bits>128
    else:
        alpha=2**-cfg.kr
    t=next(t for t in range(1,80) if strength(q,m,t,alpha)>=40)
    ok=(1-cfg.margin/(1<<cfg.b))**n
    J=max(cfg.retries,next(j for j in range(1,300) if -log2(t)-j*log2(1-ok)>=128))
    cfg=replace(cfg,tr=t,retries=J)
    return cfg,dict(tR=t,J=J,kS=cfg.k,kR=cfg.kr,b=cfg.b,seed=cfg.seed_bits,
                    accept=ok,ERbits=strength(q,m,t,alpha),ESbits=strength(q,1,4,2**-cfg.k),
                    retrybits=-log2(t)-J*log2(1-ok),tablebits=table_bits)


def pad(prefix,pos,b,Z):
    h=prefix.copy()
    h.update(pos.to_bytes(4,'big')+bytes([b])+Z)
    return int.from_bytes(h.digest()[:16],'big')


def subset_tables(C,table,choices,n,m,width):
    """Group public cross terms by k. Omit the diagonal and share singleton points."""
    out=[[] for _ in range(n)]
    for start in range(0,n,width):
        size=min(n-start,width)
        masks=[sum(choices[j*n+start+l]<<l for l in range(size)) for j in range(m)]
        for i in range(n):
            vals=[None]*(1<<size)
            diag=(1<<(i-start)) if start<=i<start+size else 0
            for mask in range(1,1<<size):
                if mask & diag:
                    vals[mask]=vals[mask^diag]
                    continue
                low=mask&-mask
                p=table[i][start+low.bit_length()-1]
                vals[mask]=C.add(vals[mask-low],p) if mask!=low else p
            out[i].append((vals,masks))
    return out


def trial(C,N,name,rep,seed,configuration=None,*,window=0,trace=False,application=None):
    cfg,par=params(N,name) if configuration is None else configuration
    cfg=replace(cfg,sid=seed.to_bytes(16,'big'))
    n,m=cfg.n,cfg.m
    active=bool(par)
    ref=name=='li'
    assert (cfg.positions or n*m)==N and N<=n*m
    # A shortened final column has zero dummy choices and no dummy ciphertexts.
    assert n*m==N or (n*m-N<n and cfg.positions==N)
    rng=Random(seed)
    # Same bits, plaintexts and public test coins for variants in a paired block.
    choices=[rng.getrandbits(1) for _ in range(N)]+[0]*(n*m-N)
    msgs=[(rng.getrandbits(128),rng.getrandbits(128)) for _ in range(N)]
    if application is not None:
        bits,plain=application
        assert len(plain)==32*N and len(bits)==N and max(bits)<=1
        choices=list(bits)+[0]*(n*m-N)
        msgs=[(int.from_bytes(plain[i:i+16],'big'),int.from_bytes(plain[i+16:i+32],'big'))
              for i in range(0,len(plain),32)]
    secret=rng.randrange(1,Q-n+1)
    rho=rng.randrange(1,Q)
    w,delta=rng.randrange(Q),rng.randrange(Q)
    masks=[rng.randrange(Q) for _ in range(m)]
    ss,rs=rng.getrandbits(256),rng.getrandbits(256)
    sender_hash,receiver_hash=Hashes(cfg),Hashes(cfg)
    context=frame(b'paper-2026',name.encode('ascii'),cfg.ctx())
    t0=perf_counter_ns()
    if ref:
        powers=[1]
        for _ in range(2*n-1):
            powers.append(powers[-1]*secret%Q)
        B=[C.mul(x) for x in powers[1:n+1]]
        T=[C.mul(w*x+(delta if k==n else 0)) for k,x in enumerate(powers)]
        coef=[w*x%Q for x in powers[:n][::-1]]
        shifts=[C.mul(delta)]*n
        bases=B+T
    else:
        coef=inverse_batch([secret+i for i in range(n)])
        bases=[C.mul(rho)]+[C.mul(rho*x) for x in coef]
        shifts=[C.mul(-rho*x*x) for x in coef]
    pub=enc_points(C,bases)
    pi=Chain(C,cfg,bases).fixed_tape(ss,secret)(sender_hash) if active else b''
    m1=pub+pi
    t1=perf_counter_ns()
    recpub=points(C,m1[:len(pub)],False)
    if active and not Chain(C,cfg,recpub).verify(m1[len(pub):],receiver_hash):
        raise ValueError('M1 proof')
    if ref:
        P=None
        B=recpub[:n]
        T=recpub[n:]
        factors=T[:n][::-1]
        table=[[T[n-i+k] for k in range(n)] for i in range(n)]
    else:
        P,*B=recpub
        factors=B
        _,table=cross_table(C,B,'raw')
    D,rows,selected=[],[],[]
    for j,v in enumerate(masks):
        bits=choices[j*n:(j+1)*n]
        ones=[i for i,x in enumerate(bits) if x]
        rows.append([v,*bits])
        selected.append(ones)
        z=C.mul(v,P)
        for k in ones:
            z=C.add(z,B[k])
        D.append(z)
    desc=enc_points(C,D)
    proof=Chain(C,cfg,recpub,m1,D).fixed_tape(rs,rows)(receiver_hash) if active else b''
    if proof is None:
        raise ValueError('honest retry cap')
    m2=desc+proof
    t2=perf_counter_ns()
    sentD=points(C,m2[:33*m],True)
    if active and not Chain(C,cfg,bases,m1,sentD).verify(m2[33*m:],sender_hash):
        raise ValueError('M2 proof')
    initial=sha256(frame(b'pad',context,m1,m2))
    payload=bytearray()
    for j,d in enumerate(sentD):
        for i,a in enumerate(coef):
            pos=j*n+i
            if pos>=N: break
            z=C.mul(a,d)
            for b,elem in enumerate((z,C.add(z,shifts[i]))):
                masked=msgs[pos][b]^pad(initial,pos,b,point(C,elem))
                payload.extend(masked.to_bytes(16,'big'))
    m3=bytes(payload)
    t3=perf_counter_ns()
    if len(m3)!=32*N:
        raise ValueError('length')
    initial=sha256(frame(b'pad',context,m1,m2))
    if window:
        assert not ref and 1<=window<=8
        windows=subset_tables(C,table,choices,n,m,window)
    result=[]
    for j,v in enumerate(masks):
        for i,factor in enumerate(factors):
            pos=j*n+i
            if pos>=N: break
            z=C.mul(v,factor)
            if window:
                for vals,masks_by_col in windows[i]:
                    chosen=vals[masks_by_col[j]]
                    if chosen is not None:
                        z=C.add(z,chosen)
            else:
                for k in selected[j]:
                    if table[i][k] is not None:
                        z=C.add(z,table[i][k])
            b=choices[pos]
            h=pad(initial,pos,b,point(C,z))
            idx=16*(2*pos+b)
            result.append(h^int.from_bytes(m3[idx:idx+16],'big'))
    t4=perf_counter_ns()
    assert all(m[b]==x for m,b,x in zip(msgs,choices[:N],result,strict=True))
    if trace:
        par=dict(par,wire_hash=sha256(m1+m2+m3).hexdigest(),
                 out_hash=sha256(b''.join(x.to_bytes(16,'big') for x in result)).hexdigest())
    assert len(pub)==33*(3*n if ref else n+1)
    if active:
        assert len(pi)==cfg.ts*(32+cfg.k//8)
        assert len(proof)==cfg.tr*(32+cfg.head+cfg.packed_size)
        assert sender_hash.attempts==cfg.tr
    C.reset()
    return dict(N=N,mode=name,rep=rep,seed_input=seed,n=n,m=m,
        first=len(m1),second=len(m2),setup=len(m1)+len(m2),total=len(m1)+len(m2)+len(m3),
        attempts=receiver_hash.attempts,S1_ms=(t1-t0)*1e-6,R2_ms=(t2-t1)*1e-6,
        S3_ms=(t3-t2)*1e-6,Rout_ms=(t4-t3)*1e-6,elapsed_ms=(t4-t0)*1e-6,**par)



def write_csv(path,rows):
    fields=list(dict.fromkeys(k for row in rows for k in row))
    with path.open('x',newline='',encoding='utf-8') as file:
        writer=csv.DictWriter(file,fields)
        writer.writeheader()
        writer.writerows(rows)


def summary(rows):
    vals=[r['elapsed_ms'] for r in rows]
    lo,med,hi=quantiles(vals,method='inclusive')
    r=rows[0]
    return dict(N=r['N'],mode=r['mode'],count=len(vals),setup=r['setup'],total=r['total'],
        tR=r.get('tR',0),J=r.get('J',0),bits=round(r.get('ERbits',0),3),
        attempts=sum(x['attempts'] for x in rows),ms=round(med,4),
        q1=round(lo,4),q3=round(hi,4),
        **{col:round(median(x[col] for x in rows),4) for col in ('S1_ms','R2_ms','S3_ms','Rout_ms')})


def run(folder,reps):
    C=Group()
    try:
        ver=C.lib.OpenSSL_version
        ver.argtypes=[ctypes.c_int]
        ver.restype=ctypes.c_char_p
        print(platform.platform(), sys.version,ver(0).decode(),flush=True)
        rows=[]
        groups=defaultdict(list)
        for N in (32,128,512,2048):
            modes=['li','core','wide']
            if N==128:
                modes += ['point','p32','seed40','k30','short','one']
            order=Random(10101+N)
            for i in range(-2,reps):
                order.shuffle(modes)
                for name in modes:
                    r=trial(C,N,name,i,2026121300+N*1000+i)
                    if i>=0:
                        rows.append(r)
                        groups[(N,name)].append(r)
            print('completed',N,flush=True)
    finally:
        C.close()
    out=[summary(groups[key]) for key in sorted(groups)]
    folder.mkdir(parents=True,exist_ok=True)
    write_csv(folder/'batches.csv',rows)
    write_csv(folder/'summary.csv',out)
    print('checked',sum(r['N'] for r in rows),'selected outputs,',len(rows),'batches')
    for r in out:
        print(*r.values())


if __name__=='__main__':
    if not __debug__:
        raise SystemExit('Run with assertions enabled.')
    cli=argparse.ArgumentParser()
    cli.add_argument('folder',type=Path,help='new output folder')
    cli.add_argument('--reps',type=int,default=32)
    opt=cli.parse_args()
    run(opt.folder,opt.reps)
