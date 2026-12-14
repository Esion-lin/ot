"""Experiment for 2026/1541 Protocol 3 and a partial-fraction variant.
Run with Python 3.10+ and OpenSSL 3 libcrypto, or --algebra-only without OpenSSL.
Research harness only. Variable-time, deterministic public test coins, no networking.
"""
import argparse, csv, ctypes as ct, ctypes.util, hashlib, itertools, math, os, random
import statistics, sys, time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
Q = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551


def shape(N, a):
    # a*n+m points. Ties prefer less padding, then the smaller n.
    assert N >= 1
    best = min((a*n+(N+n-1)//n, ((N+n-1)//n)*n-N, n, (N+n-1)//n)
               for n in range(1,math.isqrt(N)+2))
    return best[2],best[3],best[0]


def write_costs():
    rows=[]
    for N in [128,256,512,1024,2048,4096,8192,16384,32768,65536,131072,524288,1048576,10_000_000]:
        n,m,b=shape(N,3); u,v,f=shape(N,1)
        K=64*(N.bit_length()-1-4) if N.bit_count()==1 and 8192<=N<=524288 else None
        rows.append([N,n,m,b,b*32,u,v,f,f*32,round((1-f/b)*100,3),
                     7232+20*K if K else '',4352+20*K if K else '',3808+20*K if K else '',
                     7232+N*4,7744+N*2,3808+N*4,4320+N*2,32*N])
    with (ROOT/'communication.csv').open('w',newline='') as file:
        w=csv.writer(file);w.writerow('N ref_n ref_m ref_pts ref_B pf_n pf_m pf_pts pf_B saved_pct paper_PCG_B paper_hybrid_PCG_B pf_base_PCG_B SS4_B SS8_B pf_base_SS4_B pf_base_SS8_B payload128_B'.split()); w.writerows(rows)
    assert [shape(1<<i,3)[2] for i in (7,9,11,13,15,17,19)]==[40,79,157,314,628,1255,2509]
    for N in range(1,1025):
        for a in (1,3):
            assert shape(N,a)[2]==min(a*n+(N+n-1)//n for n in range(1,N+1))


def algebra():
    # Exhaust both branches, every column, the exceptional set and the q-DHI embedding.
    cases=embeddings=0
    for p in (11,17,31):
        for n in range(1,7):
            for s in range(p):
                if s in {(-i)%p for i in range(n)}: continue
                for L in sorted({1,math.lcm(*range(1,n))%p}):
                    a=[L*pow(s+i,-1,p)%p for i in range(n)]
                    T=[[0 if i==k else (a[i]-a[k])*L*pow(k-i,-1,p)%p for k in range(n)] for i in range(n)]
                    for i in range(n):
                        x=(s+i)%p
                        F=math.prod((x+k-i) for k in range(n))%p
                        c=math.prod(k-i for k in range(n) if k!=i)%p
                        # R(X)=(prod_{k!=i}(X+k-i)-c)/X via Horner recurrence.
                        r=0; b=1
                        for k in range(n):
                            if k!=i:r,b=(r*(x+k-i)+b)%p,b*(k-i)%p
                        assert F*a[i]*a[i]%p==L*L*(c*pow(x,-1,p)+r)%p
                        assert ((F*a[i]*a[i]*pow(L*L,-1,p)-r)*pow(c,-1,p))%p==pow(x,-1,p)
                        for k in range(n):
                            assert F*a[k]%p==L*math.prod(x+h-i for h in range(n) if h!=k)%p
                        embeddings+=1
                    for X in itertools.product((0,1),repeat=n):
                        for v in range(p):
                            d=(v+sum(x*y for x,y in zip(a,X)))%p
                            for i,ai in enumerate(a):
                                z=(v*ai+sum(t*y for t,y in zip(T[i],X)))%p
                                assert z==(ai*d-X[i]*ai*ai)%p
                                assert (z+(2*X[i]-1)*ai*ai)%p==(ai*d-(1-X[i])*ai*ai)%p
                            cases+=1
    print(f'algebra OK: {cases} full columns, {embeddings} q-DHI embeddings')


class Curve:
    """Minimal P-256 harness. Use OpenSSL's EC interface to measure real group operations."""
    def __init__(self):
        paths=[os.getenv('LIBCRYPTO'),Path(sys.base_prefix)/'DLLs/libcrypto-3-x64.dll',ctypes.util.find_library('crypto')]
        for path in paths:
            if not path:continue
            try:self.lib=ct.CDLL(str(path));break
            except OSError:pass
        else:raise RuntimeError('Supply LIBCRYPTO or use --algebra-only')
        ptr,integer,size=ct.c_void_p,ct.c_int,ct.c_size_t
        def fn(name,out,*args):
            f=getattr(self.lib,name);f.restype=out;f.argtypes=args;return f
        self.ctx=fn('BN_CTX_new',ptr)();self.ctx_free=fn('BN_CTX_free',None,ptr)
        nid=fn('OBJ_txt2nid',integer,ct.c_char_p)(b'prime256v1')
        self.g=fn('EC_GROUP_new_by_curve_name',ptr,integer)(nid)
        assert self.ctx and self.g
        self.free_group=fn('EC_GROUP_free',None,ptr)
        self.new=fn('EC_POINT_new',ptr,ptr);self.free=fn('EC_POINT_free',None,ptr)
        self.setbn=fn('BN_bin2bn',ptr,ptr,integer,ptr);self.bn_free=fn('BN_free',None,ptr)
        self.bn=fn('BN_new',ptr)();assert self.bn
        self.ecmul=fn('EC_POINT_mul',integer,ptr,ptr,ptr,ptr,ptr,ptr)
        self.ecadd=fn('EC_POINT_add',integer,ptr,ptr,ptr,ptr,ptr)
        self.inv=fn('EC_POINT_invert',integer,ptr,ptr,ptr)
        self.dup=fn('EC_POINT_copy',integer,ptr,ptr)
        self.to_oct=fn('EC_POINT_point2oct',size,ptr,ptr,integer,ptr,size,ptr)
        self.from_oct=fn('EC_POINT_oct2point',integer,ptr,ptr,ptr,size,ptr)
        self.points=[]
    def alloc(self):
        p=self.new(self.g);assert p;self.points.append(p);return p
    def mul(self,k,p=None):
        dest=self.alloc();b=(k%Q).to_bytes(32,'big');assert self.setbn(b,32,self.bn)
        assert self.ecmul(self.g,dest,self.bn if p is None else None,p,self.bn if p is not None else None,self.ctx)==1
        return dest
    def add(self,p,q):
        dest=self.alloc();assert self.ecadd(self.g,dest,p,q,self.ctx)==1;return dest
    def neg(self,p):
        dest=self.alloc();assert self.dup(dest,p)==1 and self.inv(self.g,dest,self.ctx)==1;return dest
    def enc(self,p):
        buf=ct.create_string_buffer(33);n=self.to_oct(self.g,p,2,buf,33,self.ctx);assert n in (1,33);return buf.raw[:n]
    def dec(self,data):
        dest=self.alloc();assert self.from_oct(self.g,dest,data,len(data),self.ctx)==1;return dest
    def reset(self):
        for p in self.points:self.free(p)
        self.points.clear()
    def close(self):
        self.reset();self.free_group(self.g);self.bn_free(self.bn);self.ctx_free(self.ctx)


def check_group_embedding(C):
    # Non-timed check. The embedding side sees only the challenge powers, not x.
    def polynomial(offsets):
        f=[1]
        for c in offsets:
            f=[(u*c+v)%Q for u,v in zip(f+[0],[0]+f)]
        return f
    def linear(coeff,powers):
        y=C.mul(0)
        for v,A in zip(coeff,powers,strict=False):y=C.add(y,C.mul(v,A))
        return y
    def embed(n,i,powers,rho):
        offsets=[k-i for k in range(n)]
        P=C.mul(rho,linear(polynomial(offsets),powers))
        B=[C.mul(rho,linear(polynomial(offsets[:k]+offsets[k+1:]),powers)) for k in range(n)]
        R=polynomial([h for h in offsets if h])
        def extract(Y):
            U=C.add(C.mul(pow(rho,-1,Q),Y),C.neg(linear(R[1:],powers)))
            return C.mul(pow(R[0],-1,Q),U)
        return P,B,extract
    rng=random.Random(42);count=0
    for n in (1,2,4,8,10,19,41):
        for i in range(n):
            x=rng.randrange(n,Q-n);rho=rng.randrange(1,Q)
            P,B,extract=embed(n,i,[C.mul(pow(x,j,Q)) for j in range(n+1)],rho)
            for k in range(n):assert C.enc(B[k])==C.enc(C.mul(pow(x+k-i,-1,Q),P))
            # Both possible signs of an unselected random-oracle query.
            Y=C.mul(pow(x,-2,Q),P);z=C.mul(rng.randrange(1,Q),P)
            for choice in (0,1):
                other=C.add(z,Y if choice else C.neg(Y))
                diff=C.add(other,C.neg(z)) if choice else C.add(z,C.neg(other))
                assert C.enc(extract(diff))==C.enc(C.mul(pow(x,-1,Q)))
                count+=1
            C.reset()
    print('P-256 q-DHI embedding and extraction checks:',count)


def trial(C,N,mode,seed):
    pf=mode!='Ref'
    n,m,points=shape(N,1 if mode=='PF' else 3)
    if mode=='PF-same':points=n+m
    if mode=='PF-thin':
        n=max(1,math.isqrt(N//6));m=(N+n-1)//n;points=n+m
    rng=random.Random(seed);X=[[rng.getrandbits(1) for _ in range(n)] for _ in range(m)]
    # Test vectors are sampled before the timed section for both schemes.
    s=rng.randrange(1,Q-n);w=rng.randrange(1,Q);delta=rng.randrange(1,Q)
    V=[rng.randrange(Q) for _ in range(m)]
    def digest(i,j,b,z):
        tag=b'OT-TEST-v1'+bytes([pf])+seed.to_bytes(8,'big')+i.to_bytes(4,'big')+j.to_bytes(4,'big')+bytes([b])
        return hashlib.sha256(tag+C.enc(z)).digest()[:16]
    t0=time.perf_counter_ns()
    if pf:
        a=[pow(s+i,-1,Q) for i in range(n)]
        msg=[C.enc(C.mul(y)) for y in a]
        shift=[C.mul(-y*y) for y in a]
    else:
        a=[w*pow(s,n-1-i,Q)%Q for i in range(n)]
        msg=[C.enc(C.mul(pow(s,k+1,Q))) for k in range(n)]
        msg.extend(C.enc(C.mul(w*pow(s,k,Q)+(delta if k==n else 0))) for k in range(2*n))
        shift=[C.mul(delta)]*n
    t1=time.perf_counter_ns()
    received=[C.dec(data) for data in msg]; B=received[:n]
    if pf:
        cross=[[None]*n for _ in range(n)]
        minus=[C.neg(b) for b in B];inverses=[0]+[pow(d,-1,Q) for d in range(1,n)]
        for i in range(n):
            for k in range(i+1,n):
                z=C.add(B[i],minus[k]);cross[i][k]=cross[k][i]=z if k-i==1 else C.mul(inverses[k-i],z)
    else:
        T=received[n:];cross=[[T[n-i+k] for k in range(n)] for i in range(n)]
    t2=time.perf_counter_ns()
    msg2=[];out=[]
    for j,(v,bits) in enumerate(zip(V,X)):
        ones=[k for k,b in enumerate(bits) if b];d=C.mul(v)
        for k in ones:d=C.add(d,B[k])
        msg2.append(C.enc(d))
        for i in range(n):
            z=C.mul(v,B[i] if pf else T[n-1-i])
            for k in ones:
                if cross[i][k] is not None:z=C.add(z,cross[i][k])
            out.append(digest(i,j,bits[i],z))
    t3=time.perf_counter_ns()
    pairs=[]
    for j,data in enumerate(msg2):
        d=C.dec(data)
        for i in range(n):
            z=C.mul(a[i],d)
            pairs.append((digest(i,j,0,z),digest(i,j,1,C.add(z,shift[i]))))
    t4=time.perf_counter_ns()
    assert len(pairs)==len(out)==n*m and n*m>=N
    for h,(pair,y) in enumerate(zip(pairs,out)):
        bit=X[h//n][h%n];assert pair[bit]==y and pair[1-bit]!=y
    # Generic chosen-message conversion, two independent 128-bit payloads.
    for h in range(N):
        bit=X[h//n][h%n];M=[rng.getrandbits(128),rng.getrandbits(128)]
        ct0,ct1=[M[b]^int.from_bytes(pairs[h][b],'big') for b in (0,1)]
        assert (ct0,ct1)[bit]^int.from_bytes(out[h],'big')==M[bit]
    size=sum(map(len,msg+msg2));assert size==33*points
    C.reset()
    return (n,m,size),[(t1-t0)/1e6,(t2-t1)/1e6,(t3-t2)/1e6,(t4-t3)/1e6,(t4-t0)/1e6]


def benchmark(repeats,sizes):
    assert repeats>0 and all(n>0 for n in sizes)
    C=Curve();print('OpenSSL P-256 compressed, deterministic correctness test and time (ms)')
    try:
        check_group_embedding(C)
        modes=['Ref','PF','PF-same','PF-thin']
        for mode in modes:trial(C,32,mode,0)
        with (ROOT/'timings.csv').open('w',newline='') as f:
            wr=csv.writer(f);wr.writerow('N mode seed n m bytes S1_ms R_setup_ms R_work_ms S2_ms total_ms'.split())
            for N in sizes:
                runs={mode:[] for mode in modes}
                for j in range(repeats):
                    for name in modes[j%4:]+modes[:j%4]:
                        seed=N*10000+j
                        dims,t=trial(C,N,name,seed);runs[name].append(t[-1])
                        wr.writerow([N,name,seed,*dims,*[f'{x:.6f}' for x in t]])
                for mode,data in runs.items():print(N,mode,len(data),'median',round(statistics.median(data),3),'min',round(min(data),3),'max',round(max(data),3),flush=True)
    finally:C.close()

if __name__=='__main__':
    if not __debug__:raise SystemExit('Assertions must be enabled. Do not use python -O.')
    p=argparse.ArgumentParser();p.add_argument('--check-only',action='store_true');p.add_argument('--algebra-only',action='store_true');p.add_argument('--repeats',type=int,default=12);p.add_argument('--sizes',type=int,nargs='+',default=[128,512,2048])
    args=p.parse_args();write_costs();algebra()
    if args.check_only:
        C=Curve()
        try:
            check_group_embedding(C)
            for N in (1,2,7,127,128,129,511):
                for mode in ('Ref','PF','PF-same','PF-thin'):trial(C,N,mode,N)
            print('P-256 boundary batches OK')
        finally:C.close()
    elif not args.algebra_only:benchmark(args.repeats,args.sizes)
