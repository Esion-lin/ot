"""P-256 research prototype for public synthetic inputs, variable time.
Engine keeps the original schedule. AcceleratedEngine uses the same field,
encodings and verification rules with per-invocation SHAKE prefix reuse.
"""
import ctypes as ct
from dataclasses import replace
from hashlib import sha256,shake_256
from pathlib import Path
from random import Random
from time import perf_counter_ns
from paper_experiments import Chain, Hashes, Group, Q, inverse_batch, frame, encode
from ot_replay_checks import fields
from active_ot_checks import number

PTR, INT = ct.c_void_p, ct.c_int
DEFAULT = Path(__file__).resolve().parent.parent/'build/unified/ot_kernels.so'


def ptrs(a):
    return (PTR*len(a))(*a)


def scalars(a):
    return b''.join((t%Q).to_bytes(32,'big') for t in a)


class Engine:
    """The caller owns one pool. Worker scratch is never shared across calls."""
    def __init__(self, curve, workers, path=DEFAULT):
        self.curve, self.workers = curve, workers
        lib = self.lib = ct.CDLL(str(path))
        for name, sig in dict(start='i', stop='p', crypto_marker='', decode='pipip',
                              mul='pippppp', msm='piippip', cross='pipppp',
                              columns='piipppppp', seal='piipippppp', open='piipipppppp').items():
            op = getattr(lib, 'ot_'+name)
            op.argtypes = [PTR if c=='p' else INT for c in sig]
            op.restype = PTR if name in ('start','crypto_marker') else (None if name=='stop' else INT)
        if lib.ot_crypto_marker()!=ct.cast(curve.lib.EC_POINT_new,PTR).value:
            raise RuntimeError('Select the build libcrypto with LIBCRYPTO before starting Python.')
        self.pool = lib.ot_start(workers)
        if not self.pool:
            raise RuntimeError('Could not start P-256 workers')

    def close(self):
        self.lib.ot_stop(self.pool)
        self.pool = None

    def call(self, name, *args):
        if not self.pool or getattr(self.lib, 'ot_'+name)(self.pool,*args)!=1:
            raise ValueError('P-256 kernel failed: '+name)

    def alloc(self,n):
        return [self.curve.alloc() for i in range(n)]

    def decode(self,raw,allow=False):
        if not raw or len(raw)%33:
            raise ValueError('invalid point vector length')
        points = self.alloc(len(raw)//33)
        self.call('decode',len(points),raw,int(allow),ptrs(points))
        return points

    def products(self,values,bases=None,adds=None,keep=False,encode=True):
        k = len(values)
        assert (not bases or len(bases)==k) and (not adds or len(adds)==k)
        points = self.alloc(k) if keep else []
        raw = ct.create_string_buffer(k*33) if encode else None
        self.call('mul',k,scalars(values),ptrs(bases) if bases else None,
                  ptrs(adds) if adds else None,ptrs(points) if keep else None,raw)
        return points, raw.raw if encode else b''

    def combinations(self,bases,values,fixed=False):
        n = len(bases)
        assert all(len(v)==n+int(fixed) for v in values)
        raw = ct.create_string_buffer(len(values)*33)
        self.call('msm',len(values),n,ptrs(bases),scalars(x for v in values for x in v),int(fixed),raw)
        return raw.raw

    def cross(self,B):
        n = len(B)
        table = [None]*(n*n)
        pairs = [(i,k) for i in range(n) for k in range(i+1,n)]
        if not pairs:
            return table
        inv = [0]+[pow(k,-1,Q) for k in range(1,n)]
        pp = self.alloc(len(pairs))
        self.call('cross',len(pairs),ptrs([B[i] for i,k in pairs]),ptrs([B[k] for i,k in pairs]),
                  scalars(inv[k-i] for i,k in pairs),ptrs(pp))
        for pair,p in zip(pairs,pp,strict=True):
            i,k=pair
            table[i*n+k]=table[k*n+i]=p
        return table

    def columns(self,P,B,choices,masks):
        n,m = len(B),len(masks)
        assert len(choices)==n*m
        cols,raw = self.alloc(m),ct.create_string_buffer(m*33)
        self.call('columns',n,m,P,ptrs(B),choices,scalars(masks),ptrs(cols),raw)
        return cols,raw.raw

    def seal(self,prefix,coef,cols,shifts,plain):
        n,N = len(coef),len(plain)//32
        assert len(plain)==32*N and len(shifts)==n and 0<N<=n*len(cols)
        payload = ct.create_string_buffer(len(plain))
        self.call('seal',N,n,prefix,len(prefix),scalars(coef),ptrs(cols),ptrs(shifts),plain,payload)
        return payload.raw

    def recover(self,prefix,masks,factors,table,choices,payload):
        n,N = len(factors),len(payload)//32
        assert len(payload)==32*N and len(table)==n*n and 0<N<=len(choices)==len(masks)*n
        assert max(choices)<=1
        out = ct.create_string_buffer(N*16)
        self.call('open',N,n,prefix,len(prefix),scalars(masks),ptrs(factors),ptrs(table),choices,payload,out)
        return out.raw



class AcceleratedEngine(Engine):
    """Additional shared-library kernels, with the same P-256 wire format."""
    def __init__(self,curve,workers,path=DEFAULT):
        super().__init__(curve,workers,path)
        for name,sig in (('sender_batch','piippp'),('finish','pipppp')):
            fn=getattr(self.lib,'ot_'+name)
            fn.argtypes=[PTR if c=='p' else INT for c in sig]
            fn.restype=INT

    def finish(self,choices,pads,payload):
        n=len(pads)//16
        if n<1 or len(pads)!=n*16 or len(choices)<n or len(payload)!=n*32:
            raise ValueError('invalid payload or pad length')
        out=ct.create_string_buffer(n*16)
        self.call('finish',n,choices,pads,payload,out)
        return out.raw

    def sender_batch(self,logs,offsets,masks):
        n=len(offsets)
        assert len(logs)==n+1 and masks
        coeff=logs+offsets+[t*x for t in masks for x in logs[1:]]
        dest=self.alloc(2*n+1)
        raw=ct.create_string_buffer(33*(n+1+n*len(masks)))
        self.call('sender_batch',n,len(masks),scalars(coeff),ptrs(dest),raw)
        buf=raw.raw
        return dest[:n+1],buf[:33*(n+1)],dest[n+1:],buf[33*(n+1):]

    def subtract_msm(self,bases,values):
        n=len(bases)
        if n<1 or any(len(v)!=n+1 or min(v[1:])<0 for v in values):
            raise ValueError('bad commitment dimensions or signs')
        raw=ct.create_string_buffer(len(values)*33)
        self.call('msm',len(values),n,ptrs(bases),scalars(x for v in values for x in v),2,raw)
        return raw.raw


class BatchHashes(Hashes):
    """Per-party SHAKE state. Reuse only the fixed header and seed expansions
    within this invocation. Never reuse a proof challenge or an order tag."""
    def __init__(self,cfg):
        super().__init__(cfg)
        self.header=None
        self.coefficients={}
        self.coef_prefix=None

    def __call__(self,label):
        cfg=self.cfg
        if label[0]=='coeff':
            _,ctx,e=label
            if self.coef_prefix is None or ctx!=self.ctx:
                self.ctx=ctx
                self.coef_prefix=shake_256(b't'+frame(b'scoeff',b'b'+ctx))
                self.coefficients.clear()
            if e not in self.coefficients:
                h=self.coef_prefix.copy()
                h.update(frame(b'i'+e.to_bytes(32,'big')))
                k=cfg.kr
                value=int.from_bytes(h.digest((k*cfg.m+7)//8),'big')
                mask=(1<<k)-1
                self.coefficients[e]=tuple((value>>(k*i))&mask for i in range(cfg.m))
            return self.coefficients[e]
        role,ctx,_,prefix,tags,commit=label
        if not cfg.seed_bits:
            return super().__call__(label)
        if label[:3]!=self.header:
            self.header=label[:3]
            self.state=shake_256(encode(self.header))
            self.tags=()
            self.encoded_tags=b't'
        if tags!=self.tags:
            if tags[:-1]==self.tags and tags:
                self.encoded_tags+=frame(encode(tags[-1]))
            else:
                self.encoded_tags=encode(tags)
            self.tags=tags
        h=self.state.copy()
        h.update(frame(b'b'+prefix,self.encoded_tags,b'b'+commit))
        width=cfg.head if role=='R' else cfg.k//8
        data=h.digest(32+width)
        order=int.from_bytes(data[:32],'big')
        e=int.from_bytes(data[32:],'big')
        if role=='S':
            return (e,),order
        assert role=='R'
        self.attempts+=1
        return (e,*self(('coeff',ctx,e))),order


def sender_proof(E,proof,seed,secret,logs,ask):
    # Only S knows the multiples rho/(s+i) of the standard generator.
    rng = Random(seed)
    masks = [rng.randrange(Q) for _ in range(proof.count)]
    _,commits = E.products([t*x%Q for t in masks for x in logs[1:]])
    return _sender_records(proof,masks,commits,secret,ask)


def _sender_records(proof,masks,commits,secret,ask):
    width = 33*proof.cfg.n
    tags,wire = [],b''
    for h,t in enumerate(masks):
        A = commits[h*width:(h+1)*width]
        (e,),tag = ask(proof.key(wire,tags,A))
        wire += e.to_bytes(proof.cfg.k//8,'big')+number((t+e*secret)%Q)
        tags.append(tag)
    return wire


def receiver_proof(E,proof,seed,masks,choices,ask):
    # Generate masks in tape order. The challenge chain stays sequential.
    cfg = proof.cfg
    rng,tags,wire = Random(seed),[],b''
    n,m = cfg.n,cfg.m
    fast=isinstance(E,AcceleratedEngine)
    # Pack each column into parallel integer lanes. Each dot product lies in
    # [0, margin], so carry between lanes is impossible, even at the maximum.
    if fast:
        stride=cfg.margin.bit_length()
        mask=(1<<stride)-1
        # Size the next group conservatively from the honest acceptance
        # probability. Only the speculative batch size may depend on this
        # estimate. The tape order, retry cap and acceptance rule are exact.
        probability=(1-cfg.margin/(1<<cfg.b))**n
        expected=1/max(probability,1/(6*E.workers))
        packed=[sum(choices[n*j+i]<<(stride*i) for i in range(n)) for j in range(m)]
    else:
        active = [[j for j in range(m) if choices[j*n+i]] for i in range(n)]
    pos = batch = used = 0
    for h in range(cfg.tr):
        for _ in range(cfg.retries):
            if pos==batch:
                target=E.workers
                if fast:
                    target=max(target,min(6*E.workers,int((cfg.tr-h)*expected*0.85)))
                batch = min(cfg.retries*cfg.tr-used,target)
                tape = [[rng.randrange(Q)]+[rng.getrandbits(cfg.b) for _ in range(n)] for _ in range(batch)]
                pts = E.combinations(proof.bases,tape)
                pos = 0
            t,A = tape[pos],pts[33*pos:33*(pos+1)]
            pos += 1
            used += 1
            (e,*c),tag = ask(proof.key(wire,tags,A))
            if fast:
                accum=sum(p*q for p,q in zip(packed,c,strict=True))
                z=[t[i+1]+((accum>>(stride*i))&mask) for i in range(n)]
            else:
                z = [t[i+1]+sum(c[j] for j in support) for i,support in enumerate(active)]
            if min(z)>=cfg.margin and max(z)<1<<cfg.b:
                z0 = (t[0]+sum(v*q for v,q in zip(masks,c,strict=True)))%Q
                wire += e.to_bytes(cfg.head,'big')+number(z0)+cfg.short_encode(z)
                tags.append(tag)
                break
        else:
            raise ValueError('honest retry cap')
    return wire


def verify(E,proof,wire,ask,logs=None):
    """Only the sender verifying M2 receives logs. Every challenge is checked."""
    if len(wire)!=proof.width*proof.count:
        raise ValueError('proof length')
    links = [wire[i:i+proof.width] for i in range(0,len(wire),proof.width)]
    cfg = proof.cfg
    if proof.sender:
        assert logs is None
        base,*B = proof.bases
        es = [int.from_bytes(link[:-32],'big') for link in links]
        zs = [fields(link[-32:])[0] for link in links]
        shifts,_ = E.products([-e for e in es],[base]*len(es),keep=True,encode=False)
        _,commits = E.products([z+i*e for e,z in zip(es,zs) for i in range(cfg.n)],
                               B*len(es),[p for p in shifts for _ in B])
        width = cfg.n*33
    else:
        assert logs is not None and len(logs)==cfg.n+1 and cfg.seed_bits
        fast=isinstance(E,AcceleratedEngine)
        coeff = []
        for link in links:
            e = int.from_bytes(link[:cfg.head],'big')
            z = proof.read_z(link)
            c = ask(('coeff',proof.header[1] if fast else cfg.ctx(),e))
            # z0*P + sum(zi*Bi) = <logs,z>*G for the sender's own statement.
            coeff.append([sum(a*b for a,b in zip(logs,z,strict=True))%Q]+(list(c) if fast else [-x for x in c]))
        commits = E.subtract_msm(proof.D,coeff) if fast else E.combinations(proof.D,coeff,True)
        width = 33
    tags = []
    for h,link in enumerate(links):
        A = commits[width*h:width*(h+1)]
        label = proof.key(wire[:h*proof.width],tags,A)
        c,tag = ask(label)
        if isinstance(E,AcceleratedEngine):
            # fields() or read_z() already validated every response above.
            # The remaining seeded verification step binds the wire
            # challenge to this exact commitment, prefix and order tags.
            head=cfg.k//8 if proof.sender else cfg.head
            if c[0]!=int.from_bytes(link[:head],'big'):
                raise ValueError('wrong proof challenge')
        else:
            proof.response(link,c)
        tags.append(tag)


def fast_trial(E,N,name,rep,seed,configuration,check_reference=False,*,link=None,application=None,overlap=False):
    """Like paper_experiments.trial(trace=True), including dummy columns and checks."""
    C = E.curve
    cfg,params = configuration
    cfg = replace(cfg,sid=seed.to_bytes(16,'big'))
    n,m = cfg.n,cfg.m
    ref,active = name=='li',bool(params)
    assert (cfg.positions or n*m)==N and n*m>=N>0
    assert name in ('short','core','li') and (not active or (cfg.seed_bits and not ref))
    rng = Random(seed)
    choices = bytes(rng.getrandbits(1) for _ in range(N))+bytes(n*m-N)
    plain = b''.join(rng.getrandbits(128).to_bytes(16,'big') for _ in range(2*N))
    secret,rho = rng.randrange(1,Q-n+1),rng.randrange(1,Q)
    w,delta = rng.randrange(Q),rng.randrange(Q)
    masks = [rng.randrange(Q) for _ in range(m)]
    ss,rs = rng.getrandbits(256),rng.getrandbits(256)
    fast=isinstance(E,AcceleratedEngine) and active
    if overlap and (not fast or not hasattr(link,'exchange')):
        raise ValueError('overlap requires an accelerated active trial and an exchange link')
    hashes=BatchHashes if fast else Hashes
    hs,hr = hashes(cfg),hashes(cfg)
    ctx = frame(b'paper-2026',name.encode('ascii'),cfg.ctx())
    if application is not None:
        choices,plain=application
        assert len(plain)==32*N and len(choices)==N and max(choices)<=1
        choices+=bytes(n*m-N)
    t0 = perf_counter_ns()
    if ref:
        powers = [1]
        for _ in range(2*n-1):
            powers.append(powers[-1]*secret%Q)
        logs = powers[1:n+1]+[w*x+(delta if i==n else 0) for i,x in enumerate(powers)]
        coef = [w*x%Q for x in powers[:n][::-1]]
        offsets = [delta]
    else:
        coef = inverse_batch([secret+i for i in range(n)])
        logs = [rho]+[rho*x%Q for x in coef]
        offsets = [-rho*x*x for x in coef]
    if fast:
        proof_rng=Random(ss)
        sm=[proof_rng.randrange(Q) for _ in range(cfg.ts)]
        bases,pub,shifts,commits=E.sender_batch(logs,offsets,sm)
        pi=_sender_records(Chain(C,cfg,bases,_encoded=pub),sm,commits,secret,hs)
    else:
        bases,pub = E.products(logs,keep=True)
        shifts,_ = E.products(offsets,keep=True,encode=False)
        if ref:
            shifts *= n
        pi = sender_proof(E,Chain(C,cfg,bases),ss,secret,logs,hs) if active else b''
    m1 = pub+pi
    t1 = perf_counter_ns()
    if link is not None:
        m1 = link(1,m1)
    recpub = E.decode(m1[:len(pub)])
    if active:
        verify(E,Chain(C,cfg,recpub,_encoded=m1[:len(pub)] if fast else None),m1[len(pub):],hr)
    if ref:
        P,B,T = None,recpub[:n],recpub[n:]
        factors = T[:n][::-1]
        table = [T[n-i+k] for i in range(n) for k in range(n)]
    else:
        P,*B = recpub
        factors = B
        table = None if overlap else E.cross(B)
    D,desc = E.columns(P,B,choices,masks)
    proof = receiver_proof(E,Chain(C,cfg,recpub,m1,D,_encoded=desc if fast else None),rs,masks,choices,hr) if active else b''
    m2 = desc+proof
    t2 = perf_counter_ns()
    if overlap:
        # Receiver data only. Hash the bytes it sent, not the sender's copy.
        receiver_m2=m2
        m2,table=link.exchange(2,m2,lambda:E.cross(B))
    elif link is not None:
        m2 = link(2,m2)
    sent = E.decode(m2[:33*m],True)
    if active:
        verify(E,Chain(C,cfg,bases,m1,sent,_encoded=m2[:33*m] if fast else None),m2[33*m:],hs,logs)
    m3 = E.seal(frame(b'pad',ctx,m1,m2),coef,sent,shifts,plain)
    t3 = perf_counter_ns()
    if overlap:
        def prepare():
            prefix=frame(b'pad',ctx,m1,receiver_m2)
            return E.recover(prefix,masks,factors,table,choices,bytes(32*N))
        m3,pads=link.exchange(3,m3,prepare)
    elif link is not None:
        m3 = link(3,m3)
    if len(m3)!=32*N:
        raise ValueError('payload length')
    out = (E.finish(choices,pads,m3) if overlap else
           E.recover(frame(b'pad',ctx,m1,m2),masks,factors,table,choices,m3))
    t4 = perf_counter_ns()
    assert out==b''.join(plain[32*j+16*b:32*j+16*b+16] for j,b in enumerate(choices[:N]))
    if active:
        assert hs.attempts==cfg.tr and cfg.tr<=hr.attempts<=cfg.retries*cfg.tr
        if check_reference:
            assert Chain(C,cfg,recpub).verify(pi,Hashes(cfg))
            assert Chain(C,cfg,bases,m1,sent).verify(proof,Hashes(cfg))
    C.reset()
    return dict(N=N,mode=name,rep=rep,seed_input=seed,n=n,m=m,first=len(m1),second=len(m2),
                setup=len(m1)+len(m2),total=len(m1)+len(m2)+len(m3),attempts=hr.attempts,
                S1_ms=(t1-t0)*1e-6,R2_ms=(t2-t1)*1e-6,S3_ms=(t3-t2)*1e-6,Rout_ms=(t4-t3)*1e-6,
                elapsed_ms=(t4-t0)*1e-6,wire_hash=sha256(m1+m2+m3).hexdigest(),
                **({'selected':out} if application is not None else {}),
                out_hash=sha256(out).hexdigest(),**params)
