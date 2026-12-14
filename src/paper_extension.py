"""Parallel control using the exact CSW-KOS test format in paper_baselines.py."""
from hashlib import sha256,shake_256
from time import perf_counter_ns
import sys
from paper_baselines import inputs, hash_point, Q, le, word, gf, digest
from paper_fast import ct, PTR, INT, ptrs, scalars


def bind(E):
    if sys.byteorder!='little':
        raise ValueError('The optional extension kernels require a little-endian machine')
    for name,count in [('csw_m',9),('csw_q',8),('csw_rows',5),('csw_payload',6)]:
        op = getattr(E.lib,'ot_'+name)
        op.argtypes = [PTR,INT]+[PTR]*count
        op.restype = INT


def extension(E,N,rep,seed,*,link=None,application=None,overlap=False):
    """Same deterministic choices, seeds, hash domains, checks and payloads."""
    assert N%8==0 and 0<N<=4096
    if overlap and (not hasattr(E,'finish') or not hasattr(link,'exchange')):
        raise ValueError('overlap requires an accelerated engine and an exchange link')
    C = E.curve
    rng,x,msgs = inputs(N,seed)
    plain = b''.join(le(v) for pair in msgs for v in pair)
    bits = bytes(x)
    if application is not None:
        bits,plain=application
        assert len(bits)==N and len(plain)==32*N and max(bits)<=1
        x=list(bits)
    sid = le(seed)
    s,tau,nonce = rng.getrandbits(128),rng.getrandbits(128),le(rng.getrandbits(128))
    alpha = [rng.randrange(Q) for _ in range(128)]
    r = rng.randrange(1,Q)
    length = (N+128)//8
    size = 128*length
    buf = ct.create_string_buffer
    def H(tag,data):
        return sha256(tag+sid+data).digest()[:16]
    def transpose(cols,D,choice=None):
        chi = shake_256(b'D'+sid+D).digest(size)
        rows,checks = buf(size),buf(32)
        E.call('csw_rows',length,cols,chi,choice,rows,checks)
        return rows,checks.raw
    t0 = perf_counter_ns()
    T = hash_point(C,sid+nonce)
    _,bb = E.products(alpha,adds=[T if s>>i&1 else None for i in range(128)])
    m1 = nonce+bb
    t1 = perf_counter_ns()
    if link is not None:
        m1 = link(1,m1)
    shift = C.mul(-r,hash_point(C,sid+m1[:16]))
    _,Z = E.products([r])
    choices = (sum(b<<j for j,b in enumerate(x)) | tau<<N).to_bytes(length,'little')
    M,delta,answer,challenge = buf(size),buf(size),buf(2048),buf(2048)
    bases = E.decode(m1[16:],True)
    E.call('csw_m',length,sid,scalars([r]),ptrs(bases),shift,choices,answer,challenge,M,delta)
    ans = H(b'A',answer.raw)
    D = delta.raw
    Mrows,uv = transpose(M,D,choices)
    m2 = Z+challenge.raw+H(b'F',ans)+D+uv
    t2 = perf_counter_ns()
    if link is not None:
        m2 = link(2,m2)
    Z2, = E.decode(m2[:33])
    chall,gamma,D2 = m2[33:2081],m2[2081:2097],m2[2097:-32]
    Qcols,responses = buf(size),buf(2048)
    E.call('csw_q',length,sid,scalars(alpha),Z2,le(s),chall,D2,responses,Qcols)
    reply = H(b'A',responses.raw)
    if H(b'F',reply)!=gamma:
        raise ValueError('seed digest')
    Qrows,check = transpose(Qcols,D2)
    if word(check[:16])!=word(m2[-32:-16])^gf(s,word(m2[-16:])):
        raise ValueError('field check')
    payload = buf(32*N)
    E.call('csw_payload',N,sid,Qrows,le(s),None,plain,payload)
    m3 = reply+payload.raw
    t3 = perf_counter_ns()
    if overlap:
        def prepare():
            pads=buf(N*16)
            E.call('csw_payload',N,sid,Mrows,None,bits,bytes(32*N),pads)
            return pads.raw
        m3,pads=link.exchange(3,m3,prepare)
    elif link is not None:
        m3 = link(3,m3)
    if len(m3)!=16+32*N or m3[:16]!=ans:
        raise ValueError('seed answer')
    if overlap:
        out = E.finish(bits,pads,m3[16:])
    else:
        result = buf(N*16)
        E.call('csw_payload',N,sid,Mrows,None,bits,m3[16:],result)
        out = result.raw
    t4 = perf_counter_ns()
    assert out==b''.join(plain[32*i+16*b:32*i+16*b+16] for i,b in enumerate(x))
    A,B = Mrows.raw,Qrows.raw
    assert all(word(B[16*i:16*i+16])==word(A[16*i:16*i+16])^
               (s if choices[i//8]>>(i%8)&1 else 0) for i in range(length*8))
    C.reset()
    return dict(N=N,mode='csw',rep=rep,seed_input=seed,n='',m='',first=len(m1),second=len(m2),
                total=len(m1)+len(m2)+len(m3),setup=len(m1)+len(m2)+16,attempts=0,
                S1_ms=(t1-t0)*1e-6,R2_ms=(t2-t1)*1e-6,S3_ms=(t3-t2)*1e-6,Rout_ms=(t4-t3)*1e-6,
                elapsed_ms=(t4-t0)*1e-6,wire_hash=sha256(m1+m2+m3).hexdigest(),
                **({'selected':out} if application is not None else {}),
                out_hash=digest(word(out[i:i+16]) for i in range(0,len(out),16)))
