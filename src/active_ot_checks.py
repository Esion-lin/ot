"""Algebra/proof tests only. Deterministic test coins, variable-time operations.

This is NOT a secure implementation. Simulated forks reuse a test commitment
only to exercise special soundness. A real prover must never do this.
"""
import hashlib
import itertools
import math
import random
import sys
from pf_lab import Group, Q, inverse_batch, cross_table


def frame(*parts):
    return b''.join(len(part).to_bytes(4,'big')+part for part in parts)


def number(x):
    assert 0 <= x < Q
    return x.to_bytes(32,'big')


def challenge(domain, *parts):
    # Rejection sampling. Hash domains are disjoint from one another and pads.
    data = frame(b'PF-P256-study-v2',domain,*parts)
    for j in itertools.count():
        x = int.from_bytes(hashlib.sha256(data+number(j)).digest(),'big')
        if x < Q:
            return x


def lin(C, coeff, bases):
    y = C.mul(0)
    for x,p in zip(coeff,bases,strict=True):
        y = C.add(y,C.mul(x,p))
    return y


def statement(C, sid, P, B, m):
    return frame(sid,number(len(B)),number(m),C.enc(P),*(C.enc(b) for b in B))


def batch(C, context, P, B):
    # c_i = i. Test both (B0,P) and a random combination of the rest.
    assert all(len(C.enc(b))==33 for b in [P,*B])
    r = [challenge(b'weights',context,number(i)) for i in range(1,len(B))]
    U = lin(C,r,B[1:])
    V = C.minus(C.mul(sum(r),P),lin(C,[i*x for i,x in enumerate(r,1)],B[1:]))
    return U,V


def sender_prove(C, st, P, B, s, nonce):
    U,_ = batch(C,st,P,B)
    A = C.mul(nonce,B[0])
    T = C.mul(nonce,U)
    e = challenge(b'sender',st,C.enc(A),C.enc(T))
    return e,(nonce+e*s)%Q


def sender_verify(C, st, P, B, proof):
    e,z = proof
    if not (0<=e<Q and 0<=z<Q):
        return False
    U,V = batch(C,st,P,B)
    A = lin(C,[z,-e],[B[0],P])
    T = lin(C,[z,-e],[U,V])
    return e==challenge(b'sender',st,C.enc(A),C.enc(T))


def evaluate(vectors,r):
    # Coefficients of degree zero through degree m are vectors.
    z = [0]*len(vectors[0])
    for vec in reversed(vectors):
        z = [(a*r+b)%Q for a,b in zip(z,vec,strict=True)]
    return z


def receiver_challenge(C, st, D, A):
    return challenge(b'receiver',st,*(C.enc(d) for d in D),C.enc(A))


def receiver_check(C, bases, D, A, r, response):
    if len(response)!=len(bases) or any(not 0<=x<Q for x in response):
        return False
    powers = [pow(r,j+1,Q) for j in range(len(D))]
    return C.same(lin(C,response,bases),C.add(A,lin(C,powers,D)))


def receiver_verify(C, st, bases, D, A, response):
    r = receiver_challenge(C,st,D,A)
    return receiver_check(C,bases,D,A,r,response)


def interpolate(challenges, responses):
    # Lagrange interpolation, vector coefficients. Never given original openings.
    k = len(challenges)
    if len(set(challenges))!=k or len(responses)!=k:
        raise ValueError('need distinct challenges')
    out = [[0]*len(responses[0]) for _ in range(k)]
    for t,x in enumerate(challenges):
        poly = [1]
        den = 1
        for u,y in enumerate(challenges):
            if u==t:
                continue
            poly = [(a-b*y)%Q for a,b in zip([0]+poly,poly+[0])]
            den = den*(x-y)%Q
        inv = pow(den,-1,Q)
        for j,c in enumerate(poly):
            out[j] = [(a+c*inv*b)%Q for a,b in zip(out[j],responses[t],strict=True)]
    return out


def full_trial(C, n, m, seed, nonbinary):
    # Work in group elements. The seeded scalar producing P is not an input
    # to either prover. The test harness knows it and supplies only the point.
    rng = random.Random(seed)
    rand = lambda: rng.randrange(Q)
    P = C.mul(rng.randrange(1,Q))
    s = rand()
    while any((s+i)%Q==0 for i in range(n)):
        s = rand()
    a = inverse_batch([s+i for i in range(n)])
    B = [C.mul(u,P) for u in a]
    bases = [P,*B]
    st = statement(C,number(seed),P,B,m)
    nonce = rand()
    proof = sender_prove(C,st,P,B,s,nonce)
    assert sender_verify(C,st,P,B,proof)
    e,z = proof
    assert not sender_verify(C,st,P,B,(e,(z+1)%Q))
    assert not sender_verify(C,st+b'x',P,B,proof)
    assert not sender_verify(C,st,P,B,(e,z+Q))
    if n>1:
        wrong = B[:-1]+[C.add(B[-1],P)]
        bad_st = statement(C,number(seed),P,wrong,m)
        bad_proof = sender_prove(C,bad_st,P,wrong,s,nonce)
        assert not sender_verify(C,bad_st,P,wrong,bad_proof)
    # Test-only forks of the interactive core, not a live FS extractor.
    U,V = batch(C,st,P,B)
    e2=(e+1)%Q
    z2=(nonce+e2*s)%Q
    for x,y in ((B[0],P),(U,V)):
        assert C.same(lin(C,[z,-e],[x,y]),lin(C,[z2,-e2],[x,y]))
    assert (z2-z)*pow(e2-e,-1,Q)%Q==s

    rows = []
    for j in range(m):
        def value(i):
            if nonbinary:
                return (0,1,2,Q-1,rand())[(i+j)%5]
            return rng.getrandbits(1)
        rows.append([rand()]+[value(i) for i in range(n)])
    D = [lin(C,row,bases) for row in rows]
    mask = [rand() for _ in bases]
    A = lin(C,mask,bases)
    r = receiver_challenge(C,st,D,A)
    coeff = [mask,*rows]
    resp = evaluate(coeff,r)
    assert receiver_verify(C,st,bases,D,A,resp)
    assert not receiver_verify(C,st,bases,D,A,[(resp[0]+1)%Q,*resp[1:]])
    assert not receiver_verify(C,st,bases,[C.add(D[0],P),*D[1:]],A,resp)
    assert not receiver_verify(C,st+b'changed',bases,D,A,resp)
    challenges = [(r+i)%Q for i in range(m+1)]
    responses = [evaluate(coeff,t) for t in challenges]
    assert all(receiver_check(C,bases,D,A,t,y) for t,y in zip(challenges,responses))
    extracted = interpolate(challenges,responses)
    assert extracted==coeff
    try:
        interpolate([r,r],[resp,resp])
    except ValueError:
        pass
    else:
        raise AssertionError('duplicate challenges')

    # A pad derived from a point different from the public part always reveals
    # the same square Y_i after removal of its nonzero coefficient.
    _, table = cross_table(C,B,'raw')
    tr = hashlib.sha256(frame(st,*(C.enc(d) for d in D))).digest()
    count = forbidden = 0
    for j,op in enumerate(extracted[1:]):
        v,*alpha = op
        for i,x in enumerate(alpha):
            known = C.mul(v,B[i])
            for k,t in enumerate(alpha):
                if k!=i:
                    known = C.add(known,C.mul(t,table[i][k]))
            sq = C.mul(a[i]*a[i],P)
            for bit in (0,1):
                W = C.minus(C.mul(a[i],D[j]),C.mul(bit,sq))
                if x==bit:
                    assert C.same(known,W)
                    def pad(z):
                        return hashlib.sha256(frame(b'pad',tr,number(i),number(j),number(bit),C.enc(z))).digest()[:16]
                    original = rng.getrandbits(128)
                    cipher = original ^ int.from_bytes(pad(W),'big')
                    assert cipher ^ int.from_bytes(pad(known),'big') == original
                    count += 1
                else:
                    Y = C.mul(pow((x-bit)%Q,-1,Q),C.minus(W,known))
                    assert C.same(Y,sq)
                    forbidden += 1
    proof_bytes = 2*32 + len(C.enc(A)) + 32*len(resp)
    assert proof_bytes == 33+32*(n+3)
    assert count+forbidden==2*n*m
    C.reset()
    return count,forbidden


def exhaustive():
    # Enumerate all possible openings, not just bit strings, in small fields.
    checks=0
    for p,n in [(5,3),(7,3),(11,2)]:
        for s in range(p-n+1):
            if not s:
                continue
            a = [pow(s+i,-1,p) for i in range(n)]
            for row in itertools.product(range(p),repeat=n+1):
                v,*x = row
                D = (v+sum(t*y for t,y in zip(x,a)))%p
                for i in range(n):
                    K=(v*a[i]+sum(x[k]*(a[i]-a[k])*pow(k-i,-1,p) for k in range(n) if k!=i))%p
                    for b in (0,1):
                        W=(a[i]*D-b*a[i]**2)%p
                        if x[i]==b:
                            assert K==W
                        else:
                            assert (W-K)*pow(x[i]-b,-1,p)%p==a[i]**2%p
                        checks += 1
    print('small-field branch identities:',checks)


if __name__=='__main__':
    if not __debug__:
        sys.exit('Assertions must be enabled.')
    exhaustive()
    C=Group()
    try:
        allowed=forbidden=cases=0
        for n,m in ((1,1),(2,3),(3,2),(8,16),(10,13),(16,8)):
            for special in (False,True):
                for seed in range(3):
                    a,b=full_trial(C,n,m,1000*n+100*int(special)+seed,special)
                    allowed+=a
                    forbidden+=b
                    cases+=1
        print('P-256 batches:',cases,'selected decryptions:',allowed,
              'synthetic hidden point extractions:',forbidden)
        print('Verified transcript mutations, two-challenge sender and (m+1)-challenge receiver extraction.')
    finally:
        C.close()
