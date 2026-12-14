"""Check the optional P-256 kernels and replay block 0 across all 99 distinct settings."""
from random import Random
from paper_speed import (archive, Group, Engine, configurations, fast_trial, trial,
                         bind, extension, WORKERS, SIZES, SMALL, TRACE)
from paper_fast import Chain, Hashes, Q, verify, inverse_batch, sender_proof, receiver_proof
from chained_ot import point, lin


def rejected(func,*args):
    try:
        func(*args)
    except ValueError:
        return
    raise AssertionError('invalid fixture was accepted')


def primitives(E):
    C = E.curve
    rng = Random(42071)
    points,raw = E.products([0,1,2,3,Q-1],keep=True)
    assert raw==b''.join(point(C,v) for v in points)
    assert raw==b''.join(point(C,v) for v in E.decode(raw,True))
    rejected(E.decode,raw)
    rejected(E.decode,raw[:-1],True)
    rejected(E.decode,bytes([4])+bytes(32),True)
    for fixed in (False,True):
        coeff = [[rng.randrange(Q) for i in range(len(points)+fixed)] for _ in range(16)]
        coeff.append([0]*(len(points)+fixed))
        basis = ([C.mul(1)] if fixed else [])+points
        assert E.combinations(points,coeff,fixed)==b''.join(point(C,lin(C,row,basis)) for row in coeff)
    C.reset()


def proofs(E):
    cfg,_ = configurations(128)['packed40']
    C = E.curve
    secret,rho = 98931,71004
    logs = [rho]+[rho*x%Q for x in inverse_batch([secret+i for i in range(cfg.n)])]
    bases,pub = E.products(logs,keep=True)
    S = Chain(C,cfg,bases)
    proof = sender_proof(E,S,974,secret,logs,Hashes(cfg))
    masks = [101+j for j in range(cfg.m)]
    bits = bytes(j%3==0 for j in range(cfg.n*cfg.m))
    D,_ = E.columns(bases[0],bases[1:],bits,masks)
    R = Chain(C,cfg,bases,pub+proof,D)
    proof2 = receiver_proof(E,R,983,masks,bits,Hashes(cfg))
    for chain,raw,aux in [(S,proof,None),(R,proof2,logs)]:
        assert chain.verify(raw,Hashes(cfg))
        verify(E,chain,raw,Hashes(cfg),aux)
        for bad in (raw[:-1],raw+b'0',raw[:-1]+bytes([raw[-1]^1])):
            assert chain.verify(bad,Hashes(cfg)) is None
            rejected(verify,E,chain,bad,Hashes(cfg),aux)
    C.reset()


def main():
    if not __debug__:
        raise SystemExit('Run without -O')
    C = Group()
    expected = archive()
    count = 0
    try:
        for t in WORKERS:
            E = Engine(C,t) if t else None
            try:
                if t:
                    bind(E)
                    primitives(E)
                    proofs(E)
                for N in SMALL+SIZES:
                    cfg = configurations(N)
                    for k in [*cfg,'csw']:
                        if N in SMALL and (k=='li' or t not in (1,8,12)):
                            continue
                        if k=='csw' and t not in (1,8,12):
                            continue
                        a = expected[N,k,0]
                        seed = int(a['seed_input'])
                        if k=='csw':
                            r = extension(E,N,0,seed)
                        else:
                            args = N,'li' if k=='li' else 'short',0,seed,cfg[k]
                            r = (fast_trial(E,*args,check_reference=True) if t else
                                 trial(C,*args,trace=True))
                        assert all(str(r[f])==a[f] for f in TRACE),(N,k,t)
                        count += 1
            finally:
                if E:
                    E.close()
    finally:
        C.close()
    assert count==99,count
    print('Native checks and block-zero replay passed for',count,'distinct settings.')


if __name__=='__main__':
    main()
