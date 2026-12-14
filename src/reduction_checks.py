"""Check the basis change and decisional hybrids in the research note.
The harness knows challenge exponents. No hardness assumption is tested here.
"""
from collections import Counter
import math
import random
from pf_lab import Group, Q
from active_ot_checks import lin


def poly_factors(ds, p):
    # Product of X+d, low coefficient first.
    f = [1]
    for d in ds:
        f = [(u*d+v)%p for u,v in zip(f+[0],[0]+f)]
    return f


def embed(C, powers, target, ds, rho, multiplicity):
    # Does not see u. The h-th offset is zero. Only it has multiplicity one.
    q = [x for x in ds if x!=0 for _ in range(multiplicity)]
    factors = [0]+q
    assert len(powers)==len(factors)+1

    def eval_poly(f):
        return lin(C,[rho*v for v in f],powers[:len(f)])

    def subproduct(d, count):
        den = factors.copy()
        for _ in range(count):
            den.remove(d)
        return eval_poly(poly_factors(den,Q))

    base = subproduct(0,0)
    B = [subproduct(x,1) for x in ds]
    R = poly_factors(q,Q)
    Y = C.add(eval_poly(R[1:]),C.mul(rho*R[0],target))
    others = [subproduct(x,2) if x and multiplicity==2 else None for x in ds]
    return base,B,Y,others


def reverse_basis(C, P, B, ds):
    # No s or u. Recover u^j times the new base H = P / product(u+d_i).
    n = len(B)
    weights = [pow(math.prod(y-x for y in ds if y!=x),-1,Q) for x in ds]
    result = []
    for j in range(n+1):
        r = lin(C,[pow(-x,j,Q)*w%Q for x,w in zip(ds,weights)],B)
        result.append(C.add(P,r) if j==n else r)
    return result


def check_curve():
    rng=random.Random(9876)
    C=Group()
    cases = images = recovered = 0
    try:
        for n in (1,2,3,5,8,10,19):
            offsets=rng.sample(range(128),n)
            for h,c in enumerate(offsets):
                ds=[x-c for x in offsets]
                u=rng.randrange(256,Q-256)
                rho=rng.randrange(1,Q)
                powers=[C.mul(pow(u,i,Q)) for i in range(2*n)]
                for k in [1,2]:
                    orig=C.mul(pow(u,-1,Q))
                    P,B,Y,others=embed(C,powers[:2+(n-1)*k],orig,ds,rho,k)
                    assert C.same(Y,C.mul(pow(u,-2,Q),P))
                    for i,d in enumerate(ds):
                        assert C.same(B[i],C.mul(pow(u+d,-1,Q),P))
                        if k==2 and i!=h:
                            assert C.same(others[i],C.mul(pow(u+d,-2,Q),P))
                            images+=1
                    back=reverse_basis(C,P,B,ds)
                    assert all(C.same(p,C.mul(pow(u,i,Q),back[0])) for i,p in enumerate(back))
                    recovered+=n+1
                    if k==1:
                        # Reverse the fixed-row DHI reduction from an inverse oracle.
                        q=poly_factors([x for x in ds if x],Q)
                        oracle=C.mul(pow(u,-1,Q),back[0])
                        assert C.same(Y,lin(C,q,[oracle,*back[:n-1]]))
                    cases+=1
                C.reset()
    finally:
        C.close()
    print('P-256 embedding cases:',cases,'non-target squares:',images,'reverse powers:',recovered)


def check_distributions():
    tests=0
    for p,n in [(7,3),(11,4),(13,5)]:
        for h in range(n):
            ds=[(i-h)%p for i in range(n)]
            for k in [1,2]:
                q=poly_factors([d for d in ds if d]*k,p)
                base=Counter()
                aborts=0
                for u in range(1,p):
                    if any((d+u)%p==0 for d in ds):
                        aborts+=1
                        continue
                    R=sum(c*pow(u,i,p) for i,c in enumerate(q[1:]))%p
                    for rho in range(1,p):
                        P=rho*u*math.prod((u+d)**k for d in ds if d)%p
                        base[(P,(u-h)%p)]+=1
                        ys=[rho*(q[0]*v+R)%p for v in range(p)]
                        assert len(set(ys))==p
                        assert ys[pow(u,-1,p)]==P*pow(u,-2,p)%p
                        tests+=1
                assert aborts==n-1
                assert len(base)==(p-n)*(p-1) and set(base.values())=={1}
    print('Exact small-field conditional uniformity checks:',tests)


if __name__=='__main__':
    if not __debug__:
        raise SystemExit('Run with assertions enabled.')
    check_distributions()
    check_curve()
