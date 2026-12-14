"""Finite exact checks of two proof steps. These are not a security proof."""
from fractions import Fraction as F
from itertools import product
from math import comb


def ordered():
    # A three-way first challenge selects one of three child policies.
    # Each policy is a subset of {0,1,2} on which the child responds.
    # The first record may become visible at the child query input, or only
    # later. Full private visibility includes late successes. Only visibility
    # before the child's answer contributes to this ordered tuple on the main run.
    C,L=3,5
    b=F(1,C)+F(1,L+1)
    masks=range(1<<C)
    def present(mask,i):
        return (mask>>i)&1
    def joint(vis):
        # One main row is present. A private failure occurs when no trial
        # reveals a response on a direction different from that main row.
        return [F(1,C)*(1-(sum(vis)-vis[i])/C)**L for i in range(C)]
    child={}
    for m in masks:
        vis=[F(present(m,i)) for i in range(C)]
        child[m]=sum(p*w for p,w in zip(vis,joint(vis)))
        assert child[m]<=b
    cases=0
    for early,late in product(masks,repeat=2):
        # Any late-only visibility here depends on the child's random answer.
        # We enumerate one common late predicate and independent child policies.
        vis=[F(1) if present(early,i) else F(late.bit_count(),C) for i in range(C)]
        weights=joint(vis)
        assert sum(w*p for w,p in zip(weights,vis))<=b
        for policies in product(masks,repeat=C):
            mass=sum(weights[i]*present(early,i)*child[policies[i]] for i in range(C))
            assert mass<=b*b
            cases+=1
    return cases


def stopped():
    # Include incomplete rank with fewer trials than required directions.
    count=0
    for L,d,n in product(range(13),range(1,9),range(17)):
        x=F(n,16)
        p=sum(comb(L,j)*x**j*(1-x)**(L-j) for j in range(min(L+1,d)))
        z=sum(F(j,L+1)*comb(L+1,j)*x**j*(1-x)**(L+1-j)
              for j in range(1,min(d,L+1)+1))
        assert x*p==z and z<=F(d,L+1)
        count+=1
    return count


def public():
    # Discrete-log coordinates over small fields. Count all representations
    # used by the public transcript simulator and condition on arbitrary D.
    count=0
    for p in (5,7,11):
        inv2=pow(2,-1,p)
        for s in range(1,p-1):
            a=[pow(s+i,-1,p) for i in range(2)]
            for D in range(p):
                v=(D-inv2*sum(a))%p
                for i in range(2):
                    Y=a[i]**2%p
                    K=(v*a[i]+inv2*a[i]*a[1-i])%p
                    for beta in (0,1):
                        Z=(a[i]*D-beta*Y)%p
                        assert (Z-K)*pow(inv2-beta,-1,p)%p==Y
                        count+=1
                for c,z1,z2 in product(range(2),range(2,4),range(2,4)):
                    commitments=[(z0+z1*a[0]+z2*a[1]-c*D)%p for z0 in range(p)]
                    assert sorted(commitments)==list(range(p))
    return count


if __name__=='__main__':
    if not __debug__: raise SystemExit('Enable assertions.')
    print('Exact scalar-direction policies',ordered(),'binomial checks',stopped(),
          'public-transcript branches',public())
