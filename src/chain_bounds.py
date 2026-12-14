"""Finite bounds and exact toy checks for chained_proofs.md. No crypto dependency."""
from math import comb, log2, prod
from fractions import Fraction as F
from itertools import product
from pathlib import Path
import csv
import sys

def log_bound(q, d, t, budget, k):
    # log2 of the raw bound, clipped at zero. Receipts counted separately.
    L = budget // t
    return min(0, log2(comb(q,t)) + t*log2(d/(L+1) + 2.0**-k))

def find_links(q,d,budget,k,target):
    for t in range(1,129):
        if log_bound(q,d,t,budget,k) <= -target:
            return t
    return None

def costs(q=1<<20,k=40,b=56,N=128):
    for bits in (28,32,36,40):
        budget = 1<<bits
        for target in (40,64,128):
            s = find_links(q,1,budget,k,target)
            feasible = []
            for n in range(1,N+1):
                if N%n or not s:
                    continue
                m = N//n
                t = find_links(q,m,budget,k,target)
                if t is None:
                    continue
                one = 33*(1+n)+s*(32+k//8)
                two = 33*m+t*(65+n*(b//8))
                fail = 1-(1-m*((1<<k)-1)/(1<<b))**n
                feasible.append((one+two,n,m,s,t,one,two,
                    -log_bound(q,1,s,budget,k),-log_bound(q,m,t,budget,k),
                    -log2(t*fail**16)))
            if feasible:
                yield (bits,target,*min(feasible))

def proof_checks():
    # Exact one-step inequality x*Pr[Bin(L,x)<d] <= d/(L+1).
    numeric = 0
    for L in range(13):
        for d in range(1,7):
            for u in range(51):
                x = F(u,50)
                cdf = sum(comb(L,k)*x**k*(1-x)**(L-k) for k in range(min(d,L+1)))
                assert x*cdf <= F(d,L+1)
                numeric += 1
    # Toy chains with history-dependent visibility and retries among q opportunities.
    # For all subsets of a four-challenge domain, including filters varying by history,
    # a single scalar pivot fails if no new visible distinct challenge is found.
    tests = 0
    C = 4
    for L in range(1,6):
        for q in range(1,8):
            for t in range(1,q+1):
                # DP: maximize P[success with t more visible failures] over all
                # nonanticipating filters. On a visible record, advance one link.
                prev = [F(1)]+[F(0)]*t
                for _ in range(q):
                    row = [F(1)]
                    for need in range(1,t+1):
                        val = []
                        for z in range(C+1):
                            h = F(z,C)
                            lost = (1-F(max(0,z-1),C))**L
                            val.append((1-h)*prev[need]+h*lost*prev[need-1])
                        row.append(max(val))
                    prev = row
                assert prev[t] <= comb(q,t)*(F(1,L+1)+F(1,C))**t
                tests += 1
    print('exact binomial checks',numeric,'adaptive filter DP checks',tests)

def box_checks():
    # The corrupt sender can choose any bases. For one column and two
    # coefficient slots, enumerate the exact joint (A,z0,z1,z2) distribution,
    # holding the complete challenge function fixed (here a one-bit output).
    from collections import Counter
    p,B = 5,4
    checked = 0
    for bases in product(range(1,p),repeat=2):
        for D in range(p):
            for oracle in product(range(2),repeat=p):
                ref = None
                for x,y in product(range(2),repeat=2):
                    v = (D-bases[0]*x-bases[1]*y)%p
                    out = Counter()
                    for a,b,c in product(range(p),range(B),range(B)):
                        A = (a+b*bases[0]+c*bases[1])%p
                        h = oracle[A]
                        z = (b+h*x,c+h*y)
                        if all(1<=w<B for w in z):
                            out[A,(a+h*v)%p,*z] += 1
                        else:
                            out[None] += 1
                    if ref is None:
                        ref = out
                    assert ref == out
                    assert out[None] == p*(B**2-(B-1)**2)
                    checked += 1
    print('exact fixed-oracle box distributions',checked)

if __name__ == '__main__':
    if not __debug__:
        sys.exit('Enable assertions.')
    proof_checks()
    box_checks()
    header='log2_budget target_bits first_two_B n m tS tR M1_B M2_B S_bits R_bits honest_retry_bits'.split()
    rows = list(costs())
    print(' '.join(header))
    for row in rows:
        print(*[round(v,3) if isinstance(v,float) else v for v in row])
    if len(sys.argv)==2:
        with Path(sys.argv[1]).open('x',newline='',encoding='utf-8') as f:
            w = csv.writer(f)
            w.writerow(header)
            w.writerows(rows)
