"""Partial-fraction OT research tests. No real secrets or network input.

Python 3.10+ and OpenSSL 3 via verify_ote.Curve. All coins are deterministic,
all encodings are public test fixtures and arithmetic is variable time.
"""
import argparse
import csv
import ctypes as ct
import hashlib
import math
import random
import statistics
import time
from pathlib import Path

from verify_ote import Curve, Q, shape

ROOT = Path(__file__).resolve().parent.parent


class Group(Curve):
    def __init__(self):
        super().__init__()
        self.dbl = self.lib.EC_POINT_dbl
        self.dbl.argtypes = [ct.c_void_p]*4
        self.dbl.restype = ct.c_int
        self.cmp = self.lib.EC_POINT_cmp
        self.cmp.argtypes = [ct.c_void_p]*4
        self.cmp.restype = ct.c_int

    def double(self, p):
        dst = self.alloc()
        if self.dbl(self.g, dst, p, self.ctx) != 1:
            raise ArithmeticError("EC_POINT_dbl")
        return dst

    def same(self, p, q):
        r = self.cmp(self.g, p, q, self.ctx)
        if r < 0:
            raise ArithmeticError("EC_POINT_cmp")
        return r == 0

    def minus(self, p, q):
        return self.add(p, self.neg(q))

    def small(self, k, p):
        # The multipliers here are public, positive integers.
        assert k >= 1
        if k.bit_length() > 18:
            return self.mul(k, p)
        acc = p
        for bit in bin(k)[3:]:
            acc = self.double(acc)
            if bit == '1':
                acc = self.add(acc, p)
        return acc


def lcm_tree(denominators):
    """Public product tree, each node labelled by the LCM of its leaves."""
    if len(denominators) == 1:
        return denominators[0], ()
    mid = len(denominators)//2
    left, right = lcm_tree(denominators[:mid]), lcm_tree(denominators[mid:])
    return math.lcm(left[0], right[0]), (left, right)


def clear_table(C, B, L):
    """Build (L/d)(B_i - B_k) for d=k-i. Share work across each row."""
    n = len(B)
    tree = lcm_tree(list(range(1, n)))
    assert tree[0] == L

    def fill(node, point, upper, result):
        denom, children = node
        if not children:
            result[denom] = point
        for child in children:
            if child[1] or child[0] <= upper:
                fill(child, C.small(denom//child[0], point), upper, result)

    scaled = []
    for i, b in enumerate(B):
        multiples = {}
        fill(tree, b, max(i, n-1-i), multiples)
        scaled.append(multiples)
    result = [[None]*n for _ in range(n)]
    for i in range(n):
        for k in range(i+1, n):
            d = k-i
            z = C.minus(scaled[i][d], scaled[k][d])
            result[i][k] = result[k][i] = z
    return result


def cross_table(C, B, method):
    n = len(B)
    L = math.lcm(*range(1,n)) if method in ('tree','chain') else 1
    if method == 'tree' and n>1:
        return L, clear_table(C, B, L)
    minus = [C.neg(b) for b in B]
    inv = [0] + [pow(k, -1, Q) for k in range(1,n)]
    table = [[None]*n for _ in range(n)]
    for i in range(n):
        for k in range(i+1,n):
            d = k-i
            diff = C.add(B[i],minus[k])
            if method == 'chain':
                z = C.small(L//d, diff)
            else:
                z = diff if d==1 else C.mul(inv[d],diff)
            table[i][k]=table[k][i]=z
    return L, table


def inverse_batch(values):
    products = [1]
    for x in values:
        products.append(products[-1]*x % Q)
    inverse = pow(products[-1],-1,Q)
    result = [None]*len(values)
    for i in reversed(range(len(values))):
        result[i] = inverse*products[i] % Q
        inverse = inverse*values[i] % Q
    return result


def check_cross(C):
    rng = random.Random(135)
    pairs = 0
    for n in (1,2,3,4,6,8,10,19,25,41,64,96):
        # Random group points also test the algebra independent of s.
        B = [C.mul(rng.randrange(Q)) for _ in range(n)]
        _, vanilla = cross_table(C, B, 'raw')
        L, tree = cross_table(C, B, 'tree')
        _, chain = cross_table(C, B, 'chain')
        for i in range(n):
            for k in range(i+1,n):
                assert C.same(tree[i][k],chain[i][k])
                assert C.same(tree[i][k],C.mul(L,vanilla[i][k]))
                pairs += 1
        C.reset()
    print(f'Checked {pairs} distinct cross terms (three methods).', flush=True)


def trial(C, N, mode, seed, rows=None):
    # For "sent" the sender has a private blinding scalar and includes P
    # in the first message. Otherwise PF uses a supplied random generator.
    # The reference uses OpenSSL's built-in base.
    ref = mode.startswith('ref')
    n,m,_ = shape(N,3 if ref or mode.endswith('-same') else 1)
    if rows is not None:
        n,m = rows,(N+rows-1)//rows
    method = mode.split('-')[0]
    rng = random.Random(seed)
    rand = lambda: rng.randrange(Q)
    blind = rng.randrange(1,Q)
    P = C.mul(blind) if method != 'sent' else None
    base_enc = b''
    s, w, delta = rand(), rand(), rand()
    while not ref and any((s+i)%Q==0 for i in range(n)):
        s = rand()
    bits = [rng.getrandbits(1) for _ in range(n*m)]
    masks = [rand() for _ in range(m)]
    prefix = b'PF-study/' + seed.to_bytes(8,'big') + bytes([ref])

    def key(pos, b, point):
        return hashlib.sha256(prefix+pos.to_bytes(8,'big')+bytes([b])+C.enc(point)).digest()[:16]

    t0 = time.perf_counter_ns()
    if ref:
        powers = [1]
        for _ in range(2*n-1):
            powers.append(powers[-1]*s % Q)
        coef = [w*y % Q for y in reversed(powers[:n])]
        msg = [C.enc(C.mul(y)) for y in powers[1:n+1]]
        msg.extend(C.enc(C.mul(w*y+(delta if k==n else 0))) for k,y in enumerate(powers))
        shifts = [C.mul(delta)]*n
    else:
        L = math.lcm(*range(1,n)) if method in ('tree','chain') else 1
        a = inverse_batch([s+i for i in range(n)])
        coef = [L*y % Q for y in a]
        if method=='sent':
            base_enc = C.enc(C.mul(blind))
            msg = [C.enc(C.mul(blind*y)) for y in a]
            shifts = [C.mul(-blind*u*y) for u,y in zip(coef,a)]
        else:
            msg = [C.enc(C.mul(y,P)) for y in a]
            shifts = [C.mul(-u*y,P) for u,y in zip(coef,a)]
    t1 = time.perf_counter_ns()
    if base_enc:
        P = C.dec(base_enc)
    B = [C.dec(z) for z in msg[:n]]
    t2 = time.perf_counter_ns()
    if ref:
        T = [C.dec(z) for z in msg[n:]]
        factors = T[:n][::-1]
        table = [[T[n-i+k] for k in range(n)] for i in range(n)]
        scale = 1
    else:
        factors = B
        scale, table = cross_table(C,B,method)
    t3 = time.perf_counter_ns()
    replies,recv = [],[]
    for j,v in enumerate(masks):
        ones = [k for k in range(n) if bits[j*n+k]]
        d = C.mul(v,None if ref else P)
        for k in ones:
            d = C.add(d,B[k])
        replies.append(C.enc(d))
        for i in range(n):
            h = j*n+i
            if h>=N:
                break
            z = C.mul(v*scale,factors[i])
            for k in ones:
                if table[i][k] is not None:
                    z = C.add(z,table[i][k])
            recv.append(key(h,bits[h],z))
    t4 = time.perf_counter_ns()
    sent = []
    for j,data in enumerate(replies):
        D = C.dec(data)
        for i in range(n):
            h = j*n+i
            if h>=N:
                break
            z = C.mul(coef[i],D)
            sent.append((key(h,0,z),key(h,1,C.add(z,shifts[i]))))
    t5 = time.perf_counter_ns()
    assert len(sent)==len(recv)==N
    assert all(sent[k][bits[k]]==recv[k] for k in range(N))
    wire = len(base_enc)+sum(map(len,msg+replies))
    assert wire==33*((3 if ref else 1)*n+m+int(method=='sent'))
    C.reset()
    timings = [(b-a)*1e-6 for a,b in ((t0,t1),(t1,t2),(t2,t3),(t3,t4),(t4,t5),(t0,t5))]
    return [N,mode,seed,n,m,wire,*timings]


FIELDS = 'N mode seed n m point_bytes S1_ms R_decode_ms R_table_ms R_work_ms S2_ms total_ms'.split()


def summarize(rows, folder):
    with (folder/'pf_summary.csv').open('w',newline='') as file:
        writer = csv.writer(file)
        writer.writerow('N mode n m point_bytes runs S1_med_ms table_med_ms total_med_ms q1_ms q3_ms'.split())
        for N,mode in sorted(set((r[0],r[1]) for r in rows)):
            sample = [r for r in rows if r[:2]==[N,mode]]
            total = [r[-1] for r in sample]
            q1,mid,q3 = statistics.quantiles(total,n=4,method='inclusive')
            result = [N,mode,*sample[0][3:6],len(sample)]
            result.extend(round(u,5) for u in (statistics.median(r[6] for r in sample),
                          statistics.median(r[8] for r in sample),mid,q1,q3))
            writer.writerow(result)
            print(*result,flush=True)


def run(C,reps,sizes,folder,explicit):
    modes = (['ref','raw','sent','raw-same','sent-same'] if explicit else
             ['ref','raw','chain','tree','raw-same','tree-same'])
    for mode in modes:
        trial(C,64,mode,1234)
    rows = []
    folder.mkdir(exist_ok=True, parents=True)
    with (folder/'pf_runs.csv').open('w',newline='') as file:
        writer = csv.writer(file)
        writer.writerow(FIELDS)
        for N in sizes:
            for rep in range(reps):
                j = rep%len(modes)
                for mode in modes[j:]+modes[:j]:
                    r = trial(C,N,mode,N*10000+rep)
                    writer.writerow(r)
                    rows.append(r)
            file.flush()
            print('Finished',N,flush=True)
    summarize(rows,folder)


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('Assertions must be enabled.')
    p = argparse.ArgumentParser()
    p.add_argument('--reps',type=int,default=18)
    p.add_argument('--sizes',type=int,nargs='+',default=[128,512,2048])
    p.add_argument('--check',action='store_true')
    p.add_argument('--explicit',action='store_true',help='compare sending P with setup P')
    p.add_argument('--out',type=Path,default=ROOT/'rerun')
    args = p.parse_args()
    group = Group()
    try:
        check_cross(group)
        if args.check:
            for N in [1,2,7,128,129]:
                for mode in ['ref','raw','tree','chain','tree-same','sent','sent-same']:
                    trial(group,N,mode,123)
            print('Boundary trials passed.')
        else:
            assert args.reps>=2 and min(args.sizes)>=1
            run(group,args.reps,args.sizes,args.out,args.explicit)
    finally:
        group.close()
