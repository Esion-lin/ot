"""Reproduce seeded-chain calculations and local group fixtures from the paper.
All randomness is deterministic test data. No performance or security estimate.
"""
from collections import Counter
from itertools import combinations, product
from math import comb, log2, e
from dataclasses import replace
from random import Random
from chained_ot import Config, Tape, Chain, Group, Q, enc_points, lin, run, fixture

WIDE = Config(k=32,b=48,seed_bits=56)
SHORT = Config(k=32,b=40,seed_bits=40,coeff_bits=30,retries=48)


def figures(cfg, r):
    q, budget, m, t = 1<<20,1<<32,cfg.m,cfg.tr
    def loss(d,t,alpha):
        return -log2(comb(q,t))-t*log2(d/(budget//t+1)+alpha)
    def logchoose(n,k):
        return k*log2(e*n/k)
    U = 1<<cfg.seed_bits
    table = logchoose(U,m)+logchoose(U-m,r-m)-cfg.kr*(r-m)
    per = (1-cfg.margin/(1<<cfg.b))**cfg.n
    a,b = 33*(cfg.n+1)+(32+cfg.k//8)*cfg.ts,33*m+t*(cfg.head+32+cfg.n*cfg.b//8)
    assert (a,b) == ((441,1050) if cfg==WIDE else (441,990))
    print(f'seed={cfg.seed_bits}, kR={cfg.kr}, width={cfg.b}, r={r}, '
          f'log2(table upper)={table:.3f}, S={loss(1,cfg.ts,2**-cfg.k):.4f}, '
          f'R={loss(m,t,r/U):.4f}, R_local={loss(m,t,2**-cfg.kr+(1<<21)/U):.4f}, '
          f'accept={per:.8f}, retry bits={-log2(t*(1-per)**cfg.retries):.3f}')
    print(f'wire {a}+{b}={a+b}, with payload={a+b+4096}')
    assert table < -256 and loss(m,t,r/U)>40 and loss(1,cfg.ts,2**-cfg.k)>40


def tiny_tables():
    # All maps from four seeds to the binary plane. Count rank defects
    # directly and compare with certificates consisting of two anchor indices.
    total = certs = 0
    for table in product(list(product(range(2), repeat=2)),repeat=4):
        total += 1
        for r in (3,4):
            deficient = False
            for ids in combinations(range(4),r):
                v = [table[i] for i in ids]
                u,w = v[0]
                collinear = all(((x-u)*(b-w)-(a-u)*(y-w))%5==0
                                for (x,y),(a,b) in combinations(v[1:],2))
                if not collinear:
                    continue
                deficient = True
                # Duplicated values contribute multiple seed indices.
                distinct = next((j for j in ids if table[j] != v[0]),ids[1])
                dx,dy = table[distinct][0]-u,table[distinct][1]-w
                if not (dx or dy):
                    dx = 1
                assert all(((x-u)*dy-(y-w)*dx)%5==0 for x,y in v)
            certs += deficient
    print('toy tables:',total,'deficient (table, threshold) pairs:',certs)


def seed_tests(C,cfg):
    # Eager expansion and explicit prequery agree, even for a reused seed.
    tape = Tape(cfg,321)
    first = ('R',cfg.ctx(),b'first')
    predicted = Random(321).getrandbits(cfg.seed_bits)
    cached = (0,)*cfg.m
    tape.coeff_cache[('coeff',cfg.ctx(),predicted)] = cached
    assert tape.ask(('coeff',cfg.ctx(),predicted))==cached
    (s,*row),_ = tape.ask(first)
    assert s==predicted and tuple(row)==cached
    other = ('R',cfg.ctx(),b'next')
    (s,*row),_ = tape.ask(other)
    key = ('coeff',cfg.ctx(),s)
    assert key in tape.table and tuple(row)==tape.ask(key)
    assert list(tape.table).index(other)<list(tape.table).index(key)
    before = list(tape.table.items())
    branch_a = Tape(cfg,123,before,tape.coeff_cache)
    branch_b = Tape(cfg,456,before,tape.coeff_cache)
    fresh = ('coeff',cfg.ctx(),42)
    v_a = branch_a.ask(fresh)
    assert fresh not in branch_b.table and fresh not in tape.table
    assert branch_b.ask(fresh)==v_a and list(tape.table.items())==before
    assert tape.ask(fresh)==v_a
    assert branch_a.ask(('R',cfg.ctx(),b'pivot')) != branch_b.ask(('R',cfg.ctx(),b'pivot'))
    # Independent verifier uses the cached public function, not a prover object.
    rng = Random(314)
    bases,_,_,_,_ = fixture(C,cfg,rng)
    s = Chain(C,cfg,bases)
    m1 = enc_points(C,bases)+s.simulate_sender(tape,rng)
    rows = [[rng.randrange(Q)]+[rng.getrandbits(1) for _ in range(cfg.n)] for j in range(cfg.m)]
    D = [lin(C,row,bases) for row in rows]
    rec = Chain(C,cfg,bases,m1,D)
    proof = rec.fixed_tape(27,rows)(tape.ask)
    table = dict(tape.table)
    check = rec.verify(proof,table.__getitem__)
    assert check and len(check)==cfg.tr
    for j,(label,c,_) in enumerate(check):
        pos = j*rec.width
        e = int.from_bytes(proof[pos:pos+cfg.head],'big')
        assert table[('coeff',cfg.ctx(),e)] == c
        assert table[label][0] == (e,*c)
    # Rebinding the public input cannot reuse the same test proof.
    wrong = Chain(C,cfg,bases,m1+b'x',D)
    assert wrong.verify(proof,tape.ask) is None
    print('consistent G across branches, isolated logs, fresh pivots, transcript binding and table verification OK')
    C.reset()


def main():
    tiny_tables()
    C = Group()
    try:
        for cfg,r in ((WIDE,1<<26),(SHORT,3584)):
            figures(cfg,r)
            seed_tests(C,cfg)
            stats = Counter()
            for n,m in ((2,3),(4,8),(8,16)):
                for i,mode in enumerate(('S','plain','mixed','zero','retry','drop','late','timeout')):
                    run(C,replace(cfg,n=n,m=m),100*n+i,mode,stats)
            assert stats['ideal_batches']==18 and stats['timeout']==3 and stats['S']==3
            assert stats['prefix_only']>=27 and stats['link_2']==3
            print('P-256',dict(stats))
    finally:
        C.close()


if __name__=='__main__':
    if not __debug__:
        raise SystemExit('Enable assertions.')
    main()
