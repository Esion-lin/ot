"""Research fixtures for malicious.md, not an implementation for deployment.
Single-session, fixed-tape provers. Public coins and variable-time P-256 tests.
"""
from dataclasses import dataclass
from collections import Counter
import random
from active_ot_checks import frame, number, lin, evaluate, interpolate
from fs_replay import Oracle, Accepted, replay
from pf_lab import Group, Q, inverse_batch, cross_table
from reduction_checks import embed

ZERO = bytes(33)


@dataclass(frozen=True)
class Params:
    n: int
    m: int
    sid: bytes
    compact: bool

    def ctx(self):
        return frame(b'PF-v3-P256', b'compact' if self.compact else b'point',
                     self.sid, number(self.n), number(self.m),
                     number(self.n*self.m), number(128))


def point(C, p):
    return C.enc(p).ljust(33, b'\x00')


def decode(C, raw, allow_zero):
    if allow_zero and raw == ZERO:
        return C.mul(0)
    if len(raw) != 33 or raw[0] not in (2, 3):
        raise ValueError('bad point header')
    try:
        p = C.dec(raw)
    except AssertionError:
        raise ValueError('invalid curve point') from None
    if C.enc(p) != raw:
        raise ValueError('non-canonical point')
    return p


def points(C, raw, allow_zero):
    return [decode(C, raw[i:i+33], allow_zero) for i in range(0, len(raw), 33)]


def fields(raw):
    assert len(raw) % 32 == 0
    out = tuple(int.from_bytes(raw[i:i+32], 'big') for i in range(0, len(raw), 32))
    if any(x >= Q for x in out):
        raise ValueError('non-canonical scalar')
    return out


def enc_points(C, ps):
    return b''.join(point(C, p) for p in ps)


def s_label(cfg, public, commitments):
    return ('S', cfg.ctx(), public, commitments)


def s_reconstruct(C, bases, e, z):
    P, *B = bases
    neg_ep = C.mul(-e, P)
    return [C.add(C.mul(z+i*e, b), neg_ep) for i, b in enumerate(B)]


def s_verify(C, cfg, wire, ask):
    if len(wire) != 33*(cfg.n+1)+64:
        return None
    try:
        bases = points(C, wire[:-64], False)
        e, z = fields(wire[-64:])
    except ValueError:
        return None
    A = s_reconstruct(C, bases, e, z)
    label = s_label(cfg, wire[:-64], enc_points(C, A))
    return Accepted(label, e, (z,)) if ask(label) == e else None


def s_simulate(C, cfg, bases, ro, e, z):
    # Only the public points are available to the DDHI embedding.
    public = enc_points(C, bases)
    label = s_label(cfg, public, enc_points(C, s_reconstruct(C, bases, e, z)))
    ro.program(label, e)
    return public + number(e) + number(z)


def s_prover(C, cfg, bases, secret, tape):
    public = enc_points(C, bases)
    def run(ask):
        for pos, nonce in enumerate(tape):
            msg = enc_points(C, [C.mul(nonce, b) for b in bases[1:]])
            label = s_label(cfg, public, msg)
            e = ask(label)
            if e % 4 == 0 or pos == len(tape)-1:
                return public + number(e) + number((nonce+e*secret) % Q)
    return run


def recover_s(C, bases, result):
    assert result.complete(1)
    x, y = result.records
    s = (x.response[0]-y.response[0])*pow(x.challenge-y.challenge, -1, Q) % Q
    P, *B = bases
    assert all(C.same(C.mul(s+i, b), P) for i, b in enumerate(B))
    return s


def r_label(cfg, m1, desc, A):
    return ('R', cfg.ctx(), m1, desc, A)


def r_commitment(C, bases, D, r, z):
    return C.minus(lin(C, z, bases), lin(C, [pow(r, j, Q) for j in range(1, len(D)+1)], D))


def r_verify(C, cfg, m1, bases, wire, ask):
    t = 33 * cfg.m
    width = 32 if cfg.compact else 33
    if len(wire) != t + width + 32*(cfg.n+1):
        return None
    try:
        D = points(C, wire[:t], True)
        z = fields(wire[t+width:])
        if cfg.compact:
            r, = fields(wire[t:t+width])
            A = point(C, r_commitment(C, bases, D, r, z))
            label = r_label(cfg, m1, wire[:t], A)
            if ask(label) != r:
                return None
        else:
            A = wire[t:t+width]
            decode(C, A, True)
            label = r_label(cfg, m1, wire[:t], A)
            r = ask(label)
            if point(C, r_commitment(C, bases, D, r, z)) != A:
                return None
    except ValueError:
        return None
    return Accepted(label, r, z)


def r_prover(C, cfg, m1, bases, rows, tape, synthetic=False):
    desc = enc_points(C, [lin(C, w, bases) for w in rows])
    def run(ask):
        for pos, t in enumerate(tape):
            A = point(C, lin(C, t, bases))
            if synthetic:
                assert not cfg.compact and desc == ZERO*cfg.m
                return desc + A + b''.join(map(number, t))
            label = r_label(cfg, m1, desc, A)
            r = ask(label)
            assert ask(label) == r
            if r % 4 == 0 or pos == len(tape)-1:
                z = evaluate([t, *rows], r)
                return desc + (number(r) if cfg.compact else A) + b''.join(map(number, z))
    return run


def recover_r(C, bases, D, result):
    assert result.complete(len(D))
    poly = interpolate([x.challenge for x in result.records], [x.response for x in result.records])
    assert all(C.same(lin(C, w, bases), d) for w, d in zip(poly[1:], D, strict=True))
    return poly[1:]


def run_phase(ro, prover, verify, d, coins, before_verify=None):
    # Save one externally visible message. Never read the prover's tape or witnesses.
    start = len(ro.table)
    wire = prover(ro.ask)
    if before_verify is not None:
        before_verify(wire, ro.ask)
    main = verify(wire, ro.ask)
    assert main is not None
    def restart(ask):
        w = prover(ask)
        if before_verify is not None:
            before_verify(w, ask)
        return verify(w, ask)
    result = replay(ro, start, main, restart, d, coins, limit=512)
    assert result.complete(d) and verify(wire, ro.ask) == main
    return wire, result


def pad_label(cfg, m1, m2, i, j, b, Z):
    return ('pad', cfg.ctx(), m1, m2, i, j, b, Z)


def pack(cfg, bank):
    return b''.join(bank[i,j,b].to_bytes(16,'big') for j in range(1,cfg.m+1)
                    for i in range(cfg.n) for b in (0,1))


def unpack(cfg, wire):
    if len(wire) != 32*cfg.n*cfg.m:
        return None
    return {(k//2 % cfg.n, k//(2*cfg.n)+1, k%2): int.from_bytes(wire[16*k:16*k+16],'big')
            for k in range(2*cfg.n*cfg.m)}


def known_point(C, B, table, row, i):
    v, *x = row
    return lin(C, [v]+[a for k, a in enumerate(x) if k != i],
               [B[i]]+[b for k, b in enumerate(table[i]) if k != i])


def encrypt(C, cfg, m1, m2, bases, D, s, plain, ask):
    P, *B = bases
    a = inverse_batch([s+i for i in range(cfg.n)])
    cipher = {}
    for (i,j,b), msg in plain.items():
        W = C.minus(C.mul(a[i], D[j-1]), C.mul(b*a[i]*a[i], P))
        cipher[i,j,b] = msg ^ ask(pad_label(cfg,m1,m2,i,j,b,point(C,W)))
    return cipher  # XOR is its own inverse


def ideal_reply(C, cfg, m1, m2, B, rows, request, ask, rng):
    # One atomic ideal request, never both messages. Ignore the default branch
    # returned for nonbinary coefficients. No knowledge of s or the DDHI target.
    choices = {(i,j): x if x in (0,1) else 0
               for j,w in enumerate(rows,1) for i,x in enumerate(w[1:])}
    outputs = request(choices)
    _, table = cross_table(C, B, 'raw')
    cipher = {}
    for (i,j), output in outputs.items():
        w = rows[j-1]
        for b in (0,1):
            if b == w[1+i]:
                K = known_point(C,B,table,w,i)
                cipher[i,j,b] = output ^ ask(pad_label(cfg,m1,m2,i,j,b,point(C,K)))
            else:
                cipher[i,j,b] = rng.getrandbits(128)
    return cipher


def list_test(C, cfg, m1, m2, B, rows, h, target, queries):
    _, table = cross_table(C, B, 'raw')
    for label in queries:
        if label[:4] != ('pad', cfg.ctx(), m1, m2) or len(label) != 8:
            continue
        i, j, b, Z = label[4:]
        if i != h or not 1 <= j <= cfg.m or b not in (0,1):
            continue
        w = rows[j-1]
        diff = w[1+i]-b
        if diff:
            K = known_point(C,B,table,w,i)
            try:
                W = decode(C,Z,True)
            except ValueError:
                continue
            if C.same(C.mul(pow(diff,-1,Q), C.minus(W,K)),target):
                return True
    return False


def fixture(C, cfg, rng):
    h = rng.randrange(cfg.n)
    # The test harness knows u. The simulated roles only get their explicit inputs.
    u = rng.randrange(cfg.n+1,Q-cfg.n)
    powers = [C.mul(pow(u,j,Q)) for j in range(cfg.n+1)]
    P,B,Y,_ = embed(C,powers,C.mul(pow(u,-1,Q)),[(i-h)%Q for i in range(cfg.n)],
                    rng.randrange(1,Q),1)
    messages = {(i,j,b):rng.getrandbits(128) for i in range(cfg.n)
                for j in range(1,cfg.m+1) for b in (0,1)}
    return [P,*B],(u-h)%Q,h,Y,messages


def trial(C, cfg, seed, mode, stats):
    rng = random.Random(seed)
    def rand():
        return rng.randrange(Q)
    def vec():
        return [rand() for _ in range(cfg.n+1)]
    bases, secret, h, Y, messages = fixture(C,cfg,rng)
    P,*B = bases
    ro = Oracle(Q, rng.getrandbits(256))
    coins = random.Random(rng.getrandbits(256))
    if mode == 'S':
        prover = s_prover(C,cfg,bases,secret,[rand() for _ in range(6)])
        m1,res = run_phase(ro,prover,lambda w,ask:s_verify(C,cfg,w,ask),1,coins)
        s = recover_s(C,points(C,m1[:-64],False),res)
        assert s == secret
        # Perfect witness-indistinguishability: two distinct openings of the same D.
        real = [[rand()]+[rng.getrandbits(1) for _ in B] for _ in range(cfg.m)]
        a = inverse_batch([s+i for i in range(cfg.n)])
        dummy = [[(w[0]+sum(x*y for x,y in zip(w[1:],a)))%Q]+[0]*cfg.n for w in real]
        t = vec()
        m2 = r_prover(C,cfg,m1,bases,dummy,[t])(ro.ask)
        proof = r_verify(C,cfg,m1,bases,m2,ro.ask)
        assert proof
        r = proof.challenge
        shift = [[(x-y)%Q for x,y in zip(w,w2)] for w,w2 in zip(dummy,real)]
        linked_t = evaluate([t,*shift],r)
        assert r_prover(C,cfg,m1,bases,real,[linked_t])(ro.ask) == m2
        D = points(C,m2[:33*cfg.m],True)
        # Arbitrary final strings from the corrupt sender.
        m3 = pack(cfg,messages)
        submitted = encrypt(C,cfg,m1,m2,bases,D,s,unpack(cfg,m3),ro.ask)
        table = cross_table(C,B,'raw')[1]
        for j,w in enumerate(real,1):
            for i,x in enumerate(w[1:]):
                K = known_point(C,B,table,w,i)
                z = ro.ask(pad_label(cfg,m1,m2,i,j,x,point(C,K)))
                assert messages[i,j,x] ^ z == submitted[i,j,x]
                stats['S_selected'] += 1
        stats['WI'] += 1
    else:
        m1 = s_simulate(C,cfg,bases,ro,rand(),rand())
        assert s_verify(C,cfg,m1,ro.ask)
        if mode == 'zero':
            rows = [[0]*(cfg.n+1) for _ in range(cfg.m)]
        elif mode == 'binary':
            rows = [[rand()]+[rng.getrandbits(1) for _ in B] for _ in range(cfg.m)]
        else:
            rows = [[rand()]+[(0,1,2,Q-1,rand())[(i+j)%5] for i in range(cfg.n)]
                    for j in range(cfg.m)]
        unqueried = mode == 'zero' and not cfg.compact
        prover = r_prover(C,cfg,m1,bases,rows,[vec() for _ in range(6)],unqueried)
        verify = lambda w,ask:r_verify(C,cfg,m1,bases,w,ask)
        def early(w,ask):
            ask(pad_label(cfg,m1,w,h,1,0,point(C,P)))
        m2,res = run_phase(ro,prover,verify,cfg.m,coins,early)
        D = points(C,m2[:33*cfg.m],True)
        extracted = recover_r(C,bases,D,res)
        assert extracted == rows  # fixture-specific check, not needed in the proof
        calls = []
        def request(choices):
            assert not calls and len(choices)==cfg.n*cfg.m
            calls.append(choices)
            return {key:messages[(*key,b)] for key,b in choices.items()}
        cipher = ideal_reply(C,cfg,m1,m2,B,extracted,request,ro.ask,rng)
        m3 = pack(cfg,cipher)
        assert unpack(cfg,m3) == cipher
        assert len(calls) == 1
        stats['ideal_batches'] += 1
        stats['synthetic'] += unqueried
        assert not list_test(C,cfg,m1,m2,B,extracted,h,Y,ro.table)
        # Inject a known correct hidden point only as an instrumentation test.
        b = int(rows[0][h+1] == 0)
        ah = pow(secret+h,-1,Q)
        W = C.minus(C.mul(ah,D[0]),C.mul(b,Y))
        positive = pad_label(cfg,m1,m2,h,1,b,point(C,W))
        assert list_test(C,cfg,m1,m2,B,extracted,h,Y,[positive])
        assert not list_test(C,cfg,m1,m2,B,extracted,h,C.add(Y,P),[positive])
        assert not list_test(C,cfg,m1,m2,B,extracted,h,Y,[(*positive[:3],m2+b'!',*positive[4:])])
        stats['instrumented_hits'] += 1
        # Use a separate oracle copy for the real-world comparison.
        real_ro = Oracle(Q, rng.getrandbits(256), ro.table.items())
        actual = encrypt(C,cfg,m1,m2,bases,D,secret,messages,real_ro.ask)
        for (i,j,b),v in actual.items():
            if extracted[j-1][i+1] == b:
                assert cipher[i,j,b] == v
                stats['R_selected'] += 1
            else:
                stats['dummy_branches'] += 1
    assert len(m1) == 33*(cfg.n+1)+64
    assert len(m2) == 33*cfg.m+33-int(cfg.compact)+32*(cfg.n+1)
    assert len(m3) == 32*cfg.n*cfg.m
    assert unpack(cfg,m3[:-1]) is None and unpack(cfg,m3+b'x') is None
    if (cfg.n,cfg.m)==(8,16):
        assert len(m1)+len(m2)==1210-int(cfg.compact)
    other = Params(cfg.n,cfg.m,cfg.sid+b'x',cfg.compact)
    assert s_verify(C,other,m1,ro.ask) is None
    # If every D is zero, the point-form verification equation is independent
    # of the challenge. This proof has a public all-zero opening in ANY session.
    transferable = not cfg.compact and all(point(C,d) == ZERO for d in D)
    assert (r_verify(C,other,m1,bases,m2,ro.ask) is not None) == transferable
    invalid = Q.to_bytes(32,'big')
    for bad in (m1[:-1],ZERO+m1[33:],m1[:-32]+invalid,m1+b'\x00'):
        assert s_verify(C,cfg,bad,ro.ask) is None
    if cfg.n>1:
        assert s_verify(C,cfg,m1[:66]+m1[33:66]+m1[99:],ro.ask) is None
    for bad in (m2[:-1],m2[:-32]+invalid,m2+b'\x00',b'\x04'+m2[1:]):
        assert r_verify(C,cfg,m1,bases,bad,ro.ask) is None
    assert (r_verify(C,cfg,m1+b'x',bases,m2,ro.ask) is not None) == transferable
    stats['transferable'] += transferable
    stats['trials'] += res.trials
    stats['diverted'] += res.diverted
    stats['batches'] += 1
    stats['records'] += len(res.records)
    C.reset()


def nonunique(C, compact):
    """A deliberately known kernel lets responses depend nonlinearly on r.
    No such trapdoor is supplied to a real corrupt receiver or to the extractor.
    """
    cfg = Params(3,4,b'kernel-test',compact)
    rng = random.Random(345)
    bases, secret, _, _, _ = fixture(C,cfg,rng)
    ro = Oracle(Q, 895)
    m1 = s_simulate(C,cfg,bases,ro,123,456)
    P, *B = bases
    rows = [[j+1,1,0,0] for j in range(cfg.m)]
    D = [lin(C,w,bases) for w in rows]
    desc = enc_points(C,D)
    t = [3,4,5,6]
    A = point(C,lin(C,t,bases))
    u = [-pow(secret,-1,Q),1,0,0]
    assert point(C,lin(C,u,bases)) == ZERO
    def prover(ask):
        r = ask(r_label(cfg,m1,desc,A))
        z = evaluate([t,*rows,u],r)
        return desc+(number(r) if compact else A)+b''.join(map(number,z))
    verify = lambda w,ask:r_verify(C,cfg,m1,bases,w,ask)
    m2,res = run_phase(ro,prover,verify,cfg.m,rng)
    w = recover_r(C,bases,D,res)
    assert w != rows and w[0][1] not in (0,1)
    table = cross_table(C,B,'raw')[1]
    real_K = known_point(C,B,table,rows[0],0)
    Y0 = C.mul(pow(secret,-2,Q),P)
    actual_query = pad_label(cfg,m1,m2,0,1,1,point(C,real_K))
    assert list_test(C,cfg,m1,m2,B,w,0,Y0,[actual_query])
    C.reset()


def main():
    C = Group()
    try:
        for compact in (False,True):
            nonunique(C,compact)
            stats = Counter()
            for n,m in ((1,1),(2,3),(4,5),(8,16)):
                for rep in range(3):
                    for slot,mode in enumerate(('S','binary','mixed','zero')):
                        seed = 100000*int(compact)+1000*n+10*rep+slot
                        trial(C,Params(n,m,number(seed),compact),seed,mode,stats)
            assert stats['diverted'] and stats['WI'] == 12
            print('compact' if compact else 'point', dict(stats))
            print('128 OTs: M1=361, M2=%d, M3=4096, total=%d bytes' %
                  (849-int(compact),5306-int(compact)))
        print('two trapdoor fixtures: nonlinear responses, different valid openings, list match OK')
    finally:
        C.close()


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('Run with assertions enabled.')
    main()
