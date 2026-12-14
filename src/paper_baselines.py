"""Offline honest executions of CO and the CSW construction (ePrint 2020/110,
Figs. 5 and 8). Public deterministic coins; timing comparisons only.
The code implements no transport or malicious test environment.
"""
from hashlib import sha256, shake_256
from random import Random
from time import perf_counter_ns
from chained_ot import Q, point, points, enc_points
from paper_experiments import frame, pad


def inputs(N, seed):
    rng = Random(seed)
    choices = [rng.getrandbits(1) for _ in range(N)]
    messages = [(rng.getrandbits(128), rng.getrandbits(128)) for _ in range(N)]
    return rng, choices, messages


def digest(values):
    return sha256(b''.join(x.to_bytes(16, 'big') for x in values)).hexdigest()


def record(C, N, mode, rep, seed, flights, stamps, chosen, messages, output):
    assert len(output) == N
    assert all(x == pair[b] for x, pair, b in zip(output, messages, chosen, strict=True))
    a, b, c = map(len, flights)
    times = [(j-i)*1e-6 for i, j in zip(stamps, stamps[1:])]
    assert c >= 32*N
    row = dict(N=N, mode=mode, rep=rep, seed_input=seed, n='', m='', first=a, second=b,
               setup=a+b+c-32*N, total=a+b+c, attempts=0,
               S1_ms=times[0], R2_ms=times[1], S3_ms=times[2], Rout_ms=times[3],
               elapsed_ms=(stamps[-1]-stamps[0])*1e-6,
               wire_hash=sha256(b''.join(flights)).hexdigest(), out_hash=digest(output))
    C.reset()
    return row


def co(C, N, rep, seed):
    """Sender reuse, branch and index bound to pads. No ideal proofs charged."""
    rng, x, messages = inputs(N, seed)
    a = rng.randrange(1, Q)
    v = [rng.randrange(Q) for _ in x]
    ctx = frame(b'CO-control', seed.to_bytes(16, 'big'))
    t0 = perf_counter_ns()
    m1 = point(C, C.mul(a))
    shift = C.mul(-a*a)
    t1 = perf_counter_ns()
    A, = points(C, m1, False)
    m2 = enc_points(C, [C.add(C.mul(k), A) if b else C.mul(k)
                        for k, b in zip(v, x, strict=True)])
    t2 = perf_counter_ns()
    h = sha256(frame(b'pad', ctx, m1, m2))
    data = bytearray()
    for i, B in enumerate(points(C, m2, True)):
        z = C.mul(a, B)
        for b, P in enumerate((z, C.add(z, shift))):
            data.extend((messages[i][b] ^ pad(h, i, b, point(C, P))).to_bytes(16, 'big'))
    m3 = bytes(data)
    t3 = perf_counter_ns()
    h = sha256(frame(b'pad', ctx, m1, m2))
    out = []
    for i, b in enumerate(x):
        j = 16*(2*i+b)
        out.append(int.from_bytes(m3[j:j+16], 'big') ^ pad(h, i, b, point(C, C.mul(v[i], A))))
    t4 = perf_counter_ns()
    return record(C, N, 'co', rep, seed, (m1, m2, m3), (t0, t1, t2, t3, t4), x, messages, out)


MASK = (1 << 128)-1
# Each input bit occupies one byte before integer multiplication. Each
# convolution coefficient is <=128, so extracting byte parities gives CLMUL.
SPREAD = [sum(((i >> j) & 1) << (8*j) for j in range(8)) for i in range(256)]
GATHER = [(7*s, sum(((1 << (2*s))-1) << k for k in range(0, 2048, 16*s)))
          for s in (1, 2, 4, 8, 16, 32, 64, 128)]
ODD = int.from_bytes(b'\1'*256, 'little')


def spread(x):
    return sum(SPREAD[v] << (64*i) for i, v in enumerate(x.to_bytes(16, 'little')))


def gf(a, b):
    w = (spread(a)*spread(b)) & ODD
    for d, mask in GATHER:
        w = (w | (w >> d)) & mask
    for _ in range(2):
        hi = w >> 128
        w = (w & MASK) ^ hi ^ (hi << 1) ^ (hi << 2) ^ (hi << 7)
    return w


def rows128(cols, length):
    # Little-endian bit matrix, one bit per byte per lane in groups of 8.
    assert len(cols) == 128 and length % 8 == 0
    slices = [c.to_bytes(length//8, 'little') for c in cols]
    def group(start):
        return b''.join(sum(SPREAD[slices[start+k][i]] << k for k in range(8)).to_bytes(8, 'little')
                        for i in range(length//8))
    return [int.from_bytes(row, 'little') for row in zip(*(group(i) for i in range(0, 128, 8)))]


def selftest():
    rng = Random(8888)
    for a, b in [(1 << 127, 2), (MASK, MASK), (0, MASK)] + [
            (rng.getrandbits(128), rng.getrandbits(128)) for _ in range(250)]:
        z = 0
        for j in range(127, -1, -1):
            z = ((z << 1) & MASK) ^ (0x87 if z >> 127 else 0) ^ (a if b >> j & 1 else 0)
        assert gf(a, b) == z
    for size in [144, 256, 640]:
        cols = [rng.getrandbits(size) for _ in range(128)]
        assert rows128(cols, size) == [sum((c >> i & 1) << j for j, c in enumerate(cols))
                                      for i in range(size)]


def hash_point(C, key):
    # Synthetic RO to a point via rejection of invalid compressed encodings.
    # No discrete log is assigned to the output by the harness.
    for j in range(512):
        raw = shake_256(b'CSW-H1'+key+j.to_bytes(2, 'big')).digest(33)
        candidate = bytes([2+(raw[0] & 1)])+raw[1:]
        try:
            p = C.dec(candidate)
        except AssertionError:
            continue
        if point(C, p) == candidate:
            return p
    raise ArithmeticError('hash to point')


def le(x):
    return x.to_bytes(16, 'little')


def word(b):
    return int.from_bytes(b, 'little')


def csw(C, N, rep, seed, *, application=None):
    """Fresh 128 seed OTs, extension matrix, field check and two real payloads.
    The extension sender is the seed receiver. Each call serializes all flights.
    """
    assert N % 8 == 0
    rng, x, msgs = inputs(N, seed)
    if application is not None:
        bits,plain=application
        assert len(plain)==32*N and len(bits)==N and max(bits)<=1
        x=list(bits)
        msgs=[(word(plain[i:i+16]),word(plain[i+16:i+32])) for i in range(0,len(plain),32)]
    sid = le(seed)
    s, tau, nonce = rng.getrandbits(128), rng.getrandbits(128), le(rng.getrandbits(128))
    alpha = [rng.randrange(Q) for _ in range(128)]
    r = rng.randrange(1, Q)
    L = N+128
    def H(tag, data):
        return sha256(tag+sid+data).digest()[:16]
    def K(i, p):
        return H(b'K', bytes([i])+point(C, p))
    def G(k):
        return word(shake_256(b'G'+H(b'X', k)).digest(L//8))
    def crf(j, key):
        return word(H(b'P', j.to_bytes(4, 'little')+le(key)))
    def check(D, rows, choices=None):
        chi = shake_256(b'D'+sid+D).digest(16*L)
        u = v = 0
        for j, row in enumerate(rows):
            c = word(chi[16*j:16*j+16])
            u ^= gf(c, row)
            if choices is not None and choices >> j & 1:
                v ^= c
        return u, v
    t0 = perf_counter_ns()
    T = hash_point(C, sid+nonce)
    m1 = nonce+enc_points(C, [C.add(C.mul(a), T) if s >> i & 1 else C.mul(a)
                              for i, a in enumerate(alpha)])
    t1 = perf_counter_ns()
    shift = C.mul(-r, hash_point(C, sid+m1[:16]))
    Z = point(C, C.mul(r))
    challenge, ans_input, M, diff = bytearray(), bytearray(), [], []
    choices = (tau << N) | sum(b << j for j, b in enumerate(x))
    for i, B in enumerate(points(C, m1[16:], True)):
        W = C.mul(r, B)
        k0, k1 = K(i, W), K(i, C.add(W, shift))
        f0, f1 = H(b'F', k0), H(b'F', k1)
        challenge.extend(le(word(f0) ^ word(f1)))
        ans_input.extend(f0)
        M.append(G(k0))
        diff.append(M[-1] ^ G(k1) ^ choices)
    ans = H(b'A', ans_input)
    D = b''.join(c.to_bytes(L//8, 'little') for c in diff)
    Mrows = rows128(M, L)
    u, v = check(D, Mrows, choices)
    m2 = Z+bytes(challenge)+H(b'F', ans)+D+le(u)+le(v)
    t2 = perf_counter_ns()
    Z2, = points(C, m2[:33], False)
    chall, gamma, D2 = m2[33:2081], m2[2081:2097], m2[2097:-32]
    Qcols, responses = [], bytearray()
    for i, a in enumerate(alpha):
        b = s >> i & 1
        k = K(i, C.mul(a, Z2))
        responses.extend(le(word(H(b'F', k)) ^ (word(chall[16*i:16*i+16]) if b else 0)))
        Qcols.append(G(k) ^ (word(D2[i*(L//8):(i+1)*(L//8)]) if b else 0))
    reply = H(b'A', responses)
    if H(b'F', reply) != gamma:
        raise ValueError('seed digest')
    Qrows = rows128(Qcols, L)
    if check(D2, Qrows)[0] != word(m2[-32:-16]) ^ gf(s, word(m2[-16:])):
        raise ValueError('field check')
    m3 = reply+b''.join(le(msgs[j][b] ^ crf(j, Qrows[j] ^ (s if b else 0)))
                        for j in range(N) for b in (0, 1))
    t3 = perf_counter_ns()
    if m3[:16] != ans:
        raise ValueError('seed answer')
    out = [word(m3[16+32*j+16*b:32+32*j+16*b]) ^ crf(j, Mrows[j]) for j, b in enumerate(x)]
    t4 = perf_counter_ns()
    assert Qrows == [row ^ (s if choices >> i & 1 else 0) for i, row in enumerate(Mrows)]
    result=record(C, N, 'csw', rep, seed, (m1, m2, m3), (t0, t1, t2, t3, t4), x, msgs, out)
    if application is not None:
        result['out_hash']=sha256(b''.join(le(value) for value in out)).hexdigest()
    return result
