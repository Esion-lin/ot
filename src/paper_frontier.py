"""Finite parameter search for the seeded P-256 format and a larger paired run.
A candidate is admitted by integer inequalities, never by its observed timing.
See the manuscript and README for the precise finite grid and tie rule.
"""
import argparse
from collections import defaultdict
from fractions import Fraction as F
from functools import lru_cache
from math import log2, ceil, isclose
from pathlib import Path
from random import Random
from chained_ot import Config, Group
from paper_audit import minimum, rows
from paper_baselines import csw, inputs, digest
from paper_compare import summarize, pairs
from paper_experiments import trial, write_csv
from verify_ote import shape

U = 1 << 40
D = 1024
E = F(2718282, 1000000)
LE = ceil(D*log2(float(E)))
assert (1 << LE) > E**D
SIZES = (512, 1024, 2048, 4096)
SEED = 17761400


@lru_cache(None)
def zz(i):
    z = 1+F(2)**i
    L = int(D*log2(float(z)))
    assert (1 << L) <= z**D < (1 << (L+1))
    return L, z


@lru_cache(None)
def sender(g):
    return minimum(1, F(1, 2**32), 2**32, g)


@lru_cache(None)
def receiver(m, k, g):
    def value(i):
        L, z = zz(i)
        x = (z-1)*U/(1 << k)
        assert x.denominator == 1
        return (m+((40*m+160)*D+int(x)*LE+L-1)//L, i)
    r, i = min(value(i) for i in range(-5, 7))
    assert m < r <= U and r >= 256
    try:
        t, bits = minimum(m, F(r, U), 2**32, g)
    except ValueError:
        return None
    return t, r, i, bits


@lru_cache(None)
def width(n, m, k):
    M = m*((1 << k)-1)
    b = M.bit_length()
    while ((1 << b)-M)**n*25 < (9 << (n*b)):
        b += 1
    return b


@lru_cache(None)
def pick(N, g):
    ts, es = sender(g)
    def lower(n):
        # m>=1 and r/U >= 2^-32 imply t_R>=t_S. Also b>=24.
        return 33*(1+n+(N+n-1)//n)+36*ts+ts*(37+3*n)
    best = None
    for n in sorted(range(1, N+1), key=lower):
        m = (N+n-1)//n
        if best and lower(n) > best[0]:
            break
        for k in range(24, 33):
            row = receiver(m, k, g)
            if row is None:
                continue
            t, r, i, bits = row
            b = width(n, m, k)
            cost = 33*(1+n+m)+36*ts+t*(37+(b*n+7)//8)
            cand = (cost, n*m-N, n, m, t, -k, b, r, i, bits)
            if best is None or best > cand:
                best = cand
    cost, padding, n, m, tr, negk, b, r, i, er = best
    k = -negk
    cfg = Config(n=n, m=m, k=32, ts=ts, tr=tr, b=b, seed_bits=40,
                 coeff_bits=k, retries=224, positions=N if padding else 0)
    L, z = zz(i)
    score = ((r-m)*L - 40*m*D - int((z-1)*U/(1 << k))*LE)
    ok = (1-F(cfg.margin, 1 << b))**n
    assert score >= 160*D and ok >= F(9,25) and tr*F(16,25)**224 <= F(1,2**128)
    assert b < 255 and ts <= tr <= 255
    return cfg, dict(goal=g, tS=ts, tR=tr, J=224, b=b, kR=k, r=r, z_power=i,
                     ESbits=es, ERbits=er, tablebits_floor=score//D,
                     padding=padding, accept=round(float(ok), 9), predicted=cost)


def grid():
    for N in (*range(1, 513), 1024, 2048, 4096, 8192):
        for g in (40, 128):
            cfg, par = pick(N, g)
            fresh = shape(N, 3)[2]
            yield dict(N=N, n=cfg.n, m=cfg.m, **par, co33=33*(1+N), power33=33*fresh,
                       power32=32*fresh, power_reuse33=33*shape(N, 2)[2])


def plan(N):
    n, m, _ = shape(N, 3)
    return dict(li=(Config(n=n, m=m, k=32, b=48, seed_bits=56, positions=N if n*m>N else 0), {}),
                csw=None, tuned40=pick(N, 40), tuned128=pick(N, 128))


def schedule(count, sizes):
    for N in sizes:
        configs = plan(N)
        order = list(configs)
        rng = Random(SEED+N)
        for rep in range(-2, count):
            rng.shuffle(order)
            for slot, name in enumerate(order):
                yield N, rep, slot, name, configs[name], SEED+1000*N+rep


def run(root, reps, sizes):
    import platform, ctypes
    C = Group()
    data = []
    try:
        v = C.lib.OpenSSL_version
        v.argtypes, v.restype = [ctypes.c_int], ctypes.c_char_p
        meta = dict(os=platform.system(), release=platform.mac_ver()[0] or platform.release(),
                    arch=platform.machine(), python=platform.python_version(), openssl=v(0).decode(),
                    reps=reps, warmups=2, max_N=max(sizes))
        print(meta, flush=True)
        write_csv(root/'host.csv', [meta])
        for N, rep, slot, name, conf, seed in schedule(reps, sizes):
            row = (csw(C, N, rep, seed) if name == 'csw' else
                   trial(C, N, 'li' if name == 'li' else 'short', rep, seed, conf, trace=True))
            if slot == 0:
                expected = row['out_hash']
            assert row['out_hash'] == expected
            row.update(mode=name, slot=slot, third=row['total']-row['first']-row['second'])
            if rep >= 0:
                data.append(row)
            if slot == 3 and rep == reps-1:
                print('Measured', N, 'batches to date', len(data), flush=True)
        write_csv(root/'trials.csv', data)
    finally:
        C.close()


def validate(root):
    meta, = rows(root/'host.csv')
    data = iter(rows(root/'trials.csv'))
    sizes = tuple(n for n in SIZES if n <= int(meta['max_N']))
    assert sizes in (SIZES, SIZES[:1]) and int(meta['warmups']) == 2
    result = defaultdict(list)
    wires = set()
    for N, rep, slot, name, conf, seed in schedule(int(meta['reps']), sizes):
        if rep < 0:
            continue
        row = next(data)
        assert row['mode'] == name
        assert [int(row[k]) for k in ('N','rep','slot','seed_input')] == [N, rep, slot, seed]
        if slot == 0:
            _, x, msg = inputs(N, seed)
            out = digest([p[b] for p, b in zip(msg, x, strict=True)])
        assert row['out_hash'] == out
        assert len(bytes.fromhex(row['wire_hash'])) == 32 and row['wire_hash'] not in wires
        wires.add(row['wire_hash'])
        if name == 'csw':
            a, b, c = 4240, 4177+16*N, 16+32*N
        else:
            cfg, par = conf
            n, m = cfg.n, cfg.m
            assert [int(row[k]) for k in ('n','m')] == [n, m]
            a, b, c = 99*n, 33*m, 32*N
            if par:
                assert all(str(v) == row[k] for k, v in par.items())
                assert cfg.tr <= int(row['attempts']) <= 224*cfg.tr
                a = 33*(n+1)+36*cfg.ts
                b += (37+(n*cfg.b+7)//8)*cfg.tr
                assert a+b == par['predicted']
        assert [int(row[k]) for k in ('first','second','third','setup','total')] == [
                a, b, c, a+b+c-32*N, a+b+c]
        assert isclose(float(row['elapsed_ms']), sum(float(row[k]) for k in
                       ('S1_ms','R2_ms','S3_ms','Rout_ms')))
        result[N, name].append(row)
    assert next(data, None) is None
    print(len(wires), 'verified batches,', sum(n*len(g) for (n, _), g in result.items()), 'outputs')
    return result


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('folder', type=Path)
    ap.add_argument('--reps', type=int, default=32)
    ap.add_argument('--quick', action='store_true')
    ap.add_argument('--audit', action='store_true')
    args = ap.parse_args()
    root = args.folder
    if not args.audit:
        assert args.reps >= 2
        root.mkdir(parents=True, exist_ok=False)
        run(root, args.reps, SIZES[:1] if args.quick else SIZES)
    groups = validate(root)
    def comparisons():
        for N in sorted({n for n, key in groups}):
            for mode in ('tuned40','tuned128'):
                for ref in ('li','csw'):
                    pair = {(N,mode):groups[N,mode], (N,ref):groups[N,ref]}
                    yield from pairs(pair, references=(ref,))
    for path, data in [('summary.csv',summarize(groups)), ('paired.csv',comparisons()), ('grid.csv',grid())]:
        if args.audit:
            assert rows(root/path) == [{k:str(v) for k,v in r.items()} for r in data], path
        else:
            write_csv(root/path, list(data))


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('Enable assertions.')
    main()
