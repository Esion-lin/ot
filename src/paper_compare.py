"""Fresh-batch comparisons. See README for conventions and source locations."""
import argparse
from collections import defaultdict
import ctypes
from math import isclose
from pathlib import Path
import platform
from random import Random
from statistics import median, quantiles

from chained_ot import Config, Group
from paper_audit import rows
from paper_baselines import co, csw, inputs, digest, selftest
from paper_experiments import trial, write_csv
from paper_layouts import spec, price
from verify_ote import shape

SIZES = (16, 32, 64, 128, 256, 512)
SEED = 91740000


def best(N, g):
    return min((price(n, (N+n-1)//n, g), (-N) % n, n, (N+n-1)//n) for n in range(1, N+1))


def plans(N):
    plans = {'co': None, 'csw': None}
    for name, a in [('li', 3), ('core', 1)]:
        n, m, _ = shape(N, a)
        plans[name] = (Config(n=n, m=m, k=32, b=48, seed_bits=56, positions=N if n*m>N else 0), {})
    for g in (40, 128):
        plans['short'+str(g)] = spec(N, best(N, g)[2], g, 'best')
        if N == 128:
            plans['packed'+str(g)] = spec(N, 8, g, 'packed')
    return plans


def schedule(N, configs, count):
    order = list(configs)
    rnd = Random(SEED+N)
    for rep in range(-2, count):
        rnd.shuffle(order)
        for slot, name in enumerate(order):
            yield rep, slot, name, SEED+1000*N+rep


def run(root, reps):
    C = Group()
    try:
        version = C.lib.OpenSSL_version
        version.argtypes, version.restype = [ctypes.c_int], ctypes.c_char_p
        meta = dict(os=platform.system(), release=platform.mac_ver()[0] or platform.release(),
                    arch=platform.machine(), python=platform.python_version(), openssl=version(0).decode(),
                    reps=reps, warmups=2, counter='perf_counter_ns')
        print(meta, flush=True)
        write_csv(root/'host.csv', [meta])
        data = []
        for N in SIZES:
            configs = plans(N)
            for rep, slot, name, seed in schedule(N, configs, reps):
                if name in ('co', 'csw'):
                    row = (co if name == 'co' else csw)(C, N, rep, seed)
                else:
                    row = trial(C, N, name if name in ('li', 'core') else 'short',
                                rep, seed, configs[name], trace=True)
                if slot == 0:
                    expected = row['out_hash']
                assert row['out_hash'] == expected
                row.update(mode=name, slot=slot, third=row['total']-row['first']-row['second'])
                if rep >= 0:
                    data.append(row)
            print('Measured through N =', N, 'batches =', len(data), flush=True)
        write_csv(root/'trials.csv', data)
    finally:
        C.close()


def validate(root):
    meta, = rows(root/'host.csv')
    reps = int(meta['reps'])
    assert int(meta['warmups']) == 2 and reps >= 2
    data = iter(rows(root/'trials.csv'))
    groups = defaultdict(list)
    wires = set()
    for N in SIZES:
        configs = plans(N)
        for rep, slot, name, seed in schedule(N, configs, reps):
            if rep < 0:
                continue
            r = next(data)
            assert r['mode'] == name
            assert [int(r[k]) for k in ('N', 'rep', 'slot', 'seed_input')] == [N, rep, slot, seed]
            if slot == 0:
                _, x, msgs = inputs(N, seed)
                expected = digest([msg[b] for msg, b in zip(msgs, x, strict=True)])
            assert expected == r['out_hash']
            assert len(bytes.fromhex(r['wire_hash'])) == 32 and r['wire_hash'] not in wires
            wires.add(r['wire_hash'])
            a, b, c = 33, 33*N, 32*N
            if name == 'csw':
                a, b, c = 16+128*33, 33+16*128+16+16*(N+128)+32, 32*N+16
            elif name != 'co':
                cfg, par = configs[name]
                n, m = cfg.n, cfg.m
                assert [int(r[k]) for k in ('n', 'm')] == [n, m]
                a, b = 33*(3*n if name == 'li' else n+1), 33*m
                if par:
                    assert all(r[k] == str(v) for k, v in par.items())
                    assert cfg.tr <= int(r['attempts']) <= cfg.tr*cfg.retries
                    a += 36*cfg.ts
                    b += cfg.tr*(37+(n*cfg.b+7)//8)
                else:
                    assert a+b == 33*min((3*i if name == 'li' else i+1) + (N+i-1)//i
                                         for i in range(1, N+1))
            assert [int(r[k]) for k in ('first','second','third','setup','total')] == [
                    a, b, c, a+b+c-32*N, a+b+c]
            phases = [float(r[k]) for k in ('S1_ms', 'R2_ms', 'S3_ms', 'Rout_ms')]
            assert min(phases) > 0 and isclose(sum(phases), float(r['elapsed_ms']))
            groups[N, name].append(r)
    assert next(data, None) is None
    print(len(wires), 'verified batches,', sum(n*len(g) for (n, _), g in groups.items()), 'outputs')
    return groups


def summarize(groups):
    for (N, name), g in sorted(groups.items()):
        series = [float(r['elapsed_ms']) for r in g]
        q1, mid, q3 = quantiles(series, method='inclusive')
        yield dict(N=N, mode=name, reps=len(g), **{k:g[0][k] for k in ('n','m','setup','total')},
                   ms=round(mid, 6), q1=round(q1, 6), q3=round(q3, 6))


def pairs(groups, references=None):
    rng = Random(43107)
    for (N, name), g in sorted(groups.items()):
        if name in ('co','csw','li'):
            continue
        for ref in references or (('li',) if name == 'core' else ('co','csw','li')):
            base = groups[N, ref]
            d = [float(a['elapsed_ms'])-float(b['elapsed_ms']) for a, b in zip(g, base, strict=True)]
            qs = quantiles([median(rng.choices(d,k=len(d))) for _ in range(10000)],
                           n=1000,method='inclusive')
            saved = int(base[0]['total']) - int(g[0]['total'])
            cut = 0.008*saved/median(d) if median(d) > 0 and saved > 0 else ''
            yield dict(N=N, mode=name, ref=ref, saved_B=saved,
                       saved_setup_pct=round(100*saved/int(base[0]['setup']), 5),
                       saved_total_pct=round(100*saved/int(base[0]['total']), 5),
                       delta_ms=round(median(d), 6), lo=round(qs[24], 6), hi=round(qs[974], 6),
                       equal_Mbps=round(cut, 6) if cut != '' else '')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('folder', type=Path)
    ap.add_argument('--reps', type=int, default=32)
    ap.add_argument('--audit', action='store_true')
    args = ap.parse_args()
    selftest()
    root = args.folder
    if not args.audit:
        assert args.reps >= 2
        root.mkdir(parents=True, exist_ok=False)
        run(root, args.reps)
    groups = validate(root)
    for path, data in [('summary.csv', summarize(groups)), ('paired.csv', pairs(groups))]:
        if args.audit:
            assert rows(root/path) == [{k:str(v) for k, v in r.items()} for r in data], path
        else:
            write_csv(root/path, list(data))


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('Enable assertions.')
    main()
