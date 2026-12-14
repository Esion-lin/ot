"""Export the paper's plotting data. All graphics and typography live in LaTeX."""
import argparse
from math import log2
from pathlib import Path
from statistics import quantiles

from paper_audit import rows

HERE = Path(__file__).resolve().parent.parent
SIZES = (128, 512, 1024, 2048, 4096)
TARGETS = (40, 128)


def one(records, **keys):
    match, = [r for r in records if all(r[k] == str(v) for k, v in keys.items())]
    return match


def interval(x, mid, lo, hi):
    """PGFPlots takes distances from the estimate for asymmetric errors."""
    assert lo <= mid <= hi, (x, mid, lo, hi)
    return x, mid, mid - lo, hi - mid


def point(x, row, fields, transform=float):
    return interval(x, *(transform(row[f]) for f in fields.split()))


def export(root):
    output = {}

    def table(name, data, header='x y minus plus'):
        def fmt(v):
            return f'{v:.10g}' if isinstance(v, float) else str(v)
        lines = [' '.join(map(fmt, row)) for row in data]
        assert lines and all(len(line.split()) == len(header.split()) for line in lines)
        output[name + '.dat'] = '\n'.join([header] + lines)

    def cells(name, macro, data):
        output[name + '.tex'] = '\n'.join(
            '\\' + macro + ''.join('{' + str(v) + '}' for v in row) for row in data)

    emp = rows(root / 'emp/summary.csv')
    paired = rows(root / 'emp/paired.csv')
    sweep = rows(root / 'emp_links/summary.csv')
    for name, profile, modes in (
        ('linkcost', 'WAN', ('emp-csw', '40-one', '128-one', '40', '128')),
        ('fresh', 'LAN', ('emp-co', 'emp-csw', 'emp-iknp', 'emp-ss4', 'emp-ss8', '40-one','128-one')),
    ):
        values = [one(emp, N=128, profile=profile, mode=m) for m in modes]
        cells(name, 'OTrow', [(r['mode'], r['total'], f"{float(r['ms']):.2f}") for r in values])

    rates = (5, 10, 25, 50, 80, 100, 1000)
    for mode, key in [('40','packed40'),('128','packed128'),('emp-csw','csw')]:
        table('linktime-' + key, [
            point(i, one(sweep, job='ot', down=v, up=v, rtt=2, mode=mode), 'ms q1 q3')
            for i, v in enumerate(rates)])
    for goal in TARGETS:
        grid = []
        for i, n in enumerate(SIZES):
            for j, profile in enumerate(('LAN','WAN')):
                for k, ctrl in enumerate(('emp-iknp','emp-ss4','emp-ss8')):
                    r = one(paired, N=n, mode=goal, profile=profile, control=ctrl)
                    side = 'ours' if float(r['low95']) > 0 else (
                        'emp' if float(r['high95']) < 0 else 'tie')
                    grid.append((i, 3*j+k, side, f"{float(r['saved_ms']):+.2f}"))
        cells('gains' + str(goal), 'OTcell', grid)
        for profile in ('LAN', 'WAN'):
            group = [one(paired, N=n, profile=profile, mode=goal, control='emp-ss8') for n in SIZES]
            table(f'{profile.lower()}-{goal}', [
                point(4-i, r, 'saved_ms low95 high95') for i, r in enumerate(group)],
                'row ms minus plus')

    for mode in ('40','128','emp-ss8'):
        table('serial-' + mode, [
            point(i, one(emp, N=n, profile='WAN', mode=mode), 'ms q1 q3')
            for i, n in enumerate(SIZES)])
    literature = rows(root / 'comparison/literature.csv')
    for field in ('mrr_eke', 'soft8', 'power32', 'pcg', 'core33'):
        table('literature-' + field, [
            (log2(int(r['N'])), log2(int(r[field])/1024)) for r in literature if r[field]],
            'logN logKiB')
    grid = rows(root / 'frontier/grid.csv')
    gap = []
    for n in range(256, 513):
        r = one(grid, goal=40, N=n)
        gap.append((n, *(int(r[k])-int(r['predicted']) for k in ('power33', 'power32'))))
    table('gap', gap, 'N B33 B32')

    serial_cost = rows(root / 'submission/summary.csv')
    table('scaling', [(i, *(int(one(serial_cost, N=n, mode=m)['setup'])/n
                            for m in ('li', 'core', 'wide')))
                      for i, n in enumerate((32, 128, 512, 2048))], 'x power core wide')
    budget = rows(root / 'submission/sensitivity.csv')
    cells('budget', 'OTbudgetcell', [
        (i, j, one(budget, log2_budget=b, goal=g)['overhead'])
        for i, b in enumerate((28, 32, 36, 40)) for j, g in enumerate((40, 64, 80, 128))])

    grid = rows(root / 'extended/grid.csv')
    layouts = rows(root / 'extended/layout_summary.csv')
    for goal in TARGETS:
        data = sorted((r for r in grid if int(r['goal']) == goal), key=lambda r: int(r['N']))
        assert [int(r['N']) for r in data] == list(range(1, 513))
        savings = [100*(1-int(r['best_B'])/int(r['square_B'])) for r in data]
        bins = []
        for i in range(0, 512, 32):
            lo, mid, hi = quantiles(savings[i:i+32], method='inclusive')
            bins.append(interval(i+16.5, mid, lo, hi))
        table(f'layout-{goal}', bins)
        table(f'packed-{goal}', [
            point(1-i, one(layouts, N=128, goal=goal, design=d), 'delta lo hi')
            for i, d in enumerate(('widebox', 'packed'))], 'row ms minus plus')
    windows = rows(root / 'extended/window_summary.csv')
    for width in (2, 4, 6):
        values = []
        for i, n in enumerate((128, 512, 2048, 8192)):
            base = float(one(windows, N=n, width=0)['all'])
            values.append(point(i, one(windows, N=n, width=width),
                                'all_delta all_hi all_lo', lambda s: -100*float(s)/base))
        table(f'windows-{width}', values)
    visibility = rows(root / 'extended/visibility_summary.csv')
    for policy in ('last', 'spread', 'every'):
        data = sorted((r for r in visibility if r['policy'] == policy and int(r['cap']) >= 16),
                      key=lambda r: int(r['cap']))
        assert len(data) == 10 and all(int(r['starts']) == 48 for r in data)
        table('visibility-' + policy, [(r['cap'], r['prefix_ok'], r['final_ok']) for r in data],
              'cap prefix final')

    runtime = rows(root / 'runtime/summary.csv')
    for n, mode in ((128, 'packed40'), (128, 'packed128'), (4096, 'tuned40')):
        table('speedups-' + mode, [
            point(t, one(runtime, N=n, mode=mode, threads=t), 'speedup low95 high95')
            for t in (1, 4, 8, 12)])
    for t,suffix in [(1,'-one'),(12,'')]:
        labels=[('LAN','40'),('LAN','128'),('WAN','40'),('WAN','128')]
        table(f'gap_native-{t}', [
            point(i, one(paired, profile=p, N=128, mode=g+suffix, control='emp-csw'),
                  'saved_ms low95 high95') for i,(p,g) in enumerate(labels)])
    from paper_series import SIZES as sweep
    series=rows(root/'series/summary.csv')
    def logged(n,t,x):
        return (log2(x),*(log2(float(one(series,N=n,profile='WAN',calls=t,mode=k)['ms']))
                          for k in ('40','emp-ss8','ferret','silent')))
    table('single', [logged(n,1,n) for n in sweep], 'x ours ss8 ferret silent')
    table('reuse', [logged(128,t,t) for t in range(1,66)], 'x ours ss8 ferret silent')
    return {k: (v + '\n').encode('ascii') for k, v in output.items()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, default=HERE / 'results/unified')
    parser.add_argument('--out', type=Path, default=HERE / 'output/pdf')
    parser.add_argument('--audit', action='store_true')
    args = parser.parse_args()
    files = export(args.source)
    target = args.out / 'figures/data'
    if not args.audit:
        target.mkdir(parents=True, exist_ok=True)
    for name, content in files.items():
        path = target / name
        if args.audit:
            assert path.read_bytes().replace(b'\r\n', b'\n') == content, path
        else:
            path.write_bytes(content)
    print('Verified' if args.audit else 'Exported', len(files), 'LaTeX chart data files.')


if __name__ == '__main__':
    main()
