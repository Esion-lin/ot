"""Comparisons with published random OT costs. No wall times are imported.
The accounting follows Li et al., ePrint 2026/1541, version 2026-10-12,
Sec. 5, Table 1(a), pp. 22-23. Units in the CSV are bytes. Blanks mark
uninstantiated parameters. We use our actual 33-byte encoding for Core.
"""
from pathlib import Path
import argparse
from decimal import Decimal, ROUND_HALF_UP
from paper_audit import rows
from paper_experiments import write_csv
from verify_ote import shape


def references():
    for j in (7, 9, 11, 13, 15, 17, 19):
        N = 1 << j
        raw = dict(N=N, mrr_eke=32*(N+2), soft4=7232+4*N if j>=9 else '',
                   soft8=7744+2*N if j>=9 else '', pcg=7232+20*64*(j-4) if j>=13 else '',
                   power32=32*shape(N,3)[2], core33=33*(1+shape(N,1)[2]))
        def kib(k):
            if not raw[k]:
                return '-'
            return str((Decimal(raw[k])/1024).quantize(Decimal('.01'),rounding=ROUND_HALF_UP))
        # Published anchors under the original convention. No fabricated zeros.
        ref = {7: ('4.06','-','-','-','1.25'), 9: ('16.06','9.06','8.56','-','2.47'),
               11: ('64.06','15.06','11.56','-','4.91'), 13: ('256.06','39.06','23.56','18.31','9.81'),
               15: ('1024.06','135.06','71.56','20.81','19.63'),
               17: ('4096.06','519.06','263.56','23.31','39.22'),
               19: ('16384.06','2055.06','1031.56','25.81','78.41')}
        assert tuple(kib(k) for k in ('mrr_eke','soft4','soft8','pcg','power32')) == ref[j]
        yield raw


def checks(root):
    grid = rows(root/'frontier/grid.csv')
    for g, threshold, wins in [(40,23,126),(128,66,0)]:
        a = [r for r in grid if int(r['goal'])==g and int(r['N'])<=512]
        assert [int(r['N']) for r in a] == list(range(1,513))
        def better(ref):
            return [int(r['N']) for r in a if int(r['predicted']) < int(r[ref])]
        assert better('co33') == list(range(threshold,513))
        assert len(better('power33')) == wins
        if g == 40:
            assert min(better('power33')) == 364
            assert max(set(range(1,513))-set(better('power33'))) == 408
        assert not better('power32') and not better('power_reuse33')
    for r in rows(root/'comparison/summary.csv'):
        if r['N']=='128' and r['mode'].startswith('packed'):
            p, = [x for x in grid if x['N']=='128' and x['goal']==r['mode'][6:]]
            assert r['setup']==p['predicted']
    for r in rows(root/'frontier/summary.csv'):
        p, = [x for x in grid if x['N']==r['N'] and x['goal']==('128' if r['mode']=='tuned128' else '40')]
        if r['mode']=='li':
            assert r['setup']==p['power33']
        elif r['mode'].startswith('tuned'):
            assert r['setup']==p['predicted']


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('Enable assertions.')
    cli = argparse.ArgumentParser()
    cli.add_argument('root', type=Path)
    cli.add_argument('--audit',action='store_true')
    opt = cli.parse_args()
    path = opt.root/'comparison/literature.csv'
    checks(opt.root)
    if opt.audit:
        assert rows(path) == [{k:str(v) for k,v in r.items()} for r in references()]
    else:
        write_csv(path, list(references()))
    print('Literature formulas and crossover counts verified.')
