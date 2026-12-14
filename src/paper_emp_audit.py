"""Rebuild EMP timing summaries and verify fixtures, source versions and link data."""
from collections import defaultdict
from hashlib import sha256
from math import isclose
from pathlib import Path
from random import Random
from statistics import median, quantiles
import argparse, json, tarfile

from paper_emp import PROFILES, EMP, schedule, fixture
from paper_emp_build import HERE, TAG, SOURCES, FLAGS
from paper_network import WORKERS, BOOT, SIZES, label, rows, write_csv


def verify_sources():
    for name,(commit,digest) in SOURCES.items():
        archive=HERE/'third_party/emp'/f'{name}-{TAG}.tar.gz'
        assert sha256(archive.read_bytes()).hexdigest()==digest, name
        with tarfile.open(archive) as tar:
            assert tar.pax_headers['comment']==commit, name


def verify(root):
    verify_sources()
    host,=rows(root/'host.csv')
    count=int(host['reps'])
    archived='controls' not in host
    assert archived or host['controls']=='emp-only'
    assert count in (2,32) and int(host['warmups'])==2 and int(host['boot'])==BOOT
    assert host['transport']=='TCP/veth/netem' and int(host['mtu'])==1500
    assert host['emp_tag']==TAG and host['tool_commit']==SOURCES['emp-tool'][0]
    assert host['ot_commit']==SOURCES['emp-ot'][0] and host['flags']==' '.join(FLAGS)
    assert host['clock']=='perf_counter_ns'
    qdiscs=json.loads((root/'qdisc.json').read_text(encoding='utf8'))
    for p,item,c in zip(PROFILES,qdiscs,rows(root/'calibration.csv'),strict=True):
        assert label(p)==c['profile'] and tuple(item['profile'])==p
        assert tuple(int(c[k]) for k in ('down','up','rtt'))==p
        ping=list(map(int,c['samples_ns'].split()))
        assert len(ping)==10 and min(ping)>=p[2]*950000
        assert round(median(ping)/1e6,5)==float(c['echo_ms'])
        for side,rate in zip(('down','up'),p):
            assert 0<float(c[side+'_Mbps'])<rate*1.25
            b,e=(item[stage][side] for stage in ('before','after'))
            assert e['bytes']>b['bytes'] and e['packets']>b['packets']
            for q in (b,e):
                assert q['root'] and q['kind']=='netem' and q['drops']==0
                assert q['options']['rate']['rate']==rate*125000
                assert isclose(q['options']['delay']['delay'],p[2]/2000)
    groups=defaultdict(list)
    for n in ((128,4096) if count==2 else SIZES):
        trials=iter(rows(root/f'trials_{n}.csv'))
        expected={}
        wire={}
        for rep,p,slot,k,seed in schedule(n,count,archived=archived):
            if rep<0: continue
            r=next(trials)
            assert (n,rep,slot,seed)==tuple(int(r[x]) for x in ('N','rep','slot','seed_input'))
            assert (r['mode'],r['profile'])==(k,label(p))
            assert int(r['workers'])==(1 if k in EMP or k.endswith('-one') else WORKERS)
            if seed not in expected: expected[seed]=sha256(fixture(n,seed)[2]).hexdigest()
            assert expected[seed]==r['out_hash']
            sent,reverse,total,runs,ns=(int(r[x]) for x in
                                        ('sent','reverse','total','direction_runs','elapsed_ns'))
            assert sent>0 and reverse>0 and sent+reverse==total and total>32*n
            assert runs==(5 if k in EMP[2:] else 3)
            assert ns>0 and ns>=p[2]*1000000
            key=k.removesuffix('-one')
            assert wire.setdefault(key,(sent,reverse))==(sent,reverse)
            if k=='csw': assert total==8433+48*n
            groups[n,label(p),k].append(r)
        assert next(trials,None) is None
    assert all(len(group)==count for group in groups.values())
    return groups


def times(group):
    return [int(r['elapsed_ns']) for r in group]


def ms(ns):
    return round(ns/1e6,7)


def summarize(groups):
    for (n,link,k),group in sorted(groups.items()):
        # Preserve the recorded order and all output checks in verify().
        # Only publish comparisons with the unmodified EMP implementations.
        if k=='csw': continue
        t=times(group)
        q1,mid,q3=quantiles(t,method='inclusive')
        yield dict(N=n,profile=link,mode=k,reps=len(t),
                   **{x:group[0][x] for x in ('workers','sent','reverse','total','direction_runs')},
                   ms=ms(mid),q1=ms(q1),q3=ms(q3))


def paired(groups):
    for (n,link,k),group in sorted(groups.items()):
        if k in EMP or k=='csw': continue
        for control in EMP[1:]:
            other=groups[n,link,control]
            assert [r['out_hash'] for r in group]==[r['out_hash'] for r in other]
            diffs=[a-b for a,b in zip(times(other),times(group),strict=True)]
            rng=Random(970109+n)
            ci=quantiles([median(rng.choices(diffs,k=len(diffs))) for _ in range(BOOT)],
                         n=1000,method='inclusive')
            yield dict(N=n,profile=link,mode=k,control=control,reps=len(diffs),
                       saved_B=int(other[0]['total'])-int(group[0]['total']),
                       saved_ms=ms(median(diffs)),low95=ms(ci[24]),high95=ms(ci[974]),
                       wins=sum(t>0 for t in diffs))


def check(root,save):
    groups=verify(root)
    for name,func in [('summary',summarize),('paired',paired)]:
        path=root/(name+'.csv')
        values=list(func(groups))
        if save: write_csv(path,values)
        assert rows(path)==[{k:str(v) for k,v in r.items()} for r in values]
    print('Verified upstream versions, links, paired estimates,',sum(map(len,groups.values())),
          'batches and',sum(n*len(g) for (n,_,_),g in groups.items()),'selections.')


if __name__=='__main__':
    if not __debug__: raise SystemExit('Enable assertions.')
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root',type=Path,nargs='?',default=HERE/'results/unified/emp')
    parser.add_argument('--audit',action='store_true')
    args=parser.parse_args()
    check(args.root,not args.audit)
