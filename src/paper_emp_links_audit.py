"""Validate fresh upstream CSW controls, both link directions and equality outputs."""
import argparse, json
from collections import defaultdict
from hashlib import sha256
from math import isclose
from pathlib import Path
from random import Random
from statistics import median,quantiles

from paper_emp_links import (N,LINKS,BOOT,fixture,SIDE,chosen,garble,evaluate,
                             circuit_input,schedule,write_csv)
from paper_emp_audit import verify_sources,ms
from paper_emp_build import HERE,SOURCES,TAG
from paper_audit import rows


def validate(root):
    verify_sources()
    host,=rows(root/'host.csv')
    count=int(host['reps'])
    assert count in (2,32) and int(host['warmups'])==2 and int(host['boot'])==BOOT
    assert (host['emp_tag'],host['tool_commit'],host['ot_commit'])==(
        TAG,SOURCES['emp-tool'][0],SOURCES['emp-ot'][0])
    assert host['mtu']=='1500' and host['clock']=='perf_counter_ns'
    stats=json.loads((root/'qdisc.json').read_text(encoding='utf8'))
    for p,item,c in zip(LINKS,stats,rows(root/'calibration.csv'),strict=True):
        assert tuple(item['profile'])==p==tuple(int(c[k]) for k in ('down','up','rtt'))
        echoes=[int(v) for v in c['samples_ns'].split()]
        assert len(echoes)==10 and min(echoes)>=p[2]*950000
        assert round(median(echoes)/1e6,5)==float(c['echo_ms'])
        for side,rate in zip(('down','up'),p):
            assert 0<float(c[side+'_Mbps'])<rate*1.25
            start,end=(item[phase][side] for phase in ('before','after'))
            assert end['bytes']>start['bytes'] and end['packets']>start['packets']
            for q in (start,end):
                assert q['root'] and q['kind']=='netem' and q['drops']==0
                assert q['options']['rate']['rate']==rate*125000
                assert isclose(q['options']['delay']['delay'],p[2]/2000)
    expected={}
    it=iter(rows(root/'trials.csv'))
    groups=defaultdict(list)
    for rep,pos,slot,job,p,k,w,seed in schedule(count):
        if rep<0: continue
        r=next(it)
        assert (job,k)==(r['job'],r['mode'])
        assert tuple(int(r[f]) for f in ('N','rep','position','slot','down','up','rtt',
                     'workers','seed_input'))==(N,rep,pos,slot,*p,w,seed)
        if (job,rep) not in expected:
            if job=='ot':
                result=fixture(N,seed)[2]
                side=b''
                bit=''
            else:
                bits,y=circuit_input(rep)
                pairs,side=garble(y,seed+9082200)
                result=chosen(bits,pairs)
                bit=str(evaluate(result,side))
                assert bit==str(int(bits==y)) and len(side)==SIDE
            expected[job,rep]=(sha256(result).hexdigest(),sha256(side).hexdigest(),bit)
        assert (r['out_hash'],r['circuit_hash'],r['bit'])==expected[job,rep]
        fwd,rev={'emp-csw':(6229,8864),'40':(4537,972),'128':(4825,1948)}[k]
        side_len=SIDE if job=='eq' else 0
        assert tuple(int(r[j]) for j in ('sent','reverse','extra','total'))==(
               fwd,rev,side_len,fwd+rev+side_len)
        g,d,t,e=(int(r[f+'_ns']) for f in ('garble','delivery','ot','eval'))
        assert t>0 and g+d+t+e==int(r['elapsed_ns'])
        assert (min(g,d,e)>0 if job=='eq' else g==d==e==0)
        groups[job,p,k,w].append(r)
    assert next(it,None) is None
    return groups


def check(root,save):
    groups=validate(root)
    summary=[]
    paired=[]
    for (job,p,k,w),group in sorted(groups.items()):
        controls=groups[job,p,'emp-csw',1]
        assert [r['rep'] for r in group]==[r['rep'] for r in controls]
        key=dict(job=job,down=p[0],up=p[1],rtt=p[2],mode=k,workers=w,reps=len(group))
        times=[int(r['elapsed_ns']) for r in group]
        q=quantiles(times,n=100,method='inclusive')
        stage={f+'_ms':ms(median(int(r[f+'_ns']) for r in group))
               for f in ('garble','delivery','ot','eval')}
        summary.append(dict(**key,total=group[0]['total'],ms=ms(median(times)),
                            q1=ms(q[24]),q3=ms(q[74]),p95=ms(q[94]),**stage))
        if k=='emp-csw': continue
        diffs=[int(c['elapsed_ns'])-t for c,t in zip(controls,times,strict=True)]
        rng=Random(791283)
        ci=quantiles([median(rng.choices(diffs,k=len(diffs))) for _ in range(BOOT)],
                     n=1000,method='inclusive')
        paired.append(dict(**key,control='emp-csw',saved_ms=ms(median(diffs)),
                           low95=ms(ci[24]),high95=ms(ci[974]),wins=sum(x>0 for x in diffs)))
    for name,values in (('summary',summary),('paired',paired)):
        path=root/(name+'.csv')
        if save: write_csv(path,values)
        assert rows(path)==[{k:str(v) for k,v in row.items()} for row in values]
    print('Audited',sum(map(len,groups.values())),'trials including',
          sum(len(g) for (job,*_),g in groups.items() if job=='eq'),'equality evaluations.')


if __name__=='__main__':
    if not __debug__: raise SystemExit('Enable assertions.')
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument('root',type=Path,nargs='?',default=HERE/'results/unified/emp_links')
    cli.add_argument('--audit',action='store_true')
    args=cli.parse_args()
    check(args.root,not args.audit)
