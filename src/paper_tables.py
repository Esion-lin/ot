"""Generate all manuscript timing rows from one results directory."""
import argparse
from pathlib import Path
from paper_audit import rows
from paper_network import LAN, WAN, SIZES, profiles


def fmt(x):
    return f'{float(x):.2f}'


def quartiles(r):
    return f"[{fmt(r['q1'])}, {fmt(r['q3'])}]"


def ci(r):
    return f"[{fmt(r['low95'])},{fmt(r['high95'])}]"


def saving(r):
    return '$'+fmt(r['saved_ms'])+r'\;'+ci(r)+'$'


def row(*fields):
    return ' & '.join(map(str,fields))+r'\\'


def best(values,format_value=str):
    m=min(values)
    return [r'\textbf{'+format_value(v)+'}' if v==m else format_value(v) for v in values]


def make(base):
    def table(path,*keys):
        data=rows(base/(path+'.csv'))
        tab={tuple(int(r[k]) if k in ('N','goal','n','threads','workers','down','up','rtt')
                   else r[k] for k in keys):r for r in data}
        assert len(tab)==len(data)
        return tab

    scale=table('submission/summary','N','mode')
    data=[]
    for n,x in [(32,4),(128,8),(512,16),(2048,32)]:
        group=[scale[n,k] for k in ('li','core','wide')]
        data.append(row(n,r'$%d\times%d$'%(x,2*x),*(r['setup'] for r in group),
                        *(fmt(r['ms']) for r in group[1:])))
    yield 'ScaleRows',data

    data=[]
    for k,name,params in [('point','P40',(40,40,'---',56)),('p32','P32',(32,32,'---',48)),
                          ('wide','Wide',(32,32,56,48)),('seed40','Seed40',(32,32,40,48)),
                          ('k30','K30',(32,30,40,48)),('short','Short',(32,30,40,40))]:
        r=scale[128,k]
        data.append(row(name,*params,r['setup'],fmt(r['bits']),r['attempts'],fmt(r['ms']),quartiles(r)))
    yield 'AblationRows',data

    layout=table('extended/layout_summary','N','goal','design')
    data=[]
    for g in (40,128):
        if data: data.append(r'\midrule')
        for k,name in [('short','Short'),('widebox','Control'),('packed','Packed')]:
            r=layout[128,g,k]
            data.append(row(g if k=='short' else '',name,r['kR'],r['b'],r['setup'],r['attempts'],fmt(r['ms'])))
    yield 'PackedRows',data

    shapes=table('submission/rectangles','goal','n')
    data=[]
    for n in (1,2,4,8,16,32,64,128):
        cells=[r'$%d\times%d$'%(n,128//n)]
        for g in (40,128):
            r=shapes[g,n]
            cells.extend([r['tR'],r['bytes'],fmt(r['ms'])])
        data.append(row(*cells))
    yield 'ShapeRows',data

    emp=table('emp/summary','N','profile','mode')
    changes=table('emp/paired','N','profile','mode','control')
    link=table('emp_links/summary','job','down','up','rtt','mode','workers')
    paired=table('emp_links/paired','job','down','up','rtt','mode','workers')
    data=[]
    for k,name in [('emp-co','EMP CO'),('emp-csw','EMP CSW'),('emp-iknp','EMP IKNP'),
                   ('emp-ss4','EMP SS4'),('emp-ss8','EMP SS8'),('40','Packed 40'),('128','Packed 128')]:
        r=emp[128,'LAN',k]
        data.append(row(name,r['sent'],r['reverse'],r['total'],int(r['total'])-4096))
    yield 'ControlRows',data

    data=[]
    matched=[]
    modes=['emp-csw','emp-ss8','40','128']
    for n in SIZES:
        cells=best([int(emp[n,'LAN',k]['total']) for k in modes])
        for profile in ('LAN','WAN'):
            cells+=best([float(emp[n,profile,k]['ms']) for k in modes],fmt)
        data.append(row(n,*cells))
        matched.append(row(n,*(saving(changes[n,'WAN',k,'emp-ss8']) for k in ('40','128'))))
    yield 'LinkRows',data
    yield 'MatchedRows',matched

    data=[]
    for d,u,r in sorted(profiles(128)[1:],key=lambda p:(p[0]!=p[1],p[2],p[0])):
        if (d,u,r) in (WAN,(2,50,40)): data.append(r'\midrule')
        data.append(row(d if d==u else f'{d}/{u}',r,
                        *(fmt(link['ot',d,u,r,k,t]['ms']) for k,t in [('emp-csw',1),('40',12),('128',12)]),
                        saving(paired['ot',d,u,r,'40',12])))
    yield 'SweepRows',data

    budgets=table('robustness/query_budget','log_q','a','policy')
    data=[]
    for h in ('20','24','27','32','40','48'):
        frozen,layered,scaled=[[budgets[h,a,rule] for a in ('40','128')]
                              for rule in ('frozen','layers','scaled')]
        data.append(row(h,*(fmt(x['ER_bits']) for x in frozen),
                        *(x['total_B'] or '--' for x in layered),
                        scaled[0]['log_B'],*(x['total_B'] for x in scaled)))
    yield 'QueryRows',data

    w=table('workload/summary','job','threads','profile','mode')
    data=[]
    for a in ('40','128'):
        if data: data.append(r'\midrule')
        for mode,title in [('row','One-row'),('short','Short'),('packed','Packed'),
                           ('fixed24_','Fixed 24'),('scaled32_','Scaled 32')]:
            k=mode+a
            r,s=[w['ot',12,p,k] for p in ('LAN','WAN')]
            data.append(row(a if mode=='row' else '',title,r['total'],fmt(r['ms']),fmt(s['ms']),
                            quartiles(s)))
    yield 'RetuneRows',data
    data=[]
    for t in (1,4,12):
        if data: data.append(r'\midrule')
        for p,label in [(LAN,'LAN'),(WAN,'WAN'),((100,100,20),'100/20'),((20,20,80),'20/80')]:
            if ('eq',*p,'40',t) not in link: continue
            data.append(row(t,label,fmt(link['eq',*p,'emp-csw',1]['ms']),
                            *(fmt(link['eq',*p,a,t]['ms']) for a in ('40','128')),
                            *(saving(paired['eq',*p,a,t]) for a in ('40','128'))))
    yield 'CircuitRows',data

    data=[]
    for p,label in [(LAN,'LAN'),(WAN,'WAN')]:
        if data: data.append(r'\midrule')
        for k,t,name in [('emp-csw',1,'CSW'),('40',1,'40/1'),('128',1,'128/1'),
                         ('40',12,'40/12'),('128',12,'128/12')]:
            r=link['eq',*p,k,t]
            data.append(row(label if k=='emp-csw' else '',name,
                            *(fmt(r[x]) for x in ('garble_ms','delivery_ms','ot_ms','eval_ms','ms'))))
    yield 'StageRows',data

    perf=table('performance/summary','job','N','profile','mode','version')
    pairs=table('performance/paired','job','N','profile','mode','version','ref','control')
    def stage(job,n,p,k,v):
        return fmt(perf[job,n,p,k,v]['ms'])
    data=[]
    for p in ('local','LAN','WAN'):
        if data: data.append(r'\midrule')
        for a in ('40','128'):
            k='packed'+a
            local=p=='local'
            v='compute' if local else 'overlap'
            r=pairs['ot',128,p,k,v,k,'base']
            data.append(row(('Local' if local else p) if a=='40' else '',a,
                stage('ot',128,p,k,'base'),stage('ot',128,p,k,'compute'),
                '--' if local else stage('ot',128,p,k,'overlap'),
                fmt(r['saved_ms']),fmt(r['saved_pct'])))
    yield 'ScheduleRows',data
    data=[]
    for n in SIZES:
        if data: data.append(r'\midrule')
        for a in ('40','128'):
            k=('packed' if n==128 else 'tuned')+a
            cells=[n if a=='40' else '',a]
            for p in ('LAN','WAN'):
                cells.extend(stage('ot',n,p,k,v) for v in ('base','compute','overlap'))
                cells.append(saving(pairs['ot',n,p,k,'overlap',k,'base']))
            data.append(row(*cells))
    yield 'ScheduleLinkRows',data
    data=[]
    for p in ('LAN','WAN'):
        if data: data.append(r'\midrule')
        for a in ('40','128'):
            k='packed'+a
            r=pairs['eq',128,p,k,'overlap',k,'base']
            data.append(row(p if a=='40' else '',a,fmt(pairs['eq',128,p,k,'overlap',k,'base']['before_ms']),
                            fmt(r['after_ms']),fmt(r['saved_pct']),saving(r)))
    yield 'ScheduleCircuitRows',data

    runtime=table('runtime/summary','N','mode','threads')
    data=[]
    for n in (128,512,2048,4096):
        tag='packed' if n==128 else 'tuned'
        if data: data.append(r'\addlinespace[2pt]')
        for k,name in [(tag+'40',40),(tag+'128',128)]:
            times=[fmt(runtime[n,k,t]['elapsed_ms']) for t in (0,1,4,8,12)]
            data.append(row(n if name==40 else '',name,*times,'$'+fmt(runtime[n,k,12]['speedup'])+r'\times$'))
    yield 'RuntimeRows',data

    data=[]
    for k,name in [('emp-csw','CSW'),('emp-iknp','IKNP'),('emp-ss4','SS4'),('emp-ss8','SS8')]:
        for p in ('LAN','WAN'):
            data.append(row(name if p=='LAN' else '',p,
                            *(saving(changes[128,p,a+'-one',k]) for a in ('40','128'))))
    yield 'ParallelRows',data

    data=[]
    # Order by implementation family, never by observed time.
    for k,name in [('emp-co','EMP CO (passive control)'),('emp-csw','EMP CSW'),
                   ('emp-iknp','EMP IKNP + KOS'),('emp-ss4','EMP SS4'),
                   ('emp-ss8','EMP SS8'),('40-one','Packed 40'),('128-one','Packed 128'),
                   ('40','Packed 40'),('128','Packed 128')]:
        a,b=(emp[128,p,k] for p in ('LAN','WAN'))
        assert a['total']==b['total']
        diff=[saving(changes[128,p,k,'emp-csw']) if not k.startswith('emp-') else '---'
              for p in ('LAN','WAN')]
        data.append(row(name,a['workers'],a['direction_runs'],f"{int(a['total']):,}",
                        fmt(a['ms']),fmt(b['ms']),*diff))
    yield 'EmpRows',data

    data=[]
    for n in SIZES:
        for p in ('LAN','WAN'):
            data.append(row(n,p,*(fmt(emp[n,p,k]['ms']) for k in
                ('emp-csw','emp-iknp','emp-ss4','emp-ss8','40','128')),
                *(saving(changes[n,p,k,'emp-ss8']) for k in ('40','128'))))
    yield 'EmpScaleRows',data

    from paper_series import ALL, SIZES as sweep
    calls=table('series/summary','N','profile','calls','mode')
    def medians(n,p,t):
        return best([float(calls[n,p,str(t),k]['ms']) for k in ALL],fmt)
    data=[]
    for n in sweep:
        if data: data.append(r'\addlinespace[2pt]')
        for p in ('LAN','WAN'):
            data.append(row(n if p=='LAN' else '',p,*medians(n,p,1)))
    yield 'SeriesRows',data
    data=[]
    for n,t in [(128,2),(128,5),(128,8),(128,14),(128,16),(128,24),(128,32),(128,65),(4096,5)]:
        if data: data.append(r'\addlinespace[1pt]')
        for p in ('LAN','WAN'):
            data.append(row(n if p=='LAN' else '',t if p=='LAN' else '',p,*medians(n,p,t)))
    yield 'ReuseRows',data
    first=table('series/first','N','mode')
    data=[]
    for n in sweep:
        costs=[int(first[n,k]['overhead_B']) for k in ALL]
        assert all(v+32*n==float(calls[n,'LAN','1',k]['mean_B']) for k,v in zip(ALL,costs))
        data.append(row(n,*best(costs,lambda v:f'{v:,}')))
    yield 'SeriesBytes',data


def render(source):
    return '% Generated by paper_tables.py from paired measurements.\n'+''.join(
        '\\newcommand{\\'+key+'}{%\n'+'\n'.join(data)+'%\n}\n' for key,data in make(source))


if __name__=='__main__':
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--source',type=Path,default=Path('results/unified'))
    ap.add_argument('--out',type=Path,default=Path('output/pdf/measurements.tex'))
    ap.add_argument('--audit',action='store_true')
    args=ap.parse_args()
    data=render(args.source)
    if args.audit:
        if data!=args.out.read_text(encoding='utf8'):
            raise SystemExit('Manuscript tables differ from the measured results')
    else:
        args.out.write_text(data,encoding='utf8')
    print('Checked manuscript timing tables',args.out)
