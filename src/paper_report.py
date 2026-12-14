"""Export the two main TCP profiles and count measured batches by study."""
import argparse
from pathlib import Path
from paper_audit import rows
from paper_experiments import write_csv
from paper_network import SIZES,LAN,WAN,label

FILES={'scaling':'submission/batches.csv','rectangles':'submission/shapes.csv',
       'layouts':'extended/layouts.csv','windows':'extended/windows.csv',
       'comparison':'comparison/trials.csv','frontier':'frontier/trials.csv',
       'workload':'workload/trials.csv','emp_links':'emp_links/trials.csv',
       **{name:name+'/trials_*.csv' for name in ('runtime','native','native_small','network','performance','emp','series')}}


def counts(root):
    for name,pattern in FILES.items():
        data=[r for path in sorted(root.glob(pattern)) for r in rows(path)]
        runs={'windows':20,'series':7}.get(name,32)
        assert data and set(int(r['rep']) for r in data)==set(range(runs)),name
        yield dict(study=name,batches=len(data),outputs=sum(128 if name=='workload' else int(r['N']) for r in data),
                   warmups=1 if name=='series' else 2,blocks=runs)


def main_profiles(root):
    data=rows(root/'emp/paired.csv')
    for r in data:
        if r['mode']=='csw' or r['control']=='csw': continue
        n=int(r['N'])
        p=LAN if r['profile']=='LAN' else WAN
        yield dict(N=n,profile=label(p),Mbps=p[0],RTT_ms=p[-1],method='Packed' if n==128 else 'Tuned',
                   a=r['mode'].split('-')[0],workers=1 if '-one' in r['mode'] else 12,
                   **{k:r[k] for k in ('control','saved_B','saved_ms','low95','high95','wins','reps')})


def report(root,save):
    for filename,extract in [('lan_wan',main_profiles),('counts',counts)]:
        path=root/(filename+'.csv')
        data=list(extract(root))
        if save:
            write_csv(path,data)
        assert rows(path)==[{k:str(v) for k,v in r.items()} for r in data],filename
    print('Measured',sum(r['batches'] for r in data),'batches,',sum(r['outputs'] for r in data),
          'selected outputs including repeated inputs.')


if __name__=='__main__':
    if not __debug__:
        raise SystemExit('Enable assertions.')
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('root',type=Path,nargs='?',default=Path('results/unified'))
    ap.add_argument('--audit',action='store_true')
    args=ap.parse_args()
    report(args.root,not args.audit)
