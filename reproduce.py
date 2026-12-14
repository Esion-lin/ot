"""Offline entry points for the anonymous batched OT supplement."""
import argparse
from hashlib import sha256
from pathlib import Path
from subprocess import run
import sys

HERE=Path(__file__).resolve().parent
SOURCE=HERE/'src'

def execute(program,*args):
    print('Running',program,*args,flush=True)
    run([sys.executable,'-B',str(SOURCE/program),*map(str,args)],check=True,cwd=HERE)

def audit(root):
    manifest=HERE/'SHA256SUMS'
    if manifest.exists():
        records=manifest.read_text(encoding='utf8').splitlines()
        for record in records:
            digest,name=record.split('  ',1)
            assert sha256((HERE/name).read_bytes()).hexdigest()==digest,name
        print('Verified',len(records),'SHA-256 digests.')
    first,second=root/'submission',root/'extended'
    execute('paper_audit.py',first)
    execute('paper_shapes.py',first,'--audit')
    for name in ('windows','layouts','visibility'):
        execute('paper_'+name+'.py',second,'--audit')
    for name,d in [('compare','comparison'),('frontier','frontier')]:
        execute('paper_'+name+'.py',root/d,'--audit')
    execute('paper_sources.py',root,'--audit')
    for study in ('runtime','native','native_small'):
        execute('paper_speed.py',root/study,'--audit')
    execute('paper_network.py',root/'network','--audit')
    execute('paper_budget.py',root/'robustness','--audit')
    execute('paper_workload.py',root/'workload','--audit')
    execute('paper_performance.py',root/'performance','--reference',root,'--audit')
    execute('paper_emp_audit.py',root/'emp','--audit')
    execute('paper_emp_links_audit.py',root/'emp_links','--audit')
    execute('paper_series_audit.py',root/'series','--audit')
    execute('paper_proof_checks.py')
    execute('paper_checks.py',root)
    execute('paper_report.py',root,'--audit')
    if root.resolve()==HERE/'results/unified':
        execute('paper_tables.py','--audit')
        execute('paper_figures.py','--audit')
    from src.paper_audit import rows
    hosts=[]
    for study in ('comparison','frontier','runtime','native','native_small','network','workload','performance','emp','emp_links','series'):
        host,=rows(root/study/'host.csv')
        assert (int(host['reps']),int(host['warmups']))==((7,1) if study=='series' else (32,2))
        hosts.append(tuple(host[k] for k in ('os','release','arch','python','openssl')))
    for key in ('cpu','logical_cpus','tc','transport'):
        assert len({rows(root/d/'host.csv')[0][key] for d in ('network','workload','performance','emp','emp_links','series')})==1
    assert len(set(hosts))==1, hosts
    print('Matched software environment',hosts[0])
    print('Recorded measurements and analytical tables passed the offline checks.')

def measure(dest,quick):
    sub=dest/'submission'
    ext=dest/'extended'
    dest.mkdir(parents=True,exist_ok=False)
    small=['--reps','2'] if quick else []
    few=['--runs','2'] if quick else []
    execute('paper_experiments.py',sub,*small)
    execute('paper_extraction.py',sub,*few)
    execute('paper_audit.py',sub)
    execute('paper_shapes.py',sub,*small)
    execute('paper_shapes.py',sub,'--audit')
    execute('paper_layouts.py',ext,*small)
    execute('paper_windows.py',ext,*small,*(['--quick'] if quick else []))
    execute('paper_visibility.py',ext,*few)
    for name in ('layouts','windows','visibility'): execute('paper_'+name+'.py',ext,'--audit')
    execute('paper_compare.py',dest/'comparison',*small)
    execute('paper_frontier.py',dest/'frontier',*small,*(['--quick'] if quick else []))
    execute('paper_sources.py',dest)
    execute('paper_compare.py',dest/'comparison','--audit')
    execute('paper_frontier.py',dest/'frontier','--audit')
    execute('paper_sources.py',dest,'--audit')
    if not quick:
        execute('paper_checks.py',dest,'--replay')
    print('Fresh run complete in',dest)

if __name__=='__main__':
    if not __debug__: raise SystemExit('Enable assertions.')
    ap=argparse.ArgumentParser()
    sub=ap.add_subparsers(dest='action',required=True)
    a=sub.add_parser('audit')
    a.add_argument('directory',type=Path,nargs='?',default=HERE/'results/unified')
    f=sub.add_parser('full',help='all studies, including native and Linux tc')
    f.add_argument('directory',type=Path)
    m=sub.add_parser('measure')
    m.add_argument('directory',type=Path)
    m.add_argument('--quick',action='store_true')
    args=ap.parse_args()
    dest=args.directory.resolve()
    if args.action=='audit':
        audit(dest)
    elif args.action=='measure':
        measure(dest,args.quick)
    else:
        execute('build_kernels.py')
        execute('paper_emp_build.py')
        execute('paper_emp_build.py','--series')
        measure(dest,False)
        execute('paper_network.py',dest/'network')
        execute('paper_speed.py',dest/'runtime')
        execute('paper_speed.py',dest/'native','--extension')
        execute('paper_speed.py',dest/'native_small','--small')
        execute('paper_budget.py',dest/'robustness')
        execute('paper_workload.py',dest/'workload')
        execute('paper_performance.py',dest/'performance','--reference',dest)
        execute('paper_emp.py',dest/'emp')
        execute('paper_emp_audit.py',dest/'emp')
        execute('paper_emp_links.py',dest/'emp_links')
        execute('paper_emp_links_audit.py',dest/'emp_links')
        execute('paper_series.py',dest/'series')
        execute('paper_series_audit.py',dest/'series')
        execute('paper_report.py',dest)
        audit(dest)
