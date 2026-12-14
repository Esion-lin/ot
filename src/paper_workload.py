"""Additional blocked experiments at N=128. Synthetic inputs, Linux tc."""
from contextlib import ExitStack
from hashlib import sha256
from pathlib import Path
from random import Random
from statistics import median,quantiles
from time import perf_counter_ns as now
from collections import defaultdict
from math import isfinite,isclose
import argparse,ctypes,json,os,platform
from paper_speed import Group,Engine,bind,extension,fast_trial,write_csv,rows,inputs,digest
from paper_network import LAN,WAN
from paper_link import Link,cmd
from paper_layouts import spec
from paper_budget import settings
from paper_garble import N,SIDE,fixture,garble,evaluate,chosen,selftest

PROFILES={'LAN':LAN,'WAN':WAN,'metro':(100,100,20),'long':(20,20,80)}
PRIMARY=('csw','packed40','packed128')
PAIRS=[('ot',12,p) for p in ('LAN','WAN')]+[('eq',12,p) for p in PROFILES]+[
       ('eq',4,p) for p in ('LAN','WAN')]

def plans():
    cfg={'csw':None}
    for a in (40,128):
        for mode,n,kind in [('row',1,'short'),('short',8,'short'),('packed',8,'packed')]:
            cfg[mode+str(a)]=spec(N,n,a,kind)
        for label,h,rule in [('fixed24_',24,'layers'),('scaled32_',32,'scaled')]:
            cfg[label+str(a)]=settings(a,h,rule)
    return cfg

def schedule(count):
    rng=Random(621709)
    for rep in range(-2,count):
        tasks=list(PAIRS)
        rng.shuffle(tasks)
        for position,(job,t,p) in enumerate(tasks):
            modes=list(plans() if job=='ot' else PRIMARY)
            if job=='eq' and t==12 and p in ('LAN','WAN'):
                modes.extend(['row40','row128'])
            rng.shuffle(modes)
            for slot,key in enumerate(modes):
                yield dict(rep=rep,position=position,slot=slot,job=job,threads=t,profile=p,mode=key,
                           seed=(981200 if job=='eq' else 904100)+rep)

def size(config):
    if config is None:
        return 4240,4177+16*N,16+32*N
    c,_=config
    return (33*(1+c.n)+c.ts*(32+c.k//8),
            33*c.m+c.tr*(c.head+32+c.packed_size),32*N)

def trial(E,wire,task,cfg):
    mode,seed,rep=task['mode'],task['seed'],task['rep']
    app=task['job']=='eq'
    garble_ns=evaluate_ns=0
    application=None
    side=b''
    result=''
    if app:
        x,y=fixture(rep)
        start=now()
        plain,side=garble(y,seed+9082200)
        garble_ns=now()-start
        application=x,plain

    def send(i,msg):
        nonlocal delivered
        if app and i==3:
            data=wire(i,msg+side)
            delivered=data[len(msg):]
            return data[:len(msg)]
        return wire(i,msg)

    delivered=b''
    if mode=='csw':
        r=extension(E,N,rep,seed,link=send,application=application)
    else:
        r=fast_trial(E,N,'short',rep,seed,cfg[mode],link=send,application=application)
    if app:
        start=now()
        result=evaluate(r['selected'],delivered)
        evaluate_ns=now()-start
        assert delivered==side and result==int(x==y) and r['selected']==chosen(x,plain)
        output=sha256(r['selected']).hexdigest()
    else:
        output=r['out_hash']
    first,second,third=size(cfg[mode])
    assert (first,second,first+second+third)==(r['first'],r['second'],r['total'])
    return dict(**task,first=first,second=second,third=third+len(side),extra=len(side),
                total=r['total']+len(side),attempts=r['attempts'],ot_digest=r['wire_hash'],
                circuit_digest=sha256(delivered).hexdigest(),selected_digest=output,result=result,
                garble_ns=garble_ns,evaluate_ns=evaluate_ns,protocol_ms=r['elapsed_ms'],
                wire1_ns=wire.spans[0],wire2_ns=wire.spans[1],wire3_ns=wire.spans[2],
                elapsed_ms=r['elapsed_ms']+(garble_ns+evaluate_ns)*1e-6)

def run(root,count):
    root.mkdir(parents=True,exist_ok=False)
    cfg=plans()
    with ExitStack() as stack:
        links={k:stack.enter_context(Link(p)) for k,p in PROFILES.items()}
        write_csv(root/'calibration.csv',[dict(profile=p,**w.calibrate()) for p,w in links.items()])
        stats={k:dict(before=w.stats()) for k,w in links.items()}
        C=Group()
        stack.callback(C.close)
        v=C.lib.OpenSSL_version
        v.argtypes,v.restype=[ctypes.c_int],ctypes.c_char_p
        cpu=next(x.split(':',1)[1].strip() for x in Path('/proc/cpuinfo').read_text().splitlines()
                 if x.startswith('model name'))
        meta=dict(os=platform.system(),release=platform.release(),arch=platform.machine(),
                  cpu=cpu,logical_cpus=os.cpu_count(),python=platform.python_version(),
                  openssl=v(0).decode(),tc=cmd('tc','-V'),transport='TCP/veth/netem',
                  reps=count,warmups=2,clock='perf_counter_ns')
        write_csv(root/'host.csv',[meta])
        print(meta,flush=True)
        pools={}
        for t in (4,12):
            pools[t]=E=Engine(C,t)
            stack.callback(E.close)
            bind(E)
        data=[]
        for task in schedule(count):
            if task['position']==task['slot']==0 and task['rep']%4==0:
                print('Measured blocks',task['rep'],flush=True)
            with links[task['profile']].batch() as wire:
                r=trial(pools[task['threads']],wire,task,cfg)
            if task['rep']>=0:
                data.append(r)
        write_csv(root/'trials.csv',data)
        for k,w in links.items():
            stats[k]['after']=w.stats()
        (root/'qdisc.json').write_text(json.dumps(stats,indent=2)+'\n',encoding='utf8')

def validate(root):
    host,=rows(root/'host.csv')
    count=int(host['reps'])
    assert count in (2,32) and int(host['warmups'])==2 and host['transport']=='TCP/veth/netem'
    stats=json.loads((root/'qdisc.json').read_text(encoding='utf8'))
    for cal,(name,p) in zip(rows(root/'calibration.csv'),PROFILES.items(),strict=True):
        assert name==cal['profile'] and p==tuple(int(cal[k]) for k in ('down','up','rtt'))
        samples=list(map(int,cal['samples_ns'].split()))
        assert len(samples)==10 and round(median(samples)/1e6,5)==float(cal['echo_ms'])
        assert min(samples)>=.95e6*p[2]
        for direction,rate in zip(('down','up'),p):
            assert 0<float(cal[direction+'_Mbps'])<=rate*1.25
            old,new=[stats[name][s][direction] for s in ('before','after')]
            assert new['bytes']>old['bytes'] and new['packets']>old['packets']
            for q in (old,new):
                assert q['kind']=='netem' and q['root'] and q['drops']==0
                assert q['options']['rate']['rate']==125000*rate
                assert isclose(q['options']['delay']['delay'],p[2]/2000)
    cfg=plans()
    raw=iter(rows(root/'trials.csv'))
    data=defaultdict(dict)
    same={}
    for task in schedule(count):
        rep=task['rep']
        if rep<0: continue
        r=next(raw)
        assert all(str(x)==r[k] for k,x in task.items())
        job,seed,mode,t,p=[task[k] for k in ('job','seed','mode','threads','profile')]
        if job=='eq':
            x,y=fixture(rep)
            plain,side=garble(y,seed+9082200)
            labels=chosen(x,plain)
            assert int(r['result'])==evaluate(labels,side)==int(x==y)
            expected=sha256(labels).hexdigest()
        else:
            _,bits,msgs=inputs(N,seed)
            expected=digest([pair[b] for pair,b in zip(msgs,bits,strict=True)])
            side=b''
            assert r['result']==''
        assert r['selected_digest']==expected and r['circuit_digest']==sha256(side).hexdigest()
        a,b,c=size(cfg[mode])
        assert tuple(int(r[f]) for f in ('first','second','third','extra','total'))==(
            a,b,c+len(side),len(side),a+b+c+len(side))
        trace=r['ot_digest'],r['attempts']
        assert len(bytes.fromhex(trace[0]))==32 and same.setdefault((job,mode,rep),trace)==trace
        if mode=='csw': assert r['attempts']=='0'
        else:
            config=cfg[mode][0]
            assert config.tr<=int(r['attempts'])<=config.tr*config.retries
        spans=[int(r[f'wire{i}_ns']) for i in (1,2,3)]
        assert min(spans)>=PROFILES[p][2]*.95*500000
        extra=[int(r[f]) for f in ('garble_ns','evaluate_ns')]
        assert (min(extra)>0 if job=='eq' else extra==[0,0])
        ms=float(r['protocol_ms'])
        total=float(r['elapsed_ms'])
        assert isfinite(ms) and ms>sum(spans)*1e-6 and isclose(ms+sum(extra)*1e-6,total)
        data[job,t,p,mode][rep]=r
    assert next(raw,None) is None
    return data

def summarize(groups):
    for (job,t,p,mode),g in sorted(groups.items()):
        keys=list(range(len(g)))
        times=[float(g[i]['elapsed_ms']) for i in keys]
        q=quantiles(times,n=100,method='inclusive')
        yield dict(job=job,threads=t,profile=p,mode=mode,count=len(g),total=g[0]['total'],
                   q1=round(q[24],6),ms=round(median(times),6),q3=round(q[74],6),
                   p95=round(q[94],6),**{k:round(median(float(r[k]) for r in g.values()),4)
                   for k in ('garble_ns','evaluate_ns','protocol_ms')})

def paired(groups):
    for (job,t,p,mode),g in sorted(groups.items()):
        if mode=='csw': continue
        refs=['csw']
        if mode.startswith('packed'):
            refs+=['row'+mode[6:]]
            if job=='ot': refs.append('short'+mode[6:])
        if mode.startswith('short'): refs.append('row'+mode[5:])
        for ref in refs:
            if (job,t,p,ref) not in groups: continue
            base=groups[job,t,p,ref]
            delta=[float(base[i]['elapsed_ms'])-float(g[i]['elapsed_ms']) for i in range(len(g))]
            rng=Random(910852)
            ci=quantiles([median(rng.choices(delta,k=len(g))) for _ in range(10000)],
                         n=1000,method='inclusive')
            yield dict(job=job,threads=t,profile=p,mode=mode,ref=ref,count=len(delta),
                       saved_B=int(base[0]['total'])-int(g[0]['total']),saved_ms=round(median(delta),6),
                       low95=round(ci[24],6),high95=round(ci[974],6),wins=sum(x>0 for x in delta))

def check(root,save):
    g=validate(root)
    for name,calc in [('summary',summarize),('paired',paired)]:
        path=root/(name+'.csv')
        records=list(calc(g))
        if save: write_csv(path,records)
        assert rows(path)==[{k:str(v) for k,v in r.items()} for r in records]
    print('Checked trials',sum(map(len,g.values())),'equality evaluations',
          sum(len(d) for k,d in g.items() if k[0]=='eq'))

if __name__=='__main__':
    if not __debug__: raise SystemExit('Enable assertions.')
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('root',type=Path)
    ap.add_argument('--quick',action='store_true')
    ap.add_argument('--audit',action='store_true')
    opt=ap.parse_args()
    selftest()
    if not opt.audit: run(opt.root,2 if opt.quick else 32)
    check(opt.root,not opt.audit)
