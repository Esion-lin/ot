"""Separate fresh EMP CSW comparisons for rate sweeps and actual equality labels."""
from contextlib import ExitStack
from pathlib import Path
import argparse, ctypes as ct, json, os, platform
from hashlib import sha256
from random import Random
from time import perf_counter_ns as clock

from paper_emp import upstream, fixture
from paper_emp_build import LIB,TAG,SOURCES
from paper_network import (Group,Link,bind,configs,fast_trial,profiles,LAN,WAN,
                           WORKERS,BOOT,cmd,write_csv)
from paper_performance import AcceleratedEngine
from paper_garble import (SIDE,chosen,garble,evaluate,fixture as circuit_input)
from paper_link import receive

N=128
SWEEP=tuple(sorted(profiles(N)[1:],key=lambda p:(p[0]!=p[1],p[2],p[0],p[1])))
CIRCUIT=(LAN,WAN,(100,100,20),(20,20,80))
LINKS=tuple(dict.fromkeys(SWEEP+CIRCUIT))


def schedule(count):
    rng=Random(722176)
    for rep in range(-2,count):
        tasks=[('ot',p) for p in SWEEP]+[('eq',p) for p in CIRCUIT]
        rng.shuffle(tasks)
        for pos,(job,p) in enumerate(tasks):
            workers=(1,4,WORKERS) if job=='eq' and p in (LAN,WAN) else (WORKERS,)
            methods=[('emp-csw',1)]+[(k,w) for k in ('40','128') for w in workers]
            rng.shuffle(methods)
            for slot,(k,w) in enumerate(methods):
                seed=(981200 if job=='eq' else 2280900)+rep
                yield rep,pos,slot,job,p,k,w,seed


def one(fn,pools,plans,wire,task):
    rep,pos,slot,job,p,k,w,seed=task
    side=b''
    bit=''
    gns=dns=ens=0
    if job=='eq':
        bits,y=circuit_input(rep)
        t0=clock()
        pairs,side=garble(y,seed+9082200)
        t1=clock()
        # Identical application framing across the black-box OT interfaces.
        a,b=wire.ends
        a.sendall(side)
        delivered=receive(b,SIDE)
        t2=clock()
        gns,dns=t1-t0,t2-t1
        assert delivered==side
        expected=chosen(bits,pairs)
    else:
        bits,pairs,expected=fixture(N,seed)
    if k=='emp-csw':
        selected,sent,rev,runs,ns=upstream(fn,k,wire,N,bits,pairs)
        assert runs==3
    else:
        args=(pools[w],N,'short',rep,seed,plans['packed'+k])
        start=clock()
        record=fast_trial(*args,link=wire,application=(bits,pairs),overlap=True)
        ns=clock()-start
        rev=record['second']
        sent=record['total']-rev
        selected=record['selected']
        assert len(wire.spans)==3
    if job=='eq':
        start=clock()
        bit=evaluate(selected,delivered)
        ens=clock()-start
        assert bit==int(bits==y)
    assert selected==expected
    return dict(N=N,rep=rep,position=pos,slot=slot,job=job,down=p[0],up=p[1],rtt=p[2],
                mode=k,workers=w,seed_input=seed,sent=sent,reverse=rev,extra=len(side),
                total=sent+rev+len(side),garble_ns=gns,delivery_ns=dns,ot_ns=ns,
                eval_ns=ens,elapsed_ns=gns+dns+ns+ens,bit=bit,
                out_hash=sha256(selected).hexdigest(),circuit_hash=sha256(side).hexdigest())


def run(root,quick=False):
    count=2 if quick else 32
    root.mkdir(parents=True,exist_ok=False)
    fn=ct.CDLL(str(LIB)).run_emp
    fn.argtypes=[ct.c_int]*4+[ct.c_void_p]*4
    fn.restype=ct.c_int
    with ExitStack() as stack:
        links={p:stack.enter_context(Link(p)) for p in LINKS}
        write_csv(root/'calibration.csv',[w.calibrate() for w in links.values()])
        stats=[dict(profile=list(p),before=w.stats()) for p,w in links.items()]
        c=Group()
        stack.callback(c.close)
        pools={}
        for t in (1,4,WORKERS):
            pools[t]=AcceleratedEngine(c,t)
            stack.callback(pools[t].close)
            bind(pools[t])
        v=c.lib.OpenSSL_version
        v.argtypes,v.restype=[ct.c_int],ct.c_char_p
        cpu=next(x.split(':',1)[1].strip() for x in Path('/proc/cpuinfo').read_text().splitlines()
                 if x.startswith('model name'))
        host=dict(os=platform.system(),release=platform.release(),arch=platform.machine(),cpu=cpu,
                  logical_cpus=os.cpu_count(),python=platform.python_version(),openssl=v(0).decode(),
                  tc=cmd('tc','-V'),transport='TCP/veth/netem',mtu=1500,reps=count,warmups=2,
                  boot=BOOT,clock='perf_counter_ns',emp_tag=TAG,tool_commit=SOURCES['emp-tool'][0],
                  ot_commit=SOURCES['emp-ot'][0],library_sha256=sha256(LIB.read_bytes()).hexdigest())
        write_csv(root/'host.csv',[host])
        print(host,flush=True)
        plans=configs(N)
        data=[]
        for task in schedule(count):
            rep,pos,slot,job,p,k,w,seed=task
            if pos==slot==0 and (rep<0 or rep%4==0): print('block',rep,flush=True)
            with links[p].batch() as wire:
                record=one(fn,pools,plans,wire,task)
            if rep>=0: data.append(record)
        for rec,w in zip(stats,links.values(),strict=True):
            rec['after']=w.stats()
        (root/'qdisc.json').write_text(json.dumps(stats,indent=2)+'\n',encoding='utf8')
        write_csv(root/'trials.csv',data)
        print(len(data),'batches',flush=True)


if __name__=='__main__':
    if not __debug__: raise SystemExit('Enable assertions.')
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root',type=Path)
    parser.add_argument('--quick',action='store_true')
    args=parser.parse_args()
    run(args.root,args.quick)
