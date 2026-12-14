"""Fresh chosen-message trials with the upstream EMP implementations."""
from contextlib import ExitStack
import argparse, ctypes as ct, json, os, platform, socket, struct
from hashlib import sha256
from pathlib import Path
from random import Random
from time import perf_counter_ns

from paper_emp_build import LIB, TAG, SOURCES, FLAGS
from paper_performance import AcceleratedEngine, mode
from paper_network import (SIZES,LAN,WAN,WORKERS,BOOT,Group,Link,configs,bind,
                           fast_trial,cmd,write_csv,label,small,large)

EMP=('emp-co','emp-csw','emp-iknp','emp-ss4','emp-ss8')
PROFILES=(LAN,WAN)


def methods(n):
    return [*EMP[1:],'40','128'] + (['emp-co','40-one','128-one'] if n==128 else [])


def schedule(n,count,*,archived=False):
    rng=Random(401289+n)
    for rep in range(-2,count):
        links=list(PROFILES)
        rng.shuffle(links)
        seed=(small.SEED if n==128 else large.SEED)+1000*n+rep
        for p in links:
            tasks=methods(n)
            # Reconstruct the original shuffle so shared methods keep their
            # relative order. Only the archive verifier visits the retired slot.
            tasks.insert(len(EMP)-1,'csw')
            rng.shuffle(tasks)
            if not archived:
                tasks.remove('csw')
            for slot,k in enumerate(tasks):
                yield rep,p,slot,k,seed


def fixture(n,seed):
    rng=Random(seed)
    choices=bytes(rng.getrandbits(1) for _ in range(n))
    plain=b''.join(rng.getrandbits(128).to_bytes(16,'big') for _ in range(2*n))
    answer=b''.join(plain[32*i+16*b:32*i+16*b+16] for i,b in enumerate(choices))
    return choices,plain,answer


def upstream(fn,k,wire,n,bits,pairs):
    a,b=wire.ends
    # Python timeouts imply O_NONBLOCK. EMP NetIO uses blocking sockets.
    for s in (a,b):
        s.setblocking(True)
        for opt in (socket.SO_RCVTIMEO,socket.SO_SNDTIMEO):
            s.setsockopt(socket.SOL_SOCKET,opt,struct.pack('ll',20,0))
    stats=(ct.c_uint64*3)()
    dst=ct.create_string_buffer(16*n)
    start=perf_counter_ns()
    code=fn(EMP.index(k),a.fileno(),b.fileno(),n,bits,pairs,dst,stats)
    ns=perf_counter_ns()-start
    if code:
        raise RuntimeError((k,n,code))
    return dst.raw,*stats,ns


def trial(fn,engines,plans,n,task,wire,inputs):
    rep,p,slot,k,seed=task
    bits,pairs,expected=inputs
    if k in EMP:
        workers=1
        selected,sent,reverse,runs,ns=upstream(fn,k,wire,n,bits,pairs)
    else:
        workers=1 if k.endswith('-one') else WORKERS
        key=k.split('-')[0]
        kw=dict(link=wire,application=(bits,pairs),overlap=True)
        E=engines[workers]
        # Same outer call boundary for both APIs. Include local test-coin
        # generation and internal assertions as well as all three deliveries.
        start=perf_counter_ns()
        r=fast_trial(E,n,'short',rep,seed,plans[mode(n,key)],**kw)
        ns=perf_counter_ns()-start
        selected=r['selected']
        sent,reverse,runs=r['total']-r['second'],r['second'],3
        assert len(wire.spans)==3
    assert selected==expected,(n,k,rep)
    return dict(N=n,rep=rep,seed_input=seed,profile=label(p),slot=slot,mode=k,
                workers=workers,sent=sent,reverse=reverse,total=sent+reverse,
                direction_runs=runs,elapsed_ns=ns,out_hash=sha256(selected).hexdigest())


def run(root,quick):
    count=2 if quick else 32
    root.mkdir(parents=True,exist_ok=False)
    fn=ct.CDLL(str(LIB)).run_emp
    fn.argtypes=[ct.c_int]*4+[ct.c_void_p]*4
    fn.restype=ct.c_int
    with ExitStack() as stack:
        links={p:stack.enter_context(Link(p)) for p in PROFILES}
        write_csv(root/'calibration.csv',[dict(profile=label(p),**w.calibrate()) for p,w in links.items()])
        stats=[dict(profile=list(p),before=w.stats()) for p,w in links.items()]
        curve=Group()
        stack.callback(curve.close)
        engines={}
        for t in (1,WORKERS):
            e=AcceleratedEngine(curve,t)
            stack.callback(e.close)
            bind(e)
            engines[t]=e
        v=curve.lib.OpenSSL_version
        v.argtypes,v.restype=[ct.c_int],ct.c_char_p
        cpu=next(x.split(':',1)[1].strip() for x in Path('/proc/cpuinfo').read_text().splitlines()
                 if x.startswith('model name'))
        host=dict(os=platform.system(),release=platform.release(),arch=platform.machine(),cpu=cpu,
                  logical_cpus=os.cpu_count(),python=platform.python_version(),openssl=v(0).decode(),
                  tc=cmd('tc','-V'),transport='TCP/veth/netem',mtu=1500,reps=count,warmups=2,
                  boot=BOOT,clock='perf_counter_ns',emp_tag=TAG,tool_commit=SOURCES['emp-tool'][0],
                  ot_commit=SOURCES['emp-ot'][0],compiler=cmd('g++','-dumpfullversion'),
                  flags=' '.join(FLAGS),library_sha256=sha256(LIB.read_bytes()).hexdigest(),
                  controls='emp-only')
        print(host,flush=True)
        write_csv(root/'host.csv',[host])
        for n in ((128,4096) if quick else SIZES):
            data=[]
            plans=configs(n)
            for task in schedule(n,count):
                rep,p,slot,k,seed=task
                if slot==0:
                    inputs=fixture(n,seed)
                    if rep%8==0 and p==LAN: print('N',n,'block',rep,flush=True)
                if quick and rep==-2: print('Testing',n,label(p),k,flush=True)
                with links[p].batch() as w:
                    record=trial(fn,engines,plans,n,task,w,inputs)
                if quick and rep==-2:
                    print(record['total'],record['direction_runs'],round(record['elapsed_ns']/1e6,2),flush=True)
                if rep>=0: data.append(record)
            write_csv(root/f'trials_{n}.csv',data)
            print('N',n,'timed',len(data),flush=True)
        for r,w in zip(stats,links.values(),strict=True):
            r['after']=w.stats()
        (root/'qdisc.json').write_text(json.dumps(stats,indent=2)+'\n',encoding='utf8')


if __name__=='__main__':
    if not __debug__: raise SystemExit('Enable assertions.')
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root',type=Path)
    parser.add_argument('--quick',action='store_true')
    args=parser.parse_args()
    run(args.root,args.quick)
