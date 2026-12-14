"""Paired single-worker chosen-message trials with EMP, fresh and reused sessions."""
from contextlib import ExitStack
import argparse, ctypes as ct, json, os, platform, socket, struct
from hashlib import sha256
from pathlib import Path
from random import Random
from threading import Thread
from time import perf_counter_ns as clock

from paper_emp import fixture, PROFILES
from paper_emp_build import SERIES, TAG, SOURCES, FLAGS
from paper_link import Link, receive, cmd
from paper_network import configs, label, Group, write_csv, fast_trial, BOOT
from paper_performance import AcceleratedEngine, mode

EMP=('emp-csw','emp-iknp','emp-ss4','emp-ss8','ferret','silent')
OURS=('40','128')
ALL=EMP+OURS
SIZES=(128,512,1024,2048,4096,8192,16384,65536)

class BulkLink(Link):
    """Keep one worker per role. Let the sender drain large replies concurrently."""
    def exchange(self,i,msg,prepare):
        if len(msg)<192*1024:
            return super().exchange(i,msg,prepare)
        assert i==3 and len(self.spans)==2 and prepare
        a,b=self.ends
        start=clock()
        errors=[]
        def push():
            try: a.sendall(msg)
            except Exception as e: errors.append(e)
        t=Thread(target=push)
        t.start()
        try:
            ready=prepare()
            data=receive(b,len(msg))
        finally:
            t.join()
        if errors: raise errors[0]
        self.spans.append(clock()-start)
        return data,ready

def native():
    f=ct.CDLL(str(SERIES)).run_series
    f.argtypes=[ct.c_int]*5+[ct.c_void_p]*4
    f.restype=ct.c_int
    return f

def measure(f,pool,plans,wire,n,rep,method,seeds,inputs):
    batch=len(seeds)
    if method in EMP:
        a,b=wire.ends
        for sock in (a,b):
            sock.setblocking(True)
            for opt in (socket.SO_RCVTIMEO,socket.SO_SNDTIMEO):
                sock.setsockopt(socket.SOL_SOCKET,opt,struct.pack('ll',90,0))
        bits,pairs,expected=(b''.join(x) for x in zip(*inputs))
        stats=(ct.c_uint64*(3*batch))()
        out=ct.create_string_buffer(16*n*batch)
        start=clock()
        rc=f(EMP.index(method),a.fileno(),b.fileno(),n,batch,bits,pairs,out,stats)
        end=clock()-start
        assert rc==0,(rc,n,method)
        assert out.raw==expected,(n,method)
        prev=(0,0,0)
        for i in range(batch):
            now=tuple(stats[3*i:3*i+3])
            sent,back,ns=(x-y for x,y in zip(now,prev))
            yield sent,back,ns,end if i==batch-1 else 0
            prev=now
    else:
        records=[]
        start=clock()
        for seed,(bits,pairs,expected) in zip(seeds,inputs,strict=True):
            wire.spans=[]
            t=clock()
            r=fast_trial(pool,n,'short',rep,seed,plans[mode(n,method)],
                         link=wire,application=(bits,pairs),overlap=True)
            ns=clock()-t
            assert r['selected']==expected and len(wire.spans)==3
            records.append((r['total']-r['second'],r['second'],ns))
        end=clock()-start
        for i,r in enumerate(records):
            yield *r,end if i==batch-1 else 0

def environment(stack):
    f=native()
    c=Group()
    stack.callback(c.close)
    pool=AcceleratedEngine(c,1)
    stack.callback(pool.close)
    v=c.lib.OpenSSL_version
    v.argtypes,v.restype=[ct.c_int],ct.c_char_p
    cpu=next(x.split(':',1)[1].strip() for x in Path('/proc/cpuinfo').read_text().splitlines()
             if x.startswith('model name'))
    host=dict(os=platform.system(),release=platform.release(),arch=platform.machine(),cpu=cpu,
              logical_cpus=os.cpu_count(),python=platform.python_version(),openssl=v(0).decode(),
              tc=cmd('tc','-V'),transport='TCP/veth/netem',mtu=1500,workers=1,
              boot=BOOT,clock='perf_counter_ns',emp_tag=TAG,tool_commit=SOURCES['emp-tool'][0],
              ot_commit=SOURCES['emp-ot'][0],compiler=cmd('g++','-dumpfullversion'),
              flags=' '.join(FLAGS),library_sha256=sha256(SERIES.read_bytes()).hexdigest())
    return f,pool,host

def probe():
    with ExitStack() as stack:
        f,pool,host=environment(stack)
        for profile in PROFILES:
            link=stack.enter_context(BulkLink(profile))
            for n,batch,methods in ((128,3,ALL),(65536,1,('40','128','ferret','silent'))):
                plans=configs(n)
                seeds=list(range(99320,99320+batch))
                inputs=[fixture(n,s) for s in seeds]
                for k in methods:
                    with link.batch() as w:
                        values=list(measure(f,pool,plans,w,n,0,k,seeds,inputs))
                    print(label(profile),n,k,[(x+y,round(z/1e6,1),round(t/1e6,1)) for x,y,z,t in values],flush=True)


REPS=7
WARMUPS=1
CALLS={128:65,4096:5}

def schedule(n,quick=False):
    rng=Random(8172350+n)
    count=2 if quick else REPS
    batch=2 if quick else CALLS.get(n,1)
    for rep in range(-WARMUPS,count):
        links=list(PROFILES)
        rng.shuffle(links)
        seeds=[510000000+n*10000+(rep+WARMUPS)*256+i for i in range(batch)]
        for p in links:
            tasks=list(ALL)
            rng.shuffle(tasks)
            for slot,k in enumerate(tasks):
                yield rep,p,slot,k,seeds

def run(root,quick=False):
    root.mkdir(parents=True,exist_ok=True)
    if any(root.iterdir()): raise FileExistsError(root)
    with ExitStack() as stack:
        f,pool,host=environment(stack)
        links={p:stack.enter_context(BulkLink(p)) for p in PROFILES}
        write_csv(root/'host.csv',[dict(**host,reps=2 if quick else REPS,warmups=WARMUPS,
                                        adapter_sha256=sha256(Path(__file__).with_name('paper_emp_series.cpp').read_bytes()).hexdigest())])
        write_csv(root/'calibration.csv',[dict(profile=label(p),**v.calibrate()) for p,v in links.items()])
        stats=[dict(profile=list(p),before=v.stats()) for p,v in links.items()]
        for n in ((128,) if quick else SIZES):
            plans=configs(n)
            print('Starting',n,flush=True)
            data=[]
            for rep,p,slot,k,seeds in schedule(n,quick):
                if slot==0:
                    inputs=[fixture(n,s) for s in seeds]
                    print('N',n,'block',rep,label(p),flush=True)
                with links[p].batch() as w:
                    values=list(measure(f,pool,plans,w,n,rep,k,seeds,inputs))
                for call,(seed,inp,obs) in enumerate(zip(seeds,inputs,values,strict=True),1):
                    sent,back,ns,full=obs
                    assert sent>0 and back>0 and ns>0
                    if rep>=0:
                        data.append(dict(N=n,rep=rep,profile=label(p),slot=slot,mode=k,
                                         call=call,seed_input=seed,sent=sent,reverse=back,total=sent+back,
                                         elapsed_ns=ns,session_ns=full,out_hash=sha256(inp[2]).hexdigest()))
            write_csv(root/f'trials_{n}.csv',data)
            for item,v in zip(stats,links.values(),strict=True):
                item['after']=v.stats()
            (root/'qdisc.json').write_text(json.dumps(stats,indent=2)+'\n',encoding='utf8')
            print('Completed',n,len(data),'calls',flush=True)

if __name__=='__main__':
    if not __debug__: raise SystemExit('Enable assertions.')
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument('root',type=Path)
    cli.add_argument('--quick',action='store_true')
    args=cli.parse_args()
    run(args.root,args.quick)
