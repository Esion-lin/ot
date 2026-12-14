"""Differential checks for the faster schedule. Requires the compiled kernels."""
from random import Random
from paper_fast import AcceleratedEngine,BatchHashes,Hashes,fast_trial,Q
from paper_native_checks import primitives,proofs,rejected
from paper_speed import Group,TRACE,archive,bind,extension,configurations,SMALL,SIZES
from paper_workload import plans


class Replay:
    """No network timing. Check order and final-message validation."""
    def __init__(self,damage=None):
        self.next=1
        self.damage=damage

    def __call__(self,i,msg):
        assert self.next==i
        self.next+=1
        if i==3:
            if self.damage=='length': return msg[:-1]
            if self.damage=='seed': return bytes([msg[0]^1])+msg[1:]
        return msg

    def exchange(self,i,msg,prepare):
        assert i in (2,3) and callable(prepare)
        state=prepare()
        return self(i,msg),state


def hash_check():
    rng=Random(200712)
    count=0
    for item in plans().values():
        if item is None: continue
        cfg,_=item
        old,new=Hashes(cfg),BatchHashes(cfg)
        for role in ('S','R'):
            receipts=[]
            statement=rng.randbytes(88) if role=='S' else (rng.randbytes(255),rng.randbytes(160))
            for h in range(25):
                if h==10: receipts=receipts[:4]
                tup=(role,cfg.ctx(),statement,rng.randbytes(h*50),tuple(receipts),rng.randbytes(33))
                before=old(tup)
                assert new(tup)==before
                if h%4: receipts.append(before[1])
                if role=='R':
                    entry=('coeff',cfg.ctx(),before[0][0])
                    assert old(entry)==new(entry)==before[0][1:]
                count+=1
        assert old.attempts==new.attempts
    print('Proof oracle checks',count)


def native():
    C=Group()
    expected=archive()
    count=0
    try:
        for threads in (1,12):
            E=AcceleratedEngine(C,threads)
            try:
                bind(E)
                primitives(E)
                proofs(E)
                # Signed short MSM including zero, the identity and a zero result.
                pts,_=E.products([0,1,2,3,Q-1],keep=True)
                samples=[[0]*6,[10,0,10,0,0,0],[Q-1,0,3,0,2,7],[2**252,1,2**48-1,3,4,5]]
                assert E.subtract_msm(pts,samples)==E.combinations(
                    pts,[[row[0]]+[-x for x in row[1:]] for row in samples],True)
                C.reset()
                rejected(E.finish,bytes([2]),bytes(16),bytes(32))
                rejected(E.finish,b'',bytes(16),bytes(32))
                rejected(E.finish,b'0',bytes(16),bytes(31))
                for n in SMALL+SIZES:
                    cfg=configurations(n)
                    for k in [key for key in cfg if key!='li']+['csw']:
                        ref=expected[n,k,0]
                        seed=int(ref['seed_input'])
                        for async_wire in (False,True):
                            link=Replay()
                            if k=='csw':
                                got=extension(E,n,0,seed,link=link,overlap=async_wire)
                            else:
                                got=fast_trial(E,n,'short',0,seed,cfg[k],check_reference=True,
                                               link=link,overlap=async_wire)
                            assert link.next==4 and all(str(got[f])==ref[f] for f in TRACE),(threads,n,k)
                            count+=1
                for mode,spec in plans().items():
                    if not spec: continue
                    for bits in (bytes(128),bytes([1])*128):
                        kw=dict(application=(bits,bytes(4096)))
                        a=fast_trial(E,128,'short',0,441,spec,True,**kw)
                        b=fast_trial(E,128,'short',0,441,spec,True,link=Replay(),overlap=True,**kw)
                        assert a['selected']==b['selected']==bytes(2048)
                        assert all(a[f]==b[f] for f in TRACE)
                for fail in ('length','seed'):
                    rejected(lambda:extension(E,128,0,441,link=Replay(fail),overlap=True))
                    C.reset()
                rejected(lambda:fast_trial(E,128,'short',0,441,plans()['packed40'],
                                           link=Replay('length'),overlap=True))
                C.reset()
            finally:
                E.close()
    finally:
        C.close()
    print('Accelerated local and overlapped reference replays',count)


if __name__=='__main__':
    if not __debug__: raise SystemExit('Enable assertions.')
    hash_check()
    native()
