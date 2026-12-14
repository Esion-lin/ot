"""Local deterministic research fixtures, not for deployment. Requires assertions.
No secrets, network or external state. The replay callback receives only ask().
"""
from dataclasses import dataclass
from random import Random
from collections import Counter

from active_ot_checks import frame, lin, number
from ot_replay_checks import (Group, Q, point, points, enc_points, fields, decode, fixture,
                              s_reconstruct, pack, unpack, ideal_reply, encrypt,
                              known_point, cross_table, pad_label, list_test)

@dataclass(frozen=True)
class Config:
    n: int = 8
    m: int = 16
    ts: int = 4
    tr: int = 6
    k: int = 40
    b: int = 56
    sid: bytes = b'test'
    retries: int = 16
    seed_bits: int = 0  # zero keeps the original point encoding
    coeff_bits: int = 0
    positions: int = 0  # zero uses the full rectangle and the original domain

    @property
    def kr(self):
        return self.coeff_bits or self.k

    @property
    def head(self):
        return self.seed_bits//8 if self.seed_bits else 33

    def ctx(self):
        args = (self.n,self.m,self.ts,self.tr,self.k,self.b,256,self.retries,128)
        if self.positions or self.b%8:
            assert self.seed_bits and 0 <= self.positions <= self.n*self.m
            return frame(b'PF-chain-P256-v6',self.sid,*(number(x) for x in
                         (*args,self.seed_bits,self.kr,self.positions or self.n*self.m)))
        if self.seed_bits:
            return frame(b'PF-chain-P256-v5', self.sid, *(number(x) for x in
                         (*args,self.seed_bits,self.kr)))
        return frame(b'PF-chain-P256-v4', self.sid, *(number(x) for x in args))

    @property
    def margin(self):
        return self.m*((1<<self.kr)-1)

    @property
    def packed_size(self):
        return (self.n*self.b+7)//8

    def short_encode(self,values):
        assert len(values)==self.n and all(self.margin<=x<1<<self.b for x in values)
        word=0
        for x in values:
            word=(word<<self.b)|x
        return word.to_bytes(self.packed_size,'big')

    def short_decode(self,data):
        word=int.from_bytes(data,'big')
        if len(data)!=self.packed_size or word>>(self.n*self.b):
            raise ValueError('non-canonical short vector')
        mask=(1<<self.b)-1
        xs=tuple((word>>(i*self.b))&mask for i in reversed(range(self.n)))
        if min(xs)<self.margin:
            raise ValueError('response outside interval')
        return xs


class Tape:
    def __init__(self, cfg, seed, prefix=(), coeff_cache=None):
        self.cfg, self.rng, self.table = cfg,Random(seed),dict(prefix)
        # This one random function is shared across all continuations, without
        # exposing any private query history. Proof and pad tables stay local.
        self.coeff_cache = {} if coeff_cache is None else coeff_cache
        for key, value in self.table.items():
            if key[0]=='coeff':
                assert self.coeff_cache.setdefault(key,value)==value

    def ask(self, label):
        if label not in self.table:
            if label[0] == 'pad':
                value = self.rng.getrandbits(128)
            elif label[0] == 'coeff':
                if label not in self.coeff_cache:
                    self.coeff_cache[label] = tuple(self.rng.getrandbits(self.cfg.kr)
                                                    for _ in range(self.cfg.m))
                value = self.coeff_cache[label]
            elif label[0] == 'R' and self.cfg.seed_bits:
                # Record the pivot FIRST, then atomically expand in the shared
                # table. Earlier entries survive a private restart, later ones do not.
                self.table[label] = None
                e = self.rng.getrandbits(self.cfg.seed_bits)
                nu = self.rng.getrandbits(256)
                c = self.ask(('coeff',self.cfg.ctx(),e))
                value = ((e,*c),nu)
            else:
                assert label[0] in ('S','R')
                dim = 1 if label[0] == 'S' else self.cfg.m
                value = (tuple(self.rng.getrandbits(self.cfg.k) for _ in range(dim)),
                         self.rng.getrandbits(256))
            self.table[label] = value
        return self.table[label]


class Chain:
    """For one fixed public statement. Link labels bind the complete prefix."""
    def __init__(self,C,cfg,bases,m1=None,D=None,*,_encoded=None):
        self.C, self.cfg, self.bases, self.D = C,cfg,bases,D
        assert cfg.k%8==0 and cfg.margin < 1<<cfg.b < Q
        assert cfg.seed_bits%8 == 0 and (cfg.seed_bits or cfg.kr==cfg.k)
        self.sender = m1 is None
        # Internal native path only: bytes just produced by the encoder or
        # consumed by a successful canonical decode of these exact points.
        if _encoded is not None and len(_encoded)!=33*len(bases if self.sender else D):
            raise ValueError('wrong encoded statement length')
        if self.sender:
            self.header = ('S',cfg.ctx(),enc_points(C,bases) if _encoded is None else _encoded)
            self.width,self.degree,self.count = 32+cfg.k//8,1,cfg.ts
        else:
            self.header = ('R',cfg.ctx(),(m1,enc_points(C,D) if _encoded is None else _encoded))
            self.width,self.degree,self.count = cfg.head+32+cfg.packed_size,cfg.m,cfg.tr

    def key(self,prefix,receipts,commit):
        assert len(prefix) == self.width*len(receipts)
        return self.header+(prefix,tuple(receipts),commit)

    def read_z(self,link):
        if self.cfg.b%8:
            h=self.cfg.head
            return fields(link[h:h+32])+self.cfg.short_decode(link[h+32:])
        h,step = self.cfg.head,self.cfg.b//8
        z = fields(link[h:h+32]) + tuple(int.from_bytes(link[i:i+step],'big')
                                         for i in range(h+32,len(link),step))
        if len(z)!=self.cfg.n+1 or min(z[1:]) < self.cfg.margin:
            raise ValueError('response outside interval')
        return z

    def commit(self,link,ask=None,known=None):
        if len(link)!=self.width:
            raise ValueError('size')
        if self.sender:
            z, = fields(link[-32:])
            e = int.from_bytes(link[:-32],'big')
            return enc_points(self.C,s_reconstruct(self.C,self.bases,e,z))
        if self.cfg.seed_bits:
            e = int.from_bytes(link[:self.cfg.head],'big')
            if known is None:
                c = ask(('coeff',self.cfg.ctx(),e))
            else:
                if e != known[0]:
                    raise ValueError('seed mismatch')
                c = known[1:]
            z = self.read_z(link)
            return point(self.C,self.C.minus(lin(self.C,z,self.bases),lin(self.C,c,self.D)))
        decode(self.C,link[:33],True)
        return link[:33]

    def response(self,link,challenge):
        """Returns one verified response or raises ValueError."""
        if self.sender:
            if challenge[0] != int.from_bytes(link[:-32],'big'):
                raise ValueError('wrong challenge')
            return fields(link[-32:])
        z = self.read_z(link)
        if self.cfg.seed_bits:
            if challenge[0] != int.from_bytes(link[:self.cfg.head],'big'):
                raise ValueError('wrong seed')
            return z  # A was already reconstructed from these responses and G(e).
        a = decode(self.C,link[:33],True)
        expected = self.C.add(a,lin(self.C,challenge,self.D))
        if not self.C.same(lin(self.C,z,self.bases),expected):
            raise ValueError('invalid representation')
        return z

    def verify(self,proof,ask):
        if proof is None or len(proof)!=self.width*self.count:
            return None
        receipts, records = [],[]
        try:
            for pos in range(0,len(proof),self.width):
                link = proof[pos:pos+self.width]
                label = self.key(proof[:pos],receipts,self.commit(link,ask=ask))
                c,tag = ask(label)
                records.append((label,c[-self.degree:],self.response(link,c)))
                receipts.append(tag)
            return records
        except ValueError:
            return None

    def observe(self,pivot,child,answer):
        """Can a child query supply a valid response even if the prover aborts?"""
        if child[:3]!=self.header or len(child)!=6:
            return None
        prefix,tags = pivot[3:5]
        wire,chain = child[3:5]
        if len(wire)!=len(prefix)+self.width or not wire.startswith(prefix):
            return None
        c,tag = answer
        if chain != tags+(tag,):
            return None
        link = wire[-self.width:]
        try:
            if self.commit(link,known=c) == pivot[5]:
                return self.response(link,c)
        except ValueError:
            pass
        return None

    def simulate_sender(self,ro,rng):
        assert self.sender
        proof,tags = b'',()
        for _ in range(self.count):
            c,z,tag = rng.getrandbits(self.cfg.k),rng.randrange(Q),rng.getrandbits(256)
            link = c.to_bytes(self.cfg.k//8,'big')+number(z)
            label = self.key(proof,tags,self.commit(link))
            assert label not in ro.table
            ro.table[label] = ((c,),tag)
            proof,tags = proof+link,tags+(tag,)
        return proof

    def fixed_tape(self,seed,witness,filters=None,forced_reject=False):
        """Return a restartable prover. S supplies s, R a list of openings."""
        cfg,C = self.cfg,self.C
        def run(ask):
            rng,proof,tags = Random(seed),b'',()
            for depth in range(self.count):
                if self.sender:
                    t = rng.randrange(Q)
                    A = enc_points(C,[C.mul(t,g) for g in self.bases[1:]])
                    (c,),tag = ask(self.key(proof,tags,A))
                    link = c.to_bytes(cfg.k//8,'big')+number((t+c*witness)%Q)
                else:
                    for attempt in range(cfg.retries):
                        t = [rng.randrange(Q)]+[rng.getrandbits(cfg.b) for _ in range(cfg.n)]
                        if forced_reject and attempt == 0:
                            t[1] = (1<<cfg.b)-1
                        A = point(C,lin(C,t,self.bases))
                        c,tag = ask(self.key(proof,tags,A))
                        head = A
                        if cfg.seed_bits:
                            head = c[0].to_bytes(cfg.head,'big')
                            c = c[1:]
                        z = [v+sum(x*w[i] for x,w in zip(c,witness,strict=True))
                             for i,v in enumerate(t)]
                        if all(cfg.margin <= y < 1<<cfg.b for y in z[1:]):
                            short=(cfg.short_encode(z[1:]) if cfg.b%8 else
                                   b''.join(y.to_bytes(cfg.b//8,'big') for y in z[1:]))
                            link = head+number(z[0]%Q)+short
                            break
                    else:
                        return None
                if filters and depth in filters:
                    mask,target = filters[depth]
                    if tag & mask != target:
                        return None
                proof,tags = proof+link,tags+(tag,)
            return proof
        return run


def insert(matrix,c,z):
    """Incremental row reduction over F_p of [1 | c | z]."""
    row = [1,*c,*z]
    for j,r in sorted(matrix.items()):
        if row[j]:
            row = [(x-row[j]*y)%Q for x,y in zip(row,r,strict=True)]
    pivot = next((j for j,x in enumerate(row[:1+len(c)]) if x),None)
    if pivot is None:
        return False
    scale = pow(row[pivot],-1,Q)
    row = [x*scale%Q for x in row]
    for j,r in list(matrix.items()):
        if r[pivot]:
            matrix[j] = [(x-r[pivot]*y)%Q for x,y in zip(r,row,strict=True)]
    matrix[pivot] = row
    return True


def replay(chain,ro,start,records,prover,cap,coins,stats):
    # Main table and public inputs only. No witness argument or access to prover state.
    entries = list(ro.table.items())
    idx = {key:i for i,(key,_) in enumerate(entries)}
    order = [idx[label] for label,_,_ in records]
    if min(order)<start or order!=sorted(set(order)):
        stats['order_abort'] += 1
        return None
    d = chain.degree
    for depth,(label,c,z) in enumerate(records):
        basis = {}
        insert(basis,c,z)
        for _ in range(cap):
            stats['forks'] += 1
            branch = Tape(chain.cfg,coins.getrandbits(256),entries[:order[depth]],ro.coeff_cache)
            # Draw a fresh, independent answer pair, *with* replacement.
            answer = branch.ask(label)
            seen = None
            def observe(query):
                nonlocal seen
                if seen is None:
                    seen = chain.observe(label,query,answer)
                return branch.ask(query)
            reply = prover(observe)
            verified = chain.verify(reply,observe)
            if seen is not None and verified is None:
                stats['prefix_only'] += 1
            if seen is None and verified:
                seen = next((r for key,_,r in verified if key==label),None)
            if seen is not None:
                insert(basis,answer[0][-d:],seen)
            if len(basis)==d+1:
                assert entries == list(ro.table.items())
                stats['link_'+str(depth+1)] += 1
                return [basis[j][d+1:] for j in range(1,d+1)]
        stats['spent_links'] += 1
    return None


def run(C,cfg,seed,mode,stats):
    rng = Random(seed)
    bases,secret,h,Y,messages = fixture(C,cfg,rng)
    P,*B = bases
    public = enc_points(C,bases)
    assert all(C.same(x,y) for x,y in zip(bases,points(C,public,False)))
    ro = Tape(cfg,rng.getrandbits(256))
    s = Chain(C,cfg,bases)
    if mode=='S':
        proof = s.fixed_tape(100*seed,secret)(ro.ask)
    else:
        proof = s.simulate_sender(ro,rng)
    valid = s.verify(proof,ro.ask)
    assert valid
    m1 = public+proof
    if mode=='S':
        result = replay(s,ro,0,valid,s.fixed_tape(100*seed,secret),8,rng,stats)
        assert result and result[0][0]==secret
        assert all(C.same(C.mul(result[0][0]+i,b),P) for i,b in enumerate(B))
    rows = [[rng.randrange(Q)]+[rng.getrandbits(1) for _ in B] for _ in range(cfg.m)]
    if mode=='mixed':
        for j,row in enumerate(rows):
            row[1+j%cfg.n] = 2
    if mode=='zero':
        rows = [[0]*(cfg.n+1) for _ in rows]
    if mode=='retry':
        for row in rows:
            row[1] = 1
    if mode=='S':
        real = rows
        rows = [[(x[0]+sum(v*pow(secret+i,-1,Q) for i,v in enumerate(x[1:])))%Q]
                +[0]*cfg.n for x in real]
    D = [lin(C,w,bases) for w in rows]
    desc = enc_points(C,D)
    r = Chain(C,cfg,bases,m1,D)
    start = len(ro.table)
    base_prover = r.fixed_tape(seed,rows,forced_reject=mode=='retry')
    if mode=='zero' and not cfg.seed_bits:
        z = [0]+[cfg.margin]*cfg.n
        link = point(C,lin(C,z,bases))+number(0)+b''.join(x.to_bytes(cfg.b//8,'big') for x in z[1:])
        prover = lambda ask: link*cfg.tr
    elif mode in ('drop','late','timeout'):
        # Condition on a rare successful main run by calibrating a public
        # test filter on a copy. Not used to estimate real success probability.
        pilot = Tape(cfg,0,ro.table.items())
        pilot.rng.setstate(ro.rng.getstate())
        candidate = base_prover(pilot.ask)
        tags = [pilot.table[key][1] for key,_,_ in r.verify(candidate,pilot.ask)]
        assert len(tags)==cfg.tr
        chosen = {'drop':[cfg.tr-1], 'late':[0], 'timeout':range(cfg.tr)}[mode]
        prover = r.fixed_tape(seed,rows,filters={i:((1<<64)-1,tags[i]%(1<<64)) for i in chosen})
    else:
        prover = base_prover
    pi = prover(ro.ask)
    if mode=='zero' and not cfg.seed_bits:
        assert len(ro.table)==start
    if mode=='retry':
        assert sum(key[0]=='R' for key in list(ro.table)[start:]) >= 2*cfg.tr
    accepted = r.verify(pi,ro.ask)
    assert accepted
    m2 = desc+pi
    assert len(m1)==33*(cfg.n+1)+(32+cfg.k//8)*cfg.ts
    assert len(m2)==33*cfg.m+(32+cfg.head+cfg.packed_size)*cfg.tr
    if cfg==Config():
        assert (len(m1),len(m2))==(445,1254)
    if mode=='S':
        # Reconstruct a compatible mask in the honest box for each true opening.
        for label,c,z in accepted:
            t = [v-sum(y*w[k] for y,w in zip(c,real)) for k,v in enumerate(z)]
            assert all(0<=x<1<<cfg.b for x in t[1:])
            assert point(C,lin(C,t,bases))==label[-1]
        # Treat the supplied random strings as arbitrary final ciphertexts.
        bank = encrypt(C,cfg,m1,m2,bases,D,result[0][0],messages,ro.ask)
        table = cross_table(C,B,'raw')[1]
        for j,w in enumerate(real,1):
            for i,x in enumerate(w[1:]):
                K = known_point(C,B,table,w,i)
                z = ro.ask(pad_label(cfg,m1,m2,i,j,x,point(C,K)))
                assert messages[i,j,x]^z == bank[i,j,x]
                stats['S_outputs'] += 1
    else:
        local = Counter()
        extracted = replay(r,ro,start,accepted,prover,cfg.m+3,rng,local)
        stats.update(local)
        if mode=='timeout':
            assert extracted is None and local['forks']==cfg.tr*(cfg.m+3)
            stats['timeout'] += 1
            C.reset()
            return
        if mode=='late':
            assert local['link_2']==1 and local['spent_links']==1
        if mode=='drop':
            assert local['prefix_only']>=cfg.m
        assert extracted==rows
        assert all(C.same(lin(C,w,bases),d) for w,d in zip(extracted,D,strict=True))
        # Force an impossible ordering as a unit test of the guard.
        order = dict(ro.table)
        a = order.pop(accepted[0][0])
        order[accepted[0][0]] = a
        bad_ro = Tape(cfg,0,order.items())
        guard = Counter()
        assert replay(r,bad_ro,start,accepted,prover,1,rng,guard) is None
        assert guard['order_abort']==1
        stats['order_guard'] += 1
        calls = []
        def request(bits):
            assert not calls and len(bits)==cfg.n*cfg.m
            calls.append(bits)
            return {pos:messages[(*pos,b)] for pos,b in bits.items()}
        out = ideal_reply(C,cfg,m1,m2,B,extracted,request,ro.ask,rng)
        assert len(calls)==1 and unpack(cfg,pack(cfg,out))==out
        assert not list_test(C,cfg,m1,m2,B,extracted,h,Y,ro.table)
        bp = int(rows[0][1+h]==0)
        W = C.minus(C.mul(pow(secret+h,-1,Q),D[0]),C.mul(bp,Y))
        positive = pad_label(cfg,m1,m2,h,1,bp,point(C,W))
        assert list_test(C,cfg,m1,m2,B,extracted,h,Y,[positive])
        actual = encrypt(C,cfg,m1,m2,bases,D,secret,messages,ro.ask)
        for (i,j,b),msg in actual.items():
            if rows[j-1][i+1]==b:
                assert out[i,j,b]==msg
                stats['R_outputs'] += 1
        stats['ideal_batches'] += 1
    assert s.verify(proof[:-1],ro.ask) is None
    assert r.verify(pi[:-1],ro.ask) is None
    h = cfg.head
    assert r.verify(pi[:h+32]+bytes(cfg.b//8)+pi[h+32+cfg.b//8:],ro.ask) is None
    assert r.verify(pi[:h]+Q.to_bytes(32,'big')+pi[h+32:],ro.ask) is None
    assert r.verify(bytes([pi[0]^128])+pi[1:],ro.ask) is None
    stats[mode] += 1
    C.reset()


def main():
    stats = Counter()
    C = Group()
    try:
        for n,m in ((2,3),(4,8),(8,16)):
            cfg = Config(n=n,m=m)
            for i,mode in enumerate(('S','plain','mixed','zero','retry','drop','late','timeout')):
                run(C,cfg,100*n+i,mode,stats)
    finally:
        C.close()
    # Explicit dependent but distinct vectors. Independence, not distinctness, is required.
    mat = {}
    assert insert(mat,(0,0),(0,))
    assert insert(mat,(1,1),(1,))
    assert not insert(mat,(2,2),(2,))
    assert insert(mat,(1,0),(1,))
    print('P-256 assertions passed',dict(stats))
    print('128 x 128-bit OT: 445 + 1254 + 4096 = 5795 bytes')


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('Enable assertions.')
    main()
