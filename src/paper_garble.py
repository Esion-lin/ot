"""Equality circuit workload, synthetic inputs only, no malicious 2PC claim.

The evaluator gets its actual labels through chosen-message OT. Yao-style
four-row AND tables use point-and-permute and XOR gates use a global offset.
"""
from hashlib import sha256
from random import Random

N=128
SIDE=16*N+64*(N-1)+1

def enc(x):
    return x.to_bytes(16,'big')

def pad(j,x,y):
    key=b'OT-equality-v1'+j.to_bytes(4,'big')+enc(x)+enc(y)
    return int.from_bytes(sha256(key).digest()[:16],'big')

def fixture(rep):
    rng=Random(7123925+rep)
    x=bytes(rng.getrandbits(1) for _ in range(N))
    y=bytearray(x)
    if rep%2:
        y[rng.randrange(N)]^=1
    return x,bytes(y)

def garble(y,seed):
    assert len(y)==N
    rng=Random(seed)
    delta=rng.getrandbits(128)|1
    pairs=bytearray()
    wire=bytearray()
    zeros=[]
    for bit in y:
        a,b=rng.getrandbits(128),rng.getrandbits(128)
        pairs.extend(enc(a)+enc(a^delta))
        wire.extend(enc(b^(delta*bit)))
        zeros.append(a^b^delta)  # XNOR zero label
    j=0
    while len(zeros)>1:
        parents=[]
        for left,right in zip(zeros[::2],zeros[1::2],strict=True):
            z=rng.getrandbits(128)
            table=[None]*4
            for a in (0,1):
                for b in (0,1):
                    x,y=left^(delta*a),right^(delta*b)
                    table[2*(x&1)+(y&1)]=enc(pad(j,x,y)^z^(delta*(a&b)))
            wire.extend(b''.join(table))
            parents.append(z)
            j+=1
        zeros=parents
    wire.append(zeros[0]&1)
    assert j==N-1 and len(wire)==SIDE
    return bytes(pairs),bytes(wire)

def evaluate(labels,wire):
    if len(labels)!=16*N or len(wire)!=SIDE or wire[-1]>1:
        raise ValueError('Invalid circuit or label length')
    def word(b,i):
        return int.from_bytes(b[i:i+16],'big')
    current=[word(labels,i)^word(wire,i) for i in range(0,16*N,16)]
    j=0
    while len(current)>1:
        parents=[]
        for x,y in zip(current[::2],current[1::2],strict=True):
            offset=16*N+64*j+16*(2*(x&1)+(y&1))
            parents.append(pad(j,x,y)^word(wire,offset))
            j+=1
        current=parents
    assert j==N-1
    return (current[0]&1)^wire[-1]

def chosen(x,pairs):
    return b''.join(pairs[32*i+16*b:32*i+16*b+16] for i,b in enumerate(x))

def selftest():
    for case in (bytes(N),bytes([1])*N,fixture(0)[0]):
        pairs,wire=garble(case,8001+sum(case))
        assert evaluate(chosen(case,pairs),wire)==1
        for i in range(N):
            y=bytearray(case)
            y[i]^=1
            assert evaluate(chosen(y,pairs),wire)==0
    print('Equality checks passed for three equal inputs and all 384 single-bit differences.')
