"""Sensitivity of the two extraction terms, with exact integer admission tests."""
from fractions import Fraction as F
from functools import lru_cache
from math import comb,log2
from pathlib import Path
import argparse

from paper_layouts import spec
from paper_frontier import D, LE, zz
from paper_audit import rows
from paper_experiments import write_csv
from chained_ot import Config

QUERIES=(20,24,27,32,40,48)
TARGETS=(40,128)
CSW=14577

def error(q,d,t,alpha,budget):
    return min(F(1),comb(q,t)*(F(d,budget//t+1)+alpha)**t)

def scale(x):
    return round(log2(x.denominator)-log2(x.numerator),6)

@lru_cache(None)
def layers(q,d,alpha,B,a):
    # For d*q >= B+255 and q>=255, C(q,t)>=(q/t)^t suffices
    # to rule out any useful certificate in this finite search.
    if d*q>=B+255:
        return None
    for t in range(1,256):
        if error(q,d,t,alpha,B) <= F(1,2**a):
            return t
    return None

def certificate(u,k,m,r0,zpower):
    # Same z as original Packed. Bound log2(e) up and log2(z) down.
    L,z=zz(zpower)
    x=(z-1)*F(2)**(u-k)
    assert x.denominator==1
    r=max(r0,m+((m*u+160)*D+int(x)*LE+L-1)//L)
    bits=((r-m)*L-m*u*D-int(x)*LE)//D
    assert m<r<2**u and bits>=160
    return r,bits

@lru_cache(None)
def settings(a,h,policy):
    assert policy in ('frozen','layers','scaled') and a in TARGETS and h>=20
    base,meta=spec(128,8,a,'packed')
    extra=8*((h-20+7)//8) if policy=='scaled' else 0
    B=2**(32+(h-20 if policy=='scaled' else 0))
    q=2**h
    u,ks,kr,b=base.seed_bits+extra,base.k+extra,base.kr+extra,base.b+extra
    r,tb=certificate(u,kr,16,meta['r'],0 if a==40 else -2)
    if not extra:
        assert r==meta['r']
    alphas=(F(1,2**ks),F(r,2**u))
    ts,tr=(base.ts,base.tr) if policy=='frozen' else (
        layers(q,1,alphas[0],B,a),layers(q,16,alphas[1],B,a))
    record=dict(a=a,log_q=h,policy=policy,log_B=B.bit_length()-1,kS=ks,kR=kr,b=b,
                u=u,r=r,table_bits_floor=tb,tS=ts or '',tR=tr or '')
    if not ts or not tr:
        return None,dict(**record,status='no_layers',ES_bits='',ER_bits='',
                         retry_bits='',extra_B='',total_B='',saved_vs_csw_B='')
    cfg=Config(n=8,m=16,k=ks,b=b,ts=ts,tr=tr,seed_bits=u,coeff_bits=kr,retries=128)
    es=error(q,1,ts,alphas[0],B)
    er=error(q,16,tr,alphas[1],B)
    retry=tr*(1-(1-F(cfg.margin,2**b))**8)**128
    assert retry<F(1,2**128) and cfg.margin<2**b<2**255
    meets=max(es,er)<=F(1,2**a)
    assert meets or policy=='frozen'
    overhead=33*25+ts*(32+ks//8)+tr*(32+u//8+cfg.packed_size)
    return cfg,dict(**record,status='certified' if meets else 'miss',
                    ES_bits=scale(es),ER_bits=scale(er),retry_bits=scale(retry),
                    extra_B=overhead,total_B=4096+overhead,saved_vs_csw_B=CSW-4096-overhead)

def study():
    for h in QUERIES:
        for a in TARGETS:
            for p in ('frozen','layers','scaled'):
                yield settings(a,h,p)[1]

def check(root,save=False):
    data=list(study())
    file=root/'query_budget.csv'
    if save:
        root.mkdir(parents=True,exist_ok=True)
        write_csv(file,data)
    assert rows(file)==[{k:str(v) for k,v in r.items()} for r in data]
    print('Verified',len(data),'query, budget and response configurations.')
    for r in data:
        print(*(r[k] if r[k]!='' else '-' for k in ('log_q','a','policy','tS','tR','ES_bits','ER_bits','total_B','status')))

if __name__=='__main__':
    if not __debug__: raise SystemExit('Enable assertions.')
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('root',type=Path)
    ap.add_argument('--audit',action='store_true')
    args=ap.parse_args()
    check(args.root,not args.audit)
