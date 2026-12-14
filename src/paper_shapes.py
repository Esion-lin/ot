"""Exact rectangles for 128 transfers. Paired, local test data only."""
from collections import defaultdict
from fractions import Fraction
from math import log2, e
from pathlib import Path
from random import Random
from statistics import median, quantiles
import argparse
import sys

from chained_ot import Config, Group
from paper_experiments import trial, write_csv
from paper_audit import minimum, rows as read_rows


def specification(n, goal):
    m = 128//n
    U = 2**40
    def tail(r):
        return (r-m)*(30-log2(e*(U-m)/(r-m))) - m*log2(e*U/m)
    r = next(r for r in range(3584, U, 256) if tail(r) >= 160)
    ts, es = minimum(1, Fraction(1, 2**32), 2**32, goal)
    tr, er = minimum(m, Fraction(r, U), 2**32, goal)
    cfg = Config(n=n, m=m, k=32, coeff_bits=30, b=40, seed_bits=40,
                 ts=ts, tr=tr, retries=48)
    accept = (1-Fraction(cfg.margin, 1 << cfg.b))**n
    fail = tr*(1-accept)**48
    assert fail < Fraction(1, 2**128)
    return cfg, dict(goal=goal, r=r, tS=ts, tR=tr, J=48, ESbits=es,
                     ERbits=er, tablebits=tail(r), accept=float(accept),
                     retrybits=log2(fail.denominator)-log2(fail.numerator))


def analyze(rows):
    groups = defaultdict(list)
    values = {}
    for row in rows:
        n, m, goal, rep = (int(row[k]) for k in ("n", "m", "goal", "rep"))
        assert int(row["seed_input"]) == 59900300+rep and n*m == 128
        a = 33*(n+1)+36*int(row["tS"])
        b = 33*m+(37+5*n)*int(row["tR"])
        assert [int(row[k]) for k in ("first","second","setup","total")] == [a,b,a+b,a+b+4096]
        groups[goal,n].append(row)
        assert (goal,n,rep) not in values
        values[goal,n,rep] = float(row["elapsed_ms"])
    result = []
    reps = len(groups[40,1])
    assert len(groups) == 16
    for goal,n in sorted(groups):
        cfg, par = specification(n, goal)
        group = groups[goal,n]
        assert sorted(int(row["rep"]) for row in group) == list(range(reps))
        for row in group:
            assert all(float(row[k]) == v for k,v in par.items())
            assert cfg.tr <= int(row["attempts"]) <= cfg.tr*cfg.retries
        data = [values[goal,n,i] for i in range(reps)]
        lo, mid, hi = quantiles(data,method="inclusive")
        result.append(dict(goal=goal,n=n,m=128//n,r=par["r"],tS=cfg.ts,tR=cfg.tr,
            bytes=int(group[0]["setup"]),ms=round(mid,4),q1=round(lo,4),q3=round(hi,4),
            attempts=sum(int(row["attempts"]) for row in group)))
    rng = Random(60239)
    paired = []
    for a,n,b,m in [(40,8,40,1),(128,8,128,1),(128,8,40,8),(40,8,40,16),(128,8,128,16)]:
        diff = [values[a,n,i]-values[b,m,i] for i in range(reps)]
        samples = [median(rng.choices(diff,k=reps)) for _ in range(10000)]
        bounds = quantiles(samples, n=1000, method="inclusive")
        paired.append(dict(left_goal=a,left_n=n,right_goal=b,right_n=m,
                           delta=median(diff),lo=bounds[24],hi=bounds[974]))
    return result, paired


def run(folder, reps):
    specs = {(g,n):specification(n,g) for g in (40,128) for n in (1,2,4,8,16,32,64,128)}
    order = list(specs)
    shuffle = Random(87113)
    C = Group()
    rows = []
    try:
        for rep in range(-2,reps):
            shuffle.shuffle(order)
            for goal,n in order:
                row = trial(C,128,"short",rep,59900300+rep,specs[goal,n])
                if rep >= 0:
                    rows.append(row)
    finally:
        C.close()
    stats, paired = analyze(rows)
    folder.mkdir(parents=True, exist_ok=True)
    for name,data in [("shapes.csv",rows),("rectangles.csv",stats),("shape_pairs.csv",paired)]:
        write_csv(folder/name,data)
    print(len(rows),"batches,",len(rows)*128,"selected outputs checked")
    for r in stats + paired:
        print(*r.values())


def audit(folder):
    data = read_rows(folder/"shapes.csv")
    stats, paired = analyze(data)
    for name, records in [("rectangles.csv", stats), ("shape_pairs.csv", paired)]:
        expected = [{k: str(v) for k, v in r.items()} for r in records]
        assert expected == read_rows(folder/name), name
    print("Checked",len(data),"batches and",128*len(data),"recorded positions.")
    print("Checked all byte counts, bounds, quartiles and paired bootstrap intervals.")


if __name__ == "__main__":
    if not __debug__:
        sys.exit("Enable assertions.")
    cli=argparse.ArgumentParser()
    cli.add_argument("folder", type=Path)
    cli.add_argument("--reps", type=int, default=32)
    cli.add_argument("--audit", action="store_true", help="check saved records without rerunning OpenSSL")
    opt=cli.parse_args()
    if opt.audit:
        audit(opt.folder)
    else:
        run(opt.folder,opt.reps)
