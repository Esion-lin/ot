"""Recompute the communication and parameter tables from the submission CSVs.
Uses only the Python standard library, including exact rational budget tests.
"""
from collections import defaultdict
from csv import DictReader, DictWriter
from fractions import Fraction
from math import comb, log2, isclose
from pathlib import Path
from statistics import median, quantiles
import argparse


def rows(path):
    with path.open(encoding="utf-8", newline="") as stream:
        return list(DictReader(stream))


def term(t, d, alpha, budget):
    return min(1, comb(2**20, t) * (Fraction(d, budget//t+1) + alpha)**t)


def minimum(d, alpha, budget, goal):
    for t in range(1, 256):
        val = term(t, d, alpha, budget)
        if val <= Fraction(1, 1 << goal):
            return t, round(log2(val.denominator)-log2(val.numerator), 4)
    raise ValueError("Increase search interval")


def sensitivity():
    # Fixed 8 x 16 Short encoding, only the two layer counts change.
    ok = (1 - Fraction(16*(2**30-1), 2**40))**8
    for bits in (28, 32, 36, 40):
        for goal in (40, 64, 80, 128):
            ts, es = minimum(1, Fraction(1, 2**32), 1 << bits, goal)
            tr, er = minimum(16, Fraction(3584, 2**40), 1 << bits, goal)
            retry = tr * (1-ok)**48
            assert retry <= Fraction(1, 2**128)
            yield dict(log2_budget=bits, goal=goal, tS=ts, tR=tr,
                       ESbits=es, ERbits=er, overhead=825+36*ts+77*tr,
                       retrybits=round(log2(retry.denominator)-log2(retry.numerator), 4))


def check(folder):
    raw = rows(folder/"batches.csv")
    groups = defaultdict(list)
    pairs = {}
    selected = 0
    for r in raw:
        N, n, m, rep = (int(r[k]) for k in ("N", "n", "m", "rep"))
        mode = r["mode"]
        assert N == n*m and int(r["seed_input"]) == 2026121300+1000*N+rep
        a, b = 33*(3*n if mode == "li" else n+1), 33*m
        if mode not in ("li", "core"):
            width, seed, ks, tr = (int(r[k]) for k in ("b", "seed", "kS", "tR"))
            a += 4*(32+ks//8)
            b += tr*(32+n*width//8+(seed//8 or 33))
            assert tr <= int(r["attempts"]) <= tr*int(r["J"])
        assert (a, b, a+b, a+b+32*N) == tuple(int(r[k]) for k in ("first", "second", "setup", "total"))
        elapsed = float(r["elapsed_ms"])
        assert isclose(elapsed, sum(float(r[k]) for k in ("S1_ms", "R2_ms", "S3_ms", "Rout_ms")))
        groups[N, mode].append(r)
        assert (N, mode, rep) not in pairs
        pairs[N, mode, rep] = elapsed
        selected += N
    summaries = rows(folder/"summary.csv")
    assert len(groups) == len(summaries) == 18
    for s in summaries:
        g = groups[int(s["N"]), s["mode"]]
        assert len(g) == int(s["count"])
        assert {int(r["rep"]) for r in g} == set(range(len(g)))
        assert all(r["total"] == s["total"] and r["setup"] == s["setup"] for r in g)
        assert sum(int(r["attempts"]) for r in g) == int(s["attempts"])
        q = quantiles([float(r["elapsed_ms"]) for r in g], method="inclusive")
        assert [round(x, 4) for x in q] == [float(s[k]) for k in ("q1","ms","q3")]
    for c in rows(folder/"paired.csv"):
        N = int(c["N"])
        delta = median(pairs[N, c["left"], i]-pairs[N, c["right"], i] for i in range(int(c["runs"])))
        assert isclose(float(c["delta"]), delta)
    print(len(raw), "batches,", selected, "selected outputs in the recorded runs")
    prefix = rows(folder/"prefix.csv")
    counts = {k: sum(int(r[k]) for r in prefix) for k in prefix[0] if k != "run"}
    assert all(int(r["prefix_partial"]) <= int(r["prefix_trials"]) <= 120 and
               int(r["final_partial"]) == 0 and int(r["final_trials"]) <= 120 for r in prefix)
    print(len(prefix), "conditioned starts", counts)
    for arm in ("prefix", "final"):
        print(arm, "median", median(int(r[arm+"_trials"]) for r in prefix))
    if len(raw) == 576 and len(prefix) == 32:
        assert selected == 285696
        assert counts == dict(main_attempts=219, prefix_ok=32, prefix_trials=532,
                              prefix_partial=440, final_ok=0, final_trials=3840, final_partial=0)
    print("Checked lengths, quartiles, paired medians and trial totals.")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Enable assertions.")
    cli = argparse.ArgumentParser()
    cli.add_argument("folder", type=Path)
    opt = cli.parse_args()
    check(opt.folder)
    data = list(sensitivity())
    target = opt.folder/"sensitivity.csv"
    if target.exists():
        assert rows(target) == [{k: str(v) for k, v in r.items()} for r in data]
    else:
        with target.open("x", encoding="utf-8", newline="") as stream:
            writer = DictWriter(stream, fieldnames=list(data[0]))
            writer.writeheader()
            writer.writerows(data)
    print("Budget grid verified in", target)
