"""Local, classical Fiat-Shamir replay experiment with public, deterministic coins.
The callback must restart a fixed-tape prover + verifier, receiving ONLY an oracle
query function. No system interaction, no secret input to the extractor.
"""
from dataclasses import dataclass
import random


class Collision(Exception):
    """A programmed or rewound label was already fixed outside the phase."""


class Oracle:
    def __init__(self, p, seed, entries=()):
        self.p = p
        self.rng = random.Random(seed)
        self.table = dict(entries)  # insertion order records first queries

    def ask(self, label):
        if label not in self.table:
            self.table[label] = (self.rng.getrandbits(128) if label[0] == 'pad'
                                 else self.rng.randrange(self.p))
        return self.table[label]

    def program(self, label, challenge):
        if label in self.table:
            raise Collision
        assert 0 <= challenge < self.p
        self.table[label] = challenge


@dataclass(frozen=True)
class Accepted:
    label: tuple
    challenge: int
    response: tuple


@dataclass(frozen=True)
class Result:
    records: tuple
    trials: int
    diverted: int
    rejected: int

    def complete(self, d):
        return len(self.records) == d + 1


def replay(ro, phase_start, main, restart, d, coins, limit=None):
    """Keep the main table intact. A failure returns strictly fewer than d+1 records.
    The replay callback also verifies, so a verifier-only challenge is logged.
    """
    p = ro.p
    limit = p - 1 if limit is None else limit
    if not (1 <= d < p and 0 <= limit < p):
        raise ValueError('invalid degree or cutoff')
    assert main.label[0] in ('S', 'R') and ro.table[main.label] == main.challenge
    entries = list(ro.table.items())
    pivot = next(i for i, (label, _) in enumerate(entries) if label == main.label)
    if pivot < phase_start:
        raise Collision
    step = coins.randrange(1, p)
    records = [main]
    diverted = rejected = trials = 0
    for trials in range(1, limit + 1):
        challenge = (main.challenge + trials * step) % p
        fork = Oracle(p, coins.getrandbits(256), entries[:pivot])
        fork.program(main.label, challenge)
        other = restart(fork.ask)
        if other is None:
            rejected += 1
        elif other.label != main.label:
            diverted += 1
        else:
            assert other.challenge == challenge
            records.append(other)
            if len(records) == d + 1:
                break
    assert entries == list(ro.table.items())
    assert len(records) - 1 + diverted + rejected == trials
    return Result(tuple(records), trials, diverted, rejected)


def all_sets():
    """For every acceptance set, count ALL possible starting points on the cycle.
    A nonzero step is just a reordering. Check every allowed cutoff, no floats.
    """
    sets = inequalities = tight = 0
    for p in (2, 3, 5, 7, 11, 13):
        for mask in range(1 << p):
            sets += 1
            hits = [i for i in range(p) if (mask >> i) & 1]
            k = len(hits)
            ring = hits + [i + p for i in hits]
            for d in range(1, p):
                waits = ([ring[i+d] - hits[i] for i in range(k)]
                         if k > d else [p] * k)
                total = sum(waits)
                assert total == min(d, k) * p
                counts = [0] * (p + 1)
                for w in waits:
                    counts[w] += 1
                failures = k
                for cap in range(p):
                    failures -= counts[cap]
                    assert failures * (cap + 1) <= d * p
                    inequalities += 1
                    if cap == p - 1 and k == d:
                        assert failures == d
                        tight += 1
    print(f'cycle: {sets} sets, {inequalities} cutoff checks, {tight} tight full-cycle cases')


def adaptive():
    """Several labels, adaptive suffix, repeated requests, abort and redirection."""
    def prover(ask):
        for u in range(4):
            label = ('R', u)
            x = ask(label)
            assert ask(label) == x
            if (x + ask(('aux', u, x))) % 3 == 0:
                return Accepted(label, x, (u,))
        return None

    trials = diverted = rejected = accepted = 0
    for seed in range(300):
        ro = Oracle(101, seed)
        main = prover(ro.ask)
        if not main:
            continue
        accepted += 1
        result = replay(ro, 0, main, prover, 4, random.Random(1000 + seed), 100)
        assert result.complete(4)
        assert len({v.challenge for v in result.records}) == 5
        assert prover(ro.ask) == main
        trials += result.trials
        diverted += result.diverted
        rejected += result.rejected
    assert diverted and rejected and accepted < 300
    print(f'adaptive: 300 main runs, {accepted} accepted, {trials} private trials, '
          f'{diverted} changed labels, {rejected} rejects')


def edge_cases():
    # Guessed challenge without prior query. Verification asks the synthetic query.
    ro = Oracle(7, 99)
    label = ('S', b'guess')
    def guessed(ask):
        x = ask(label)
        return Accepted(label, x, (1,)) if x == 3 else None
    # Force precisely the 1/7 event, then check the failure branch.
    ro.program(label, 3)
    main = guessed(ro.ask)
    result = replay(ro, 0, main, guessed, 1, random.Random(7))
    assert result.trials == result.rejected == 6 and not result.complete(1)
    assert replay(ro, 0, main, guessed, 1, random.Random(7), 0).trials == 0
    for method in (lambda: ro.program(label, 1),
                   lambda: replay(ro, 1, main, guessed, 1, random.Random(7))):
        try:
            method()
        except Collision:
            continue
        raise AssertionError('expected an oracle collision')
    print('edge: guessed challenge, zero budget, programming clash and pre-phase query OK')


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('Run with assertions enabled.')
    all_sets()
    adaptive()
    edge_cases()
