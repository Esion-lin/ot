"""Rerun one full matched block per size for both CSW and direct-OT comparisons."""
from pathlib import Path
from paper_audit import rows
from paper_baselines import co, csw
from paper_compare import plans, SIZES
from paper_experiments import Group, trial
from paper_frontier import plan, SIZES as LARGE


def replay():
    group = Group()
    try:
        for series, sizes, make in [('comparison', SIZES, plans), ('frontier', LARGE, plan)]:
            expected = {(n, mode) for n in sizes for mode in make(n)}
            count = len(expected)
            for row in rows(Path('results/unified')/series/'trials.csv'):
                if row['rep'] != '0':
                    continue
                n, mode, seed = int(row['N']), row['mode'], int(row['seed_input'])
                expected.remove((n, mode))
                if mode in ('co', 'csw'):
                    new = (co if mode == 'co' else csw)(group, n, 0, seed)
                else:
                    tag = mode if mode in ('li', 'core') else 'short'
                    new = trial(group, n, tag, 0, seed, make(n)[mode], trace=True)
                for field in ('wire_hash','out_hash','first','second','setup','total','attempts'):
                    assert str(new[field]) == row[field], (n, mode, field)
            assert not expected
            print(series, count, 'transcript and selected-output digests reproduced')
        from paper_workload import plans as controls
        from paper_garble import fixture,garble
        control=controls()
        done=set()
        for row in rows(Path('results/unified/workload/trials.csv')):
            rep,seed=int(row['rep']),int(row['seed'])
            job,mode=row['job'],row['mode']
            if rep>=2 or (job,mode,rep) in done:
                continue
            done.add((job,mode,rep))
            app=None
            if job=='eq':
                x,y=fixture(rep)
                app=x,garble(y,seed+9082200)[0]
            if mode=='csw':
                new=csw(group,128,rep,seed,application=app)
            else:
                new=trial(group,128,'short',rep,seed,control[mode],trace=True,application=app)
            for k,l in [('wire_hash','ot_digest'),('out_hash','selected_digest'),
                        ('first','first'),('second','second'),('attempts','attempts')]:
                assert str(new[k])==row[l],(job,mode,rep,k)
        assert len(done)==32
        print('workload',len(done),'serial replays, including equal and unequal circuit inputs')
    finally:
        group.close()


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('Enable assertions.')
    replay()
