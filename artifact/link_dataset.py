"""Copy the dataset into the layout that the scripts in ../code expect.

The scripts read their inputs from bench/splits, bench/out, bench/s4/out, bench/data/vulndb and data/raw/vulndb,
relative to the code folder. This script copies the files there (it never overwrites a newer file of the same name).

usage: python -I artifact/link_dataset.py [--dry-run]
"""
import os
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SUB = os.path.dirname(HERE)
DS, CODE = os.path.join(SUB, 'dataset'), os.path.join(SUB, 'code')

FOLDERS = [('splits', 'bench/splits'), ('pool', 'bench'), ('vulndb', 'bench/data/vulndb'),
           ('vulndb', 'data/raw/vulndb'), ('vulndb_core', 'data/raw/vulndb'),
           ('results', 'bench/out'), ('results_s4', 'bench/s4/out')]
FILES = [('aggregates/results_s4.json', 'bench/s4'), ('aggregates/results_real_s4.json', 'bench/s4'),
         ('aggregates/results_breakdowns_s4.json', 'bench/s4')]


def main(dry):
    n = 0
    jobs = []
    for src, dst in FOLDERS:
        d = os.path.join(DS, src)
        jobs += [(os.path.join(d, f), os.path.join(CODE, dst, f)) for f in sorted(os.listdir(d))
                 if f.endswith('.json')]
    for src, dst in FILES:
        jobs.append((os.path.join(DS, src), os.path.join(CODE, dst, os.path.basename(src))))
    for src, dst in jobs:
        if os.path.exists(dst) and os.path.getmtime(dst) > os.path.getmtime(src):
            continue
        n += 1
        if not dry:
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.copy2(src, dst)
    print(('would copy' if dry else 'copied'), n, 'files into', CODE)


if __name__ == '__main__':
    main('--dry-run' in sys.argv)
