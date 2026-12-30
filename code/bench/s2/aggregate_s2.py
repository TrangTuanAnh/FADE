"""Aggregate E1 (independent synthetic suite), E2 (dropped-fix forks) and E5 (BlockScope) into
bench/s2/results_s2.json. Reads bench/out/*.json written by bench/evaluate.py and blockscope_eval.py.
C and W carry 95% cluster-bootstrap intervals over advisories (B = 10,000, as bench/analyze.py).
usage: python -I bench/s2/aggregate_s2.py
"""
import json
import os

import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))
BENCH = os.path.dirname(HERE)
OUT = os.path.join(BENCH, 'out')
B, SEED = 10000, 20261010
E1_SPLITS = ['final_syn2', 'final_syn2_fmt', 'final_syn2_move', 'final_syn2_rename']
E1_METHODS = {'FADE': 'n12', 'LineSig': 'm0', 'LineSig + relaxed thresholds': 't0', 'PaReco-style': 'pareco',
              'ReDeBug': 'redebug'}


def load(name):
    p = os.path.join(OUT, name)
    return json.load(open(p, encoding='utf-8')) if os.path.exists(p) else None


def summ(rows, key='label'):
    cl = {}
    for r in rows:
        cl.setdefault((r['slug'], r['advisory']), []).append(r)
    names = sorted(cl)
    ok = np.array([sum(r[key] == r['truth'] for r in cl[c]) for c in names], float)
    bad = np.array([sum(r[key] in ('vuln', 'safe') and r[key] != r['truth'] for r in cl[c]) for c in names], float)
    n = np.array([len(cl[c]) for c in names], float)
    idx = np.random.default_rng(SEED).integers(0, len(names), size=(B, len(names)))
    res = {'n': int(n.sum()), 'advisories': len(names),
           'FP': sum(r[key] == 'vuln' and r['truth'] == 'safe' for r in rows),
           'FN': sum(r[key] == 'safe' and r['truth'] == 'vuln' for r in rows),
           'decided': sum(r[key] in ('vuln', 'safe') for r in rows)}
    for k, v in (('C', ok), ('W', bad)):
        bs = v[idx].sum(1) / n[idx].sum(1)
        res[k] = round(100 * v.sum() / n.sum(), 1)
        res[k + '_ci'] = [round(100 * float(np.percentile(bs, 2.5)), 1), round(100 * float(np.percentile(bs, 97.5)), 1)]
    return res


def main():
    res = {'E1': {}, 'E2': {}, 'E5': {}}
    for s in E1_SPLITS:
        res['E1'][s] = {}
        for m, f in E1_METHODS.items():
            d = load(f'{s}_{f}.json')
            if d:
                res['E1'][s][m] = summ(d['rows'])
        d = load(f'blockscope_{s}.json')
        if d:
            res['E1'][s]['BlockScope'] = summ(d['rows'])
            res['E1'][s]['BlockScope (any hunk)'] = summ(d['rows'], key='label_any')
    for s in ('late_drop', 'late_keep_fmt', 'late_keep_move', 'late',
              'final_drop', 'final_keep_fmt', 'final_keep_move'):
        res['E2'][s] = {}
        for m, f in (('FADE (locked, no rule)', 'n12'), ('registered rule (S2)', 'dropreg'),
                     ('strict rule (S2a)', 'dropstrict')):
            d = load(f'{s}_{f}_full.json')
            if d:
                res['E2'][s][m] = summ(d['rows'])
    for s in ('final', 'final_syn'):
        d = load(f'blockscope_{s}.json')
        if d:
            res['E5'][s] = {'BlockScope': summ(d['rows']), 'BlockScope (any hunk)': summ(d['rows'], key='label_any')}
    json.dump(res, open(os.path.join(HERE, 'results_s2.json'), 'w', encoding='utf-8', newline='\n'), indent=1)
    for part, block in res.items():
        for s, ms in block.items():
            print(f'== {part} {s}')
            for m, v in ms.items():
                print(f"   {m:32s} n={v['n']:4d} C={v['C']:5.1f} {v['C_ci']} W={v['W']:5.1f} {v['W_ci']} "
                      f"FP/FN={v['FP']}/{v['FN']} dec={v['decided']}")


if __name__ == '__main__':
    main()
