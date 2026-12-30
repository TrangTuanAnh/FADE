"""Aggregate E2/E3 real-fork outputs (data/derived/s2_real_*.json) into bench/s2/results_real.json.

Sets: identity (pairs with an identity label, truth = identity label); reviewed_round1/2 (truth = blind
LLM label). Metrics per method: C, W, coverage, precision and recall of the vulnerable class, F1.
Paired differences use a cluster bootstrap over advisories (B = 10,000, as bench/analyze.py).
Only aggregate numbers are written, so the output names no fork.
usage: python -I bench/s2/aggregate_real.py
"""
import json
import os

import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
DER = os.path.join(ROOT, 'data', 'derived')
B, SEED = 10000, 20261010
ORACLES = {'FADE': 'n12_full', 'FADE+dropfix': 'dropfix_full', 'LineSig': 'm0_full',
           'LineSig + relaxed thresholds': 't0_full'}
BASELINES = ['version', 'base', 'history', 'history+patch-id', 'redebug']


def load_rows():
    per = {}
    for name, f in ORACLES.items():
        rows = json.load(open(os.path.join(DER, f's2_real_{f}.json'), encoding='utf-8'))['rows']
        per[name] = {r['key']: r for r in rows}
        for r in rows:
            r['label'] = r['oracle']
    base = json.load(open(os.path.join(DER, 's2_real_baselines.json'), encoding='utf-8'))['rows']
    for m in BASELINES:
        per[m] = {r['key']: dict(r, label=r[m]) for r in base}
    return per


def metrics(rows):
    n = len(rows)
    tp = sum(r['label'] == 'vuln' and r['truth'] == 'vuln' for r in rows)
    fp = sum(r['label'] == 'vuln' and r['truth'] == 'safe' for r in rows)
    tn = sum(r['label'] == 'safe' and r['truth'] == 'safe' for r in rows)
    fn = sum(r['label'] == 'safe' and r['truth'] == 'vuln' for r in rows)
    nv = sum(r['truth'] == 'vuln' for r in rows)
    p = tp / (tp + fp) if tp + fp else None
    rc = tp / nv if nv else None
    return {'n': n, 'decided': tp + fp + tn + fn, 'TP': tp, 'FP': fp, 'TN': tn, 'FN': fn,
            'C': round((tp + tn) / n, 4) if n else None, 'W': round((fp + fn) / n, 4) if n else None,
            'precision': round(p, 3) if p is not None else None, 'recall': round(rc, 3) if rc is not None else None,
            'f1': round(2 * p * rc / (p + rc), 3) if p and rc else None}


def paired(a_rows, b_rows):
    """Cluster bootstrap over advisories of C(b) - C(a) and W(b) - W(a) on the same items."""
    keys = sorted(a_rows)
    cl = {}
    for k in keys:
        cl.setdefault(a_rows[k]['advisory'], []).append(k)
    names = sorted(cl)
    ok = lambda r: r['label'] == r['truth']  # noqa: E731
    bad = lambda r: r['label'] in ('vuln', 'safe') and r['label'] != r['truth']  # noqa: E731
    n = np.array([len(cl[c]) for c in names], float)
    dc = np.array([sum(ok(b_rows[k]) - ok(a_rows[k]) for k in cl[c]) for c in names], float)
    dw = np.array([sum(bad(b_rows[k]) - bad(a_rows[k]) for k in cl[c]) for c in names], float)
    idx = np.random.default_rng(SEED).integers(0, len(names), size=(B, len(names)))
    out = {}
    for key, v in (('dC', dc), ('dW', dw)):
        bs = v[idx].sum(1) / n[idx].sum(1)
        out[key] = round(float(v.sum() / n.sum()), 4)
        out[key + '_ci95'] = [round(float(np.percentile(bs, 2.5)), 4), round(float(np.percentile(bs, 97.5)), 4)]
    out['advisories'] = len(names)
    out['items_changed'] = sum(1 for k in keys if a_rows[k]['label'] != b_rows[k]['label'])
    return out


def main():
    per = load_rows()
    res = {'sets': {}, 'paired': {}, 'dropfix_flips': {}}
    for s in ('identity', 'reviewed_round1', 'reviewed_round2', 'reviewed_all', 'reviewed_with_identity'):
        def pick(r):
            if s == 'reviewed_all':
                return r['set'].startswith('reviewed')
            if s == 'reviewed_with_identity':
                return r['set'].startswith('reviewed') and r.get('identity')
            return r['set'] == s
        res['sets'][s] = {m: metrics([r for r in rows.values() if pick(r)]) for m, rows in per.items()}
        sub = {m: {k: r for k, r in rows.items() if pick(r)} for m, rows in per.items()}
        res['paired'][s] = {'FADE vs LineSig': paired(sub['LineSig'], sub['FADE']),
                            'FADE vs LineSig + relaxed thresholds': paired(sub['LineSig + relaxed thresholds'],
                                                                           sub['FADE']),
                            'FADE+dropfix vs FADE': paired(sub['FADE'], sub['FADE+dropfix'])}
    fl = [k for k, r in per['FADE+dropfix'].items() if r.get('how') == 'dropped-fix']
    res['dropfix_flips'] = {'n': len(fl),
                            'by_set': {s: sum(per['FADE+dropfix'][k]['set'] == s for k in fl)
                                       for s in ('identity', 'reviewed_round1', 'reviewed_round2')},
                            'truth_of_flipped': {t: sum(per['FADE+dropfix'][k]['truth'] == t for k in fl)
                                                 for t in ('vuln', 'safe')}}
    json.dump(res, open(os.path.join(HERE, 'results_real.json'), 'w', encoding='utf-8', newline='\n'), indent=1)
    for s in ('identity', 'reviewed_all', 'reviewed_round2'):
        print('==', s)
        for m, v in res['sets'][s].items():
            print(f"  {m:30s} n={v['n']:4d} dec={v['decided']:4d} C={v['C']} W={v['W']} P={v['precision']} "
                  f"R={v['recall']} F1={v['f1']}")
        for k, v in res['paired'][s].items():
            print('   ', k, v)
    print('dropfix flips', res['dropfix_flips'])


if __name__ == '__main__':
    main()
