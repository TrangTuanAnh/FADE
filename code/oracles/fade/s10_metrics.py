"""Step 10: join fork-aware verdicts with chains/views; confusion vs version-based policies.

usage: python -I s10_metrics.py [fork_fix.json ...]
"""
import collections
import datetime as dt
import glob
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import DERIVED, RAW, compare, dump, load, parse  # noqa: E402

FAMILY = [
    ('cosmos-sdk', r'^github\.com/cosmos/cosmos-sdk$'),
    ('cometbft', r'^github\.com/(cometbft/cometbft|tendermint/tendermint)$'),
    ('ibc-go', r'^github\.com/cosmos/ibc-go(/v\d+)?$'),
    ('wasmd', r'^github\.com/CosmWasm/wasmd$'),
    ('cosmos-evm', r'^github\.com/(cosmos/evm|evmos/(evmos(/v\d+)?|ethermint))$'),
]
POS = {'UNPATCHED', 'PARTIAL', 'LIKELY_UNPATCHED'}   # fix (fully) absent
NEG = {'PATCHED', 'NOT_AFFECTED', 'LIKELY_PATCHED'}   # fix present or not applicable
CONCLUSIVE = {'PATCHED', 'UNPATCHED', 'NOT_AFFECTED'}
NOW = dt.datetime(2026, 10, 9, tzinfo=dt.timezone.utc)


def fam(path):
    for name, rx in FAMILY:
        if re.match(rx, path):
            return name
    return None


def entry(entry_id):
    for d in ('vulndb', 'supplementary'):
        p = os.path.join(RAW, d, f'{entry_id}.json')
        if os.path.exists(p):
            return load(p)
    return {}


def published(entry_id):
    return entry(entry_id).get('published')


def relabel(p):
    """NOT_AFFECTED because the fork descends from a fixed release -> PATCHED."""
    if p['verdict'] != 'NOT_AFFECTED' or not p.get('ancestry_base'):
        return p['verdict'], p['method']
    base = parse(p['ancestry_base'])
    for a in entry(p['id']).get('affected', []):
        if a['package']['name'] != p['path']:
            continue
        for r in a.get('ranges', []):
            for ev in r.get('events', []):
                f = ev.get('fixed')
                if f and parse('v' + f)[:2] == base[:2] and compare('v' + f, p['ancestry_base']) <= 0:
                    return 'PATCHED', 'ancestry-base-includes-fixed-release'
    return p['verdict'], p['method']


def main(files):
    pairs, deps = [], []
    for f in files:
        d = load(f)
        pairs += d['pairs']
        deps += d['deps']
    for p in pairs:
        p['verdict'], p['method'] = relabel(p)
    verdict = {(p['fork_path'], p['fork_version'], p['id']): p for p in pairs}
    vf = {}
    for view in ('current', 'latest', 'deployed'):
        for x in load(os.path.join(DERIVED, f'version_findings_{view}.json')):
            vf[(view, x['chain'], x['path'], x['id'])] = x
    rows = []
    seen = set()
    for d in deps:
        key = (d['view'], d['chain'], d['path'])
        if key in seen:
            continue
        seen.add(key)
        for (fp, fv, aid), p in verdict.items():
            if fp != d['eff_path'] or fv != d['eff_version'] or p['path'] != d['path']:
                continue
            x = vf.get((d['view'], d['chain'], d['path'], aid), {})
            rows.append({'view': d['view'], 'chain': d['chain'], 'family': fam(d['path']),
                         'fork': fp, 'fork_version': fv, 'id': aid, 'verdict': p['verdict'],
                         'method': p['method'], 'ancestry_base': p.get('ancestry_base'),
                         'govulncheck': False,
                         'version_policy': bool(x.get('version')),
                         'base_policy': bool(x.get('base_policy')),
                         'published': published(aid)})
    dump(rows, os.path.join(DERIVED, 'fork_pairs_by_chain.json'))

    out = {}
    for view in ('current', 'latest', 'deployed'):
        R = [r for r in rows if r['view'] == view]
        res = {'pairs': len(R), 'chains': len({r['chain'] for r in R}),
               'verdicts': dict(collections.Counter(r['verdict'] for r in R))}
        for pol in ('govulncheck', 'version_policy', 'base_policy'):
            C = [r for r in R if r['verdict'] in CONCLUSIVE]
            tp = sum(1 for r in C if r[pol] and r['verdict'] == 'UNPATCHED')
            fp = sum(1 for r in C if r[pol] and r['verdict'] != 'UNPATCHED')
            fn = sum(1 for r in C if not r[pol] and r['verdict'] == 'UNPATCHED')
            tn = sum(1 for r in C if not r[pol] and r['verdict'] != 'UNPATCHED')
            res[pol] = {'TP': tp, 'FP': fp, 'FN': fn, 'TN': tn,
                        'precision': round(tp / (tp + fp), 3) if tp + fp else None,
                        'recall': round(tp / (tp + fn), 3) if tp + fn else None}
        unp = [r for r in R if r['verdict'] == 'UNPATCHED']
        res['chains_with_unpatched'] = len({r['chain'] for r in unp})
        res['unpatched_by_family'] = dict(collections.Counter(r['family'] for r in unp))
        ages = []
        for r in unp:
            if r['published']:
                t = dt.datetime.fromisoformat(r['published'].replace('Z', '+00:00'))
                ages.append((NOW - t).days)
        ages.sort()
        if ages:
            res['unpatched_age_days'] = {'median': ages[len(ages) // 2], 'max': ages[-1],
                                         'min': ages[0]}
        res['by_family'] = {}
        for f in sorted({r['family'] for r in R}):
            FR = [r for r in R if r['family'] == f]
            res['by_family'][f] = dict(collections.Counter(r['verdict'] for r in FR))
        out[view] = res
        print(f"\n[{view}] fork (chain,advisory) pairs={res['pairs']} chains={res['chains']}")
        print('  verdicts:', res['verdicts'])
        for pol in ('govulncheck', 'version_policy', 'base_policy'):
            print(f'  {pol:15s}', res[pol])
        print('  chains with >=1 UNPATCHED:', res['chains_with_unpatched'], res['unpatched_by_family'],
              res.get('unpatched_age_days'))
        for f, c in res['by_family'].items():
            print(f'    {f:11s}', c)
    dump(out, os.path.join(DERIVED, 'metrics_fork_pairs.json'))


if __name__ == '__main__':
    main(sys.argv[1:] or sorted(glob.glob(os.path.join(DERIVED, 'fork_fix.json'))))
