"""Step 17: evaluate fork-aware advisory derivation on deployed binaries.

E1  detection gap: official-DB findings vs derived-entry findings in forked modules
E2  precision/recall of each derivation variant against the fork-aware oracle
E3  linked-function level of vulnerable fork pairs (from .gopclntab)
E5  build info vs go.mod: do the deployed binaries contain the forks we analysed?
usage: python -I s17_binary_eval.py
"""
import collections
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import DERIVED, dump, load  # noqa: E402

POS = {'UNPATCHED', 'PARTIAL', 'LIKELY_UNPATCHED'}
NEG = {'PATCHED', 'NOT_AFFECTED', 'LIKELY_PATCHED'}


def main():
    scans = [r for r in load(os.path.join(DERIVED, 'binary_scan.json'))]
    ok = [r for r in scans if r.get('status') == 'scanned']
    deps = {r['chain']: r for r in load(os.path.join(DERIVED, 'deps_deployed.json'))}
    out = {'attempted': len(scans), 'scanned': len(ok),
           'not_scanned': dict(collections.Counter(r['status'] for r in scans if r.get('status') != 'scanned'))}

    # E5: build info vs go.mod (forked core modules)
    agree = disagree = 0
    for r in ok:
        bi = {(m['path'], m['replace']['path'], m['replace']['version']) for m in r['buildinfo'].get('replaced', [])}
        gm = {(d['path'], d.get('new_path'), d.get('new_version')) for d in deps[r['chain']].get('deps', [])
              if d['kind'].startswith('fork')}
        agree += len(gm & bi)
        disagree += len(gm - bi)
    out['E5_gomod_forks_found_in_binary'] = {'matched': agree, 'not_in_binary': disagree}

    # E1/E2 from govulncheck findings, keyed by (chain, upstream id, fork module)
    truth = {}
    for r in ok:
        for p in r.get('pairs', []):
            if 'id' in p:
                truth[(r['chain'], p['id'], p['fork_path'])] = p
    by_var = collections.defaultdict(set)
    official_in_forks = 0
    for r in ok:
        forks = {m['replace']['path'] for m in r['buildinfo'].get('replaced', [])
                 if m['replace']['path'] != m['path']}  # same-path overrides are not forks
        for f in r.get('findings', []):
            osv, mod = f['osv'], f.get('module')
            if osv.startswith('FORK-'):
                _, var, rest = osv.split('-', 2)
                upstream = rest.rsplit('-', 1)[0]
                by_var[var].add((r['chain'], upstream, mod))
            elif mod in forks:
                official_in_forks += 1
    out['E1'] = {'official_findings_in_forked_modules': official_in_forks,
                 'binaries_with_FAD_findings': len({c for c, _, _ in by_var['FAD']}),
                 'FAD_findings': len(by_var['FAD']), 'VER_findings': len(by_var['VER']),
                 'BASE_findings': len(by_var['BASE'])}
    pos = {k for k, p in truth.items() if p['verdict'] in POS}
    e2 = {}
    for var in ('VER', 'BASE', 'FAD'):
        S = by_var[var]
        tp = len(S & pos)
        fp = sum(1 for k in S if k in truth and truth[k]['verdict'] in NEG)
        unk = sum(1 for k in S if k not in truth or truth[k]['verdict'] not in POS | NEG)
        e2[var] = {'findings': len(S), 'TP': tp, 'FP': fp, 'unknown_truth': unk,
                   'precision_vs_oracle': round(tp / (tp + fp), 3) if tp + fp else None,
                   'recall_vs_oracle': round(tp / len(pos), 3) if pos else None}
    out['E2'] = e2

    # E3: linked level of oracle-positive pairs
    reach = collections.Counter(p['reach'] for k, p in truth.items() if p['verdict'] in POS)
    out['E3_positive_pairs_by_link_level'] = dict(reach)
    out['E3_chains_with_linked_vulnerable_symbol'] = sorted({k[0] for k, p in truth.items()
                                                             if p['verdict'] in POS and p['reach'] == 'SYMBOL'})
    neg_reach = collections.Counter(p['reach'] for k, p in truth.items() if p['verdict'] in NEG)
    out['E3_negative_pairs_by_link_level'] = dict(neg_reach)
    dump(out, os.path.join(DERIVED, 'binary_eval.json'))
    for k, v in out.items():
        print(f'{k}: {v}')


if __name__ == '__main__':
    main()
