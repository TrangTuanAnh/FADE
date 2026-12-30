"""Secondary, real-world check of an oracle in its normal mode (ancestry evidence ON).

A. reviewed : the 80 blind-reviewed real fork cases of s12/s14/s18 (labels proposed by a language model;
              round 1 was used to tune FADE v2, round 2 is the unbiased part).
B. pairs    : the 1,339 real (fork, advisory) pairs of s07 (label-free): verdict distribution,
              decided fraction, and per-pair verdicts so two oracles can be compared.
Only for the final report, never for selection. Reads disclosure-sensitive data from this
checkout's data/derived (not in git); writes only aggregate numbers plus per-pair verdicts.

usage: python -I bench/realworld.py --oracle <scripts dir> --out bench/out/<name>_real.json
"""
import argparse
import collections
import concurrent.futures as cf
import glob
import importlib
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
DER = os.path.join(ROOT, 'data', 'derived')
VULN_R = {'FIX_ABSENT': 'vuln', 'PARTIAL': 'vuln', 'FIX_PRESENT': 'safe', 'NOT_APPLICABLE': 'safe'}
TO_LABEL = {'UNPATCHED': 'vuln', 'PARTIAL': 'vuln', 'LIKELY_UNPATCHED': 'vuln', 'PATCHED': 'safe',
            'NOT_AFFECTED': 'safe', 'LIKELY_PATCHED': 'safe'}


def reviewed_cases():
    out = []
    for kf, rp, rnd in (('validation_key.json', 'validation_result_part*.json', 'round1'),
                        ('validation2_key.json', 'validation2_result_part*.json', 'round2')):
        res = {}
        for f in glob.glob(os.path.join(DER, rp)):
            for r in json.load(open(f, encoding='utf-8')):
                res[int(r['case'])] = r['verdict']
        for k in json.load(open(os.path.join(DER, kf), encoding='utf-8')):
            v = res.get(int(k['case']))
            if v in VULN_R:
                out.append(dict(k, truth=VULN_R[v], round=rnd))
    return out


def prf(rows):
    dec = [r for r in rows if r['label'] in ('vuln', 'safe')]
    tp = sum(1 for r in dec if r['label'] == 'vuln' and r['truth'] == 'vuln')
    fp = sum(1 for r in dec if r['label'] == 'vuln' and r['truth'] == 'safe')
    nv = sum(1 for r in rows if r['truth'] == 'vuln')
    acc = sum(1 for r in dec if r['label'] == r['truth'])
    p = tp / (tp + fp) if tp + fp else None
    rec = tp / nv if nv else None
    return {'n': len(rows), 'decided': len(dec), 'accuracy': round(acc / len(dec), 3) if dec else None,
            'precision': round(p, 3) if p is not None else None, 'recall': round(rec, 3) if rec is not None else None,
            'f1': round(2 * p * rec / (p + rec), 3) if p and rec else None,
            'C_correct_rate': round(acc / len(rows), 3) if rows else None}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--oracle', default=os.path.join(ROOT, 'scripts'))
    ap.add_argument('--out', required=True)
    ap.add_argument('--workers', type=int, default=6)
    ap.add_argument('--mode', default='full', choices=['full', 'content'],
                    help='full: normal mode; content: history evidence off (to find history/content conflicts)')
    args = ap.parse_args()
    ancestry = args.mode == 'full'
    sys.path.insert(0, os.path.abspath(args.oracle))
    ff = importlib.import_module('s07_fork_fix')
    entries = {e['id']: e for e in ff.load_entries()}
    t0 = time.time()

    def one_case(k):
        fpath, _ = k['fork'].rsplit('@', 1)
        c = {'sha': k['fork_commit'], 'ancestry_base': k.get('ancestry_base'),
             'remote': ff.remote_name(ff.fork_url(fpath))}
        ff._CFG.ancestry = ancestry
        try:
            v = ff.analyse_pair(k['repo_dir'], entries[k['advisory']], k['module'], c, {})['verdict']
        except Exception as ex:
            v = 'ERROR:' + repr(ex)[:80]
        finally:
            ff._CFG.ancestry = True
        return {'case': k['case'], 'round': k['round'], 'truth': k['truth'], 'verdict': v,
                'label': TO_LABEL.get(v, 'unknown')}

    cases = reviewed_cases()
    with cf.ThreadPoolExecutor(args.workers) as ex:
        rrows = list(ex.map(one_case, cases))
    reviewed = {rnd: prf([r for r in rrows if rnd == 'all' or r['round'] == rnd]) for rnd in ('round1', 'round2', 'all')}

    ffj = json.load(open(os.path.join(DER, 'fork_fix.json'), encoding='utf-8'))
    pairs = [p for p in ffj['pairs'] if p.get('sha') and p['sha'] != 'None']
    remotes = {k: v.get('remote') for k, v in ffj['commits'].items()}
    slug_dir = {}
    for d in ffj['deps']:
        slug_dir[d['path']] = os.path.join(ff.NET, d['slug'] + '.git')

    def one_pair(p):
        c = {'sha': p['sha'], 'ancestry_base': p['ancestry_base'] if p['ancestry_base'] != 'None' else None,
             'remote': remotes.get(f"{p['path']}|{p['fork_path']}|{p['fork_version']}")}
        ff._CFG.ancestry = ancestry
        try:
            r = ff.analyse_pair(slug_dir[p['path']], entries[p['id']], p['path'], c, sig_cache)
            v, how = r['verdict'], str(r.get('method'))[:60]
        except Exception as ex:
            v, how = 'ERROR:' + repr(ex)[:80], 'error'
        finally:
            ff._CFG.ancestry = True
        return {'key': f"{p['path']}|{p['fork_path']}|{p['fork_version']}|{p['id']}", 'verdict': v, 'method': how}

    sig_cache = {}
    with cf.ThreadPoolExecutor(args.workers) as ex:
        prows = list(ex.map(one_pair, pairs))
    dist = collections.Counter(r['verdict'] if not r['verdict'].startswith('ERROR') else 'ERROR' for r in prows)
    decided = sum(1 for r in prows if TO_LABEL.get(r['verdict']))
    res = {'meta': {'oracle_dir': os.path.abspath(args.oracle), 'wall_seconds': round(time.time() - t0, 1)},
           'reviewed': reviewed, 'reviewed_rows': rrows,
           'pairs': {'n_resolved': len(prows), 'decided': decided, 'decided_frac': round(decided / len(prows), 4),
                     'verdicts': dict(dist.most_common())},
           'pair_rows': prows}
    json.dump(res, open(args.out, 'w', encoding='utf-8', newline='\n'), indent=1)
    print(json.dumps({'reviewed': reviewed, 'pairs': res['pairs'], 'wall_s': res['meta']['wall_seconds']}, indent=1))


if __name__ == '__main__':
    main()
