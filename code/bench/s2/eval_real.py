"""E2/E3: run one method over the real fork pairs that carry an identity label (E3) and over the 80
blind-reviewed pairs, and write per-pair labels.

  --method oracle     analyse_pair() of the oracle in --oracle, deployment (--mode full) or content-only
  --method baselines  version string, declared base, history only, history + patch-id, ReDeBug
                      (scripts/s18_ablation.py of the main checkout, unchanged)
Per-pair outputs name forks: they go to data/derived/s2_real_<name>.json (never commit).
usage: PROP_SCRATCH=... PROP_DATA=<main>/data python -I bench/s2/eval_real.py --method oracle \
         --oracle oracles/fade --mode full --name fade_full
"""
import argparse
import concurrent.futures as cf
import importlib
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
DER = os.path.join(ROOT, 'data', 'derived')
TO_LABEL = {'UNPATCHED': 'vuln', 'PARTIAL': 'vuln', 'LIKELY_UNPATCHED': 'vuln', 'PATCHED': 'safe',
            'NOT_AFFECTED': 'safe', 'LIKELY_PATCHED': 'safe'}


def targets(ff):
    """Identity-labelled real pairs and the 80 reviewed pairs, as s18-style case dicts."""
    idl = json.load(open(os.path.join(DER, 's2_identity_labels.json'), encoding='utf-8'))
    ffj = json.load(open(os.path.join(DER, 'fork_fix.json'), encoding='utf-8'))
    slug_of = {d['path']: d['slug'] for d in ffj['deps']}
    pairs = {f"{p['path']}|{p['fork_path']}|{p['fork_version']}|{p['id']}": p for p in ffj['pairs']}
    out = []
    for r in idl['pairs']:
        if not r['identity']:
            continue
        p = pairs[r['key']]
        out.append({'set': 'identity', 'key': r['key'], 'truth': r['identity'], 'advisory': p['id'],
                    'module': p['path'], 'fork': f"{p['fork_path']}@{p['fork_version']}", 'fork_commit': p['sha'],
                    'ancestry_base': None if p['ancestry_base'] in (None, 'None') else p['ancestry_base'],
                    'repo_dir': os.path.join(ff.NET, slug_of[p['path']] + '.git')})
    for r in idl['reviewed']:
        out.append({'set': 'reviewed_' + r['round'], 'key': f"case{r['case']}", 'truth': r['llm'],
                    'identity': r['identity'], 'advisory': r['advisory'], 'module': r['module'], 'fork': r['fork'],
                    'fork_commit': r['sha'], 'ancestry_base': None,
                    'repo_dir': os.path.join(ff.NET, r['slug'] + '.git')})
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--method', required=True, choices=['oracle', 'baselines'])
    ap.add_argument('--oracle', default=os.path.join(ROOT, 'scripts'))
    ap.add_argument('--mode', default='full', choices=['full', 'content'])
    ap.add_argument('--name', required=True)
    ap.add_argument('--workers', type=int, default=6)
    args = ap.parse_args()
    sys.path.insert(0, os.path.abspath(args.oracle))
    ff = importlib.import_module('s07_fork_fix')
    entries = {e['id']: e for e in ff.load_entries()}
    items = targets(ff)
    # the reviewed keys carry their own ancestry base
    keys = {}
    for kf in ('validation_key.json', 'validation2_key.json'):
        for k in json.load(open(os.path.join(DER, kf), encoding='utf-8')):
            keys[f"case{k['case']}"] = k.get('ancestry_base')
    for it in items:
        if it['set'].startswith('reviewed'):
            it['ancestry_base'] = keys.get(it['key'])
    t0 = time.time()
    sig_cache = {}

    def oracle(it):
        fpath, _ = it['fork'].rsplit('@', 1)
        c = {'sha': it['fork_commit'], 'ancestry_base': it['ancestry_base'],
             'remote': ff.remote_name(ff.fork_url(fpath))}
        ff._CFG.ancestry = args.mode == 'full'
        try:
            r = ff.analyse_pair(it['repo_dir'], entries[it['advisory']], it['module'], c, sig_cache)
            v, how = r['verdict'], r.get('method')
        except Exception as ex:
            v, how = 'ERROR', repr(ex)[:120]
        finally:
            ff._CFG.ancestry = True
        return {'oracle': TO_LABEL.get(v, 'unknown'), 'verdict': v, 'how': how}

    def baselines(it):
        sys.path.insert(0, os.path.join(ROOT, 'scripts'))
        s18 = importlib.import_module('s18_ablation')
        e = entries[it['advisory']]
        out = {}
        for name, fn in (('version', s18.m_version), ('base', s18.m_base),
                         ('history', lambda k, e: s18.m_ancestry(k, e, False)),
                         ('history+patch-id', lambda k, e: s18.m_ancestry(k, e, True)),
                         ('redebug', s18.m_redebug)):
            try:
                out[name] = fn(it, e)
            except Exception as ex:
                out[name] = 'unknown'
                out[name + '_error'] = repr(ex)[:120]
        return out

    fn = oracle if args.method == 'oracle' else baselines
    with cf.ThreadPoolExecutor(args.workers) as ex:
        res = list(ex.map(fn, items))
    rows = [dict({k: it[k] for k in ('set', 'key', 'truth', 'advisory', 'module')}, identity=it.get('identity'), **r)
            for it, r in zip(items, res)]
    out = {'meta': {'method': args.method, 'oracle': os.path.abspath(args.oracle), 'mode': args.mode,
                    'wall_s': round(time.time() - t0, 1)}, 'rows': rows}
    json.dump(out, open(os.path.join(DER, f's2_real_{args.name}.json'), 'w', encoding='utf-8', newline='\n'), indent=1)
    print(args.name, 'items', len(rows), 'wall_s', out['meta']['wall_s'],
          'errors', sum(1 for r in rows if r.get('verdict') == 'ERROR'))


if __name__ == '__main__':
    main()
