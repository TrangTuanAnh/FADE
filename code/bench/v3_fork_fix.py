"""Re-run the real-world fork analysis (s07 pairs) with the locked v3 oracle (normal mode).

Writes a fork_fix.json with the same structure as data/derived/fork_fix.json (deps, commits,
pairs with verdict/method and the oracle record fields) so that s15/s16/s17/s19 can be re-run
on v3 verdicts with PROP_DATA pointing at a separate data copy.
usage: python -I bench/v3_fork_fix.py <oracle scripts dir> <out fork_fix.json>
"""
import concurrent.futures as cf
import importlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)


def main():
    oracle, out = os.path.abspath(sys.argv[1]), sys.argv[2]
    sys.path.insert(0, oracle)
    ff = importlib.import_module('s07_fork_fix')
    src = json.load(open(os.path.join(ROOT, 'data', 'derived', 'fork_fix.json'), encoding='utf-8'))
    entries = {e['id']: e for e in ff.load_entries()}
    slug_of = {d['path']: d['slug'] for d in src['deps']}
    caches = {}

    def one(p):
        q = dict(p)
        if not p.get('sha') or p['sha'] == 'None':
            return q  # unresolved fork commit: unchanged (UNKNOWN)
        key3 = f"{p['path']}|{p['fork_path']}|{p['fork_version']}"
        c = {'sha': p['sha'], 'ancestry_base': p['ancestry_base'] if p['ancestry_base'] != 'None' else None,
             'remote': (src['commits'].get(key3) or {}).get('remote')}
        repo = os.path.join(ff.NET, slug_of[p['path']] + '.git')
        for k in [k for k in q if k not in ('path', 'fork_path', 'fork_version', 'id', 'sha', 'ancestry_base',
                                            'resolved_by')]:
            del q[k]
        try:
            q.update(ff.analyse_pair(repo, entries[p['id']], p['path'], c, caches.setdefault(p['path'], {})))
        except Exception as ex:
            q.update(verdict='UNKNOWN', method=f'error: {ex!r}'[:200])
        return json.loads(json.dumps(q, default=str))

    with cf.ThreadPoolExecutor(6) as ex:
        pairs = list(ex.map(one, src['pairs']))
    os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
    json.dump({'deps': src['deps'], 'commits': src['commits'], 'pairs': pairs,
               'oracle': {'dir': oracle, 'note': 'v3 = tag locked-n12'}},
              open(out, 'w', encoding='utf-8', newline='\n'), indent=1, ensure_ascii=False)
    import collections
    print(collections.Counter(p['verdict'] for p in pairs))


if __name__ == '__main__':
    main()
