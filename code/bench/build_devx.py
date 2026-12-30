"""Build the extra development split `devx` from bench/pool_devx.json (amendment S1).

Same item rule as build_splits.py (s20 silver standard), repos disjoint from pool.json.
usage: python -I bench/build_devx.py <vulndb ID dir> [--fetch]
"""
import json
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import build_splits as b  # noqa: E402

POOL = json.load(open(os.path.join(HERE, 'pool_devx.json'), encoding='utf-8'))


def main():
    id_dir = sys.argv[1]
    main_pool = set(b.POOL['general']) | set(b.POOL['chain'])
    assert not set(POOL['repos']) & main_pool, 'devx must be disjoint from pool.json'
    if '--fetch' in sys.argv:
        for repo in POOL['repos']:
            rc, secs, err = b.fetch(b.slug(repo), f'https://github.com/{repo}.git')
            print(f'fetch {repo}: rc={rc} {secs}s {err}', flush=True)
    entries, alias = b.ext_entries(id_dir, POOL['repos'])
    vdir = os.path.join(HERE, 'data', 'vulndb')
    for e in entries:
        json.dump(e, open(os.path.join(vdir, e['id'] + '.json'), 'w', encoding='utf-8', newline='\n'),
                  indent=1, ensure_ascii=False)

    def ext_slug(p):
        import re
        m = re.match(r'^github\.com/([^/]+/[^/]+)(/v\d+)?$', p)
        if not m or m.group(1).lower() not in alias:
            return None
        s = b.slug(alias[m.group(1).lower()])
        return s if os.path.isdir(os.path.join(b.ff.NET, s + '.git')) else None
    items = b.items_for(entries, ext_slug)
    for it in items:
        it['entry_dir'] = 'bench/data/vulndb'
    rng = random.Random(POOL['seed'])
    by_repo, out, man = {}, [], {'repos': {}}
    for it in items:
        by_repo.setdefault(it['slug'], []).append(it)
    for sl in sorted(by_repo):
        advs = sorted({it['advisory'] for it in by_repo[sl]})
        keep = set(rng.sample(advs, min(len(advs), POOL['max_advisories_per_repo'])))
        out += [it for it in by_repo[sl] if it['advisory'] in keep]
        man['repos'][sl] = {'advisories_with_items': len(advs), 'kept': len(keep),
                            'items': sum(1 for it in by_repo[sl] if it['advisory'] in keep)}
    path = os.path.join(HERE, 'splits', 'devx.json')
    json.dump(out, open(path, 'w', encoding='utf-8', newline='\n'), indent=0, ensure_ascii=False)
    man['devx'] = {'items': len(out), 'advisories': len({(r['slug'], r['advisory']) for r in out}),
                   'vuln': sum(r['truth'] == 'vuln' for r in out), 'safe': sum(r['truth'] == 'safe' for r in out),
                   'sha256': b.sha256(path)}
    json.dump(man, open(os.path.join(HERE, 'splits', 'MANIFEST_devx.json'), 'w', encoding='utf-8', newline='\n'),
              indent=1)
    print(json.dumps(man, indent=1))


if __name__ == '__main__':
    main()
