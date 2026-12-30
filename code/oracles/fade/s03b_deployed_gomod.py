"""Step 3b: add a 'deployed' view (version reported by live RPC nodes) to the go.mod manifest.

usage: python -I s03b_deployed_gomod.py
"""
import concurrent.futures as cf
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import RAW, dump, load  # noqa: E402
from s03_gomod import ensure_repo, fetch, snapshot  # noqa: E402


def main():
    manifest = load(os.path.join(RAW, 'gomod_manifest.json'))
    deployed = {r['chain']: r for r in load(os.path.join(RAW, 'deployed_versions.json'))}
    outdir = os.path.join(RAW, 'gomod')
    by_chain = {m['chain']: m for m in manifest}

    def work(m):
        dep = deployed.get(m['chain'], {})
        if dep.get('deployed_ref_kind') not in ('tag', 'tag+commits') or m.get('error'):
            return m['chain'], None
        tag = dep['deployed_ref']
        for v in m['views'].values():  # reuse an identical snapshot when possible
            if v.get('kind') == 'tag' and v.get('ref') == tag and v.get('sha'):
                return m['chain'], dict(v, reported=dep['deployed_version'],
                                        exact=dep['deployed_ref_kind'] == 'tag')
        d = ensure_repo(m['chain'], m['repo'])
        sha, err = fetch(d, 'tag', tag)
        if not sha:
            return m['chain'], {'kind': 'tag', 'ref': tag, 'error': err}
        snap = snapshot(m['chain'], d, sha, outdir)
        return m['chain'], dict(snap, kind='tag', ref=tag, reported=dep['deployed_version'],
                                exact=dep['deployed_ref_kind'] == 'tag')

    with cf.ThreadPoolExecutor(8) as ex:
        for chain, view in ex.map(work, manifest):
            if view:
                by_chain[chain]['views']['deployed'] = view
    dump(manifest, os.path.join(RAW, 'gomod_manifest.json'))
    n = sum(1 for m in manifest if m['views'].get('deployed', {}).get('gomods'))
    print(f'deployed view with go.mod: {n}')


if __name__ == '__main__':
    main()
