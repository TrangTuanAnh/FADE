"""Step 1: live Cosmos mainnets from a chain-registry checkout.

usage: python -I s01_inventory.py <chain-registry-dir>
"""
import glob
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import RAW, dump, load, run  # noqa: E402

COMPONENTS = ('sdk', 'consensus', 'ibc', 'cosmwasm')


def component(cb, key):
    c = cb.get(key) or {}
    return {k: c.get(k) for k in ('type', 'version', 'repo', 'tag') if c.get(k)}


def main(reg):
    head = run(['git', 'log', '-1', '--format=%H %cI'], cwd=reg, check=True).stdout.split()
    chains = []
    for path in sorted(glob.glob(os.path.join(reg, '*', 'chain.json'))):
        name = os.path.basename(os.path.dirname(path))
        if name.startswith('_'):
            continue
        d = load(path)
        if d.get('network_type') != 'mainnet' or d.get('chain_type') != 'cosmos':
            continue
        cb = d.get('codebase') or {}
        rec = {
            'chain': name,
            'chain_id': d.get('chain_id'),
            'pretty_name': d.get('pretty_name'),
            'status': d.get('status'),
            'git_repo': (cb.get('git_repo') or '').strip(),
            'recommended_version': cb.get('recommended_version'),
            'tag': cb.get('tag'),
            'declared': {k: component(cb, k) for k in COMPONENTS},
        }
        vpath = os.path.join(os.path.dirname(path), 'versions.json')
        if os.path.exists(vpath):
            hist = []
            for v in load(vpath).get('versions', []):
                hist.append({'name': v.get('name'), 'tag': v.get('tag'),
                             'recommended_version': v.get('recommended_version'),
                             'height': v.get('height'),
                             'sdk': component(v, 'sdk')})
            rec['history'] = hist
        chains.append(rec)
    out = {'registry_commit': head[0], 'registry_commit_time': head[1],
           'n_mainnets': len(chains),
           'n_live': sum(c['status'] == 'live' for c in chains),
           'chains': chains}
    dump(out, os.path.join(RAW, 'registry_snapshot.json'))
    print(f"mainnets={out['n_mainnets']} live={out['n_live']} "
          f"live_with_repo={sum(1 for c in chains if c['status']=='live' and c['git_repo'])}")


if __name__ == '__main__':
    main(sys.argv[1])
