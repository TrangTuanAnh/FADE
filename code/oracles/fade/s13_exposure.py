"""Step 13: exposure of deployed binaries to fixed advisories in Cosmos core modules.

visible : upstream dependency on an affected version (govulncheck would report it)
hidden  : forked dependency whose pinned commit lacks the fix (fork-aware verdict)
Module-level: an advisory counts even if the vulnerable package may be unused.
usage: python -I s13_exposure.py
"""
import collections
import datetime as dt
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import DERIVED, dump, load  # noqa: E402

CORE = re.compile(r'^(github\.com/cosmos/cosmos-sdk|github\.com/(cometbft/cometbft|tendermint/tendermint)|'
                  r'github\.com/cosmos/ibc-go(/v\d+)?|github\.com/CosmWasm/(wasmd|wasmvm(/v\d+)?)|'
                  r'github\.com/(cosmos/evm|evmos/(evmos(/v\d+)?|ethermint)))$')
NOW = dt.datetime(2026, 10, 9, tzinfo=dt.timezone.utc)


def age(pub):
    if not pub:
        return None
    return (NOW - dt.datetime.fromisoformat(pub.replace('Z', '+00:00'))).days


def main():
    view = 'deployed'
    apps = {r['chain'] for r in load(os.path.join(DERIVED, f'deps_{view}.json')) if r.get('is_cosmos_sdk_app')}
    vf = [x for x in load(os.path.join(DERIVED, f'version_findings_{view}.json'))
          if x['has_fix'] and not x['blind'] and CORE.match(x['path'])]
    vis = [x for x in vf if x['govulncheck']]
    gap = [x for x in vf if x['version'] and not x['govulncheck']]  # advisory missing from the DB
    hid = [x for x in load(os.path.join(DERIVED, 'fork_pairs_by_chain.json'))
           if x['view'] == view and x['verdict'] in ('UNPATCHED', 'PARTIAL')]
    per = collections.defaultdict(lambda: {'visible': set(), 'hidden': set(), 'partial': set(),
                                           'db_gap': set()})
    ages = {'visible': {}, 'hidden': {}}
    for x in vis:
        per[x['chain']]['visible'].add(x['id'])
        ages['visible'][(x['chain'], x['id'])] = age(x['published'])
    for x in gap:
        per[x['chain']]['db_gap'].add(x['id'])
    for x in hid:
        per[x['chain']]['partial' if x['verdict'] == 'PARTIAL' else 'hidden'].add(x['id'])
        if x['verdict'] == 'UNPATCHED':
            ages['hidden'][(x['chain'], x['id'])] = age(x['published'])
    ages = {k: list(v.values()) for k, v in ages.items()}
    rows = [{'chain': c, **{k: sorted(v) for k, v in d.items()}} for c, d in sorted(per.items())]
    dump(rows, os.path.join(DERIVED, 'exposure_deployed.json'))
    n_vis = sum(1 for r in rows if r['visible'])
    n_hid = sum(1 for r in rows if r['hidden'])
    n_only_hid = sum(1 for r in rows if r['hidden'] and not r['visible'])
    n_gap = sum(1 for r in rows if r['db_gap'])
    print(f'deployed Cosmos SDK apps analysed: {len(apps)}')
    print(f'  chains with >=1 visible (govulncheck-detectable) core advisory: {n_vis}')
    print(f'  chains with >=1 hidden (fork, fix absent) core advisory     : {n_hid} '
          f'(of which no visible finding at all: {n_only_hid})')
    print(f'  chains exposed to an advisory missing from the DB (version-affected, not reported): {n_gap} '
          f"{[r['chain'] for r in rows if r['db_gap']]}")
    for k, a in ages.items():
        a = sorted(x for x in a if x is not None)
        if a:
            print(f'  {k} advisory age days: median={a[len(a)//2]} p75={a[int(len(a)*.75)]} max={a[-1]} n={len(a)}')
    c = collections.Counter(i for r in rows for i in r['visible'])
    print('  most common visible advisories:', c.most_common(8))
    c = collections.Counter(i for r in rows for i in r['hidden'])
    print('  most common hidden advisories :', c.most_common(8))


if __name__ == '__main__':
    main()
