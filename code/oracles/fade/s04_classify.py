"""Step 4: parse go.mod files, pick each chain's app module, classify dependencies.

usage: python -I s04_classify.py
"""
import collections
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import DERIVED, RAW, dump, is_pseudo, load, parse, release_base  # noqa: E402
from gomod import parse_gomod, resolve  # noqa: E402

# Official module moves: replacing the old path with its successor is not a fork.
SUCCESSORS = {
    'github.com/tendermint/tendermint': {'github.com/cometbft/cometbft'},
    'github.com/confio/ics23/go': {'github.com/cosmos/ics23/go', 'github.com/cosmos/cosmos-sdk/ics23/go'},
    'github.com/gogo/protobuf': {'github.com/cosmos/gogoproto', 'github.com/regen-network/protobuf'},
}
# Order matters: the first pattern that matches a required module wins.
COMPONENTS = {
    'cosmos-sdk': re.compile(r'^github\.com/cosmos/cosmos-sdk$'),
    'cometbft': re.compile(r'^github\.com/(cometbft/cometbft|tendermint/tendermint)$'),
    'ibc-go': re.compile(r'^github\.com/cosmos/ibc-go(/v\d+)?$'),
    'wasmd': re.compile(r'^github\.com/CosmWasm/wasmd$'),
    'wasmvm': re.compile(r'^github\.com/CosmWasm/wasmvm(/v\d+)?$'),
    'cosmos-evm': re.compile(r'^github\.com/(cosmos/evm|evmos/evmos(/v\d+)?|evmos/ethermint|evmos/os)$'),
    'go-ethereum': re.compile(r'^github\.com/ethereum/go-ethereum$'),
    'iavl': re.compile(r'^github\.com/cosmos/iavl$'),
    'ics23': re.compile(r'^github\.com/(cosmos|confio)/ics23/go$'),
    'interchain-security': re.compile(r'^github\.com/cosmos/interchain-security(/v\d+)?$'),
}
SDK_MARKERS = ('github.com/cosmos/cosmos-sdk',)
TESTY = re.compile(r'(^|/)(tests?|e2e|interchaintest|integration|example|examples|tools?|scripts|'
                   r'contrib|third_party|simapp|docs?|proto|api|loadtest|testutil|benchmarks?|'
                   r'cosmwasm|contracts|ibc-hooks|deps|vendor|playground|devnet|localnet)(/|$)', re.I)


def org(path):
    parts = (path or '').split('/')
    return parts[1].lower() if len(parts) > 2 and parts[0] in ('github.com', 'gitlab.com') else None


def kind_of(dep):
    if 'local' in dep:
        return 'local'
    if 'new_path' in dep and dep['new_path'] != dep['path'] \
            and dep['new_path'] not in SUCCESSORS.get(dep['path'], ()):
        return 'fork-pseudo' if is_pseudo(dep['new_version']) else 'fork-tag'
    v = dep.get('new_version') or dep['version']
    if is_pseudo(v):
        return 'upstream-pseudo'
    p = parse(v)
    if p and p[3] is not None:
        return 'upstream-prerelease'
    return 'upstream-release'


# Monorepos where the heuristic picks a sibling binary (checked by hand, 09/10/2026).
MAIN_OVERRIDES = {}  # chain-specific manual go.mod overrides are withheld with the deployment data  # chain-specific manual go.mod overrides are withheld with the deployment data


def in_tree_sdk(mods, xmodules):
    """The repository *contains* the SDK instead of depending on it."""
    root = mods.get('go.mod')
    if root and root['module'] == 'github.com/cosmos/cosmos-sdk':
        return True
    return any(x.startswith('libs/cosmos-sdk/') for x in xmodules)


def pick_main(mods):
    """mods: {path: parsed}. Prefer shallow, non-test go.mod that requires cosmos-sdk."""
    cands = []
    for path, m in mods.items():
        reqs = {r['path'] for r in m['require']}
        reps = {r['old_path'] for r in m['replace']}
        has_sdk = any(s in reqs or s in reps for s in SDK_MARKERS)
        d = os.path.dirname(path)
        score = (0 if has_sdk else 1, 1 if TESTY.search(d) else 0, d.count('/') + (d != ''),
                 -len(m['require']))
        cands.append((score, path))
    cands.sort()
    best = cands[0][1] if cands else None
    has_sdk = cands and cands[0][0][0] == 0
    return best, has_sdk


def classify_view(chain, view, snap, repo=None):
    base = os.path.join(RAW, 'gomod', chain, snap['sha'][:12])
    mods = {}
    for g in snap['gomods']:
        f = os.path.join(base, g.replace('/', '__'))
        if os.path.exists(f):
            with open(f, encoding='utf-8') as fh:
                mods[g] = parse_gomod(fh.read())
    main, has_sdk = pick_main(mods)
    in_tree = in_tree_sdk(mods, snap.get('xmodules', []))
    if chain in MAIN_OVERRIDES and MAIN_OVERRIDES[chain] in mods:
        main, has_sdk = MAIN_OVERRIDES[chain], True
    elif in_tree and 'go.mod' in mods:
        main, has_sdk = 'go.mod', True
    rec = {'chain': chain, 'view': view, 'ref': snap.get('ref'), 'sha': snap['sha'],
           'commit_time': snap.get('commit_time'), 'n_gomods': len(mods), 'main_gomod': main,
           'is_cosmos_sdk_app': bool(has_sdk), 'xmodules': snap.get('xmodules', []),
           'in_tree_sdk': in_tree}
    if not main:
        return rec
    m = mods[main]
    rec['module'], rec['go'] = m['module'], m['go']
    deps = resolve(m)
    for d in deps:
        d['kind'] = kind_of(d)
    rec['deps'] = deps
    comps = {}
    repo_org = org(re.sub(r'^https?://', '', repo or ''))
    chain_org = repo_org or org(rec.get('module'))
    for name, rx in COMPONENTS.items():
        hits = [d for d in deps if rx.match(d['path'])]
        # prefer the modern path (cometbft over tendermint, cosmos over confio)
        hits.sort(key=lambda d: ('tendermint/' in d['path'] or 'confio/' in d['path'], d['indirect']))
        if hits:
            d = hits[0]
            eff_path = d.get('new_path', d['path'])
            eff_ver = d.get('new_version', d['version']) if 'local' not in d else None
            c = {'path': d['path'], 'required': d['version'], 'kind': d['kind'],
                 'eff_path': eff_path if 'local' not in d else d['local'],
                 'eff_version': eff_ver,
                 'base': release_base(eff_ver) if eff_ver else None,
                 'indirect': d['indirect']}
            if d['kind'].startswith('fork'):
                c['fork_owner'] = org(eff_path)
                c['own_fork'] = (org(eff_path) in {chain_org, org(rec.get('module'))}) if chain_org else None
            comps[name] = c
    if in_tree and 'cosmos-sdk' not in comps:  # SDK source copied into the chain repository
        comps['cosmos-sdk'] = {'path': 'github.com/cosmos/cosmos-sdk', 'required': None, 'kind': 'local',
                               'eff_path': '(in-tree copy)', 'eff_version': None, 'base': None,
                               'indirect': False, 'in_tree': True}
    rec['components'] = comps
    return rec


def main():
    manifest = load(os.path.join(RAW, 'gomod_manifest.json'))
    out = {'current': [], 'latest': [], 'deployed': []}
    for x in manifest:
        for view in ('current', 'latest', 'deployed'):
            snap = x['views'].get(view)
            if snap and snap.get('sha') and snap.get('gomods'):
                r = classify_view(x['chain'], view, snap, x.get('repo'))
                r['current_is_fallback'] = x.get('current_is_fallback')
                out[view].append(r)
    for view, rows in out.items():
        dump(rows, os.path.join(DERIVED, f'deps_{view}.json'))
    rows = [r for r in out['current'] if r['is_cosmos_sdk_app']]
    print(f"current: parsed={len(out['current'])} cosmos_sdk_apps={len(rows)}")
    for comp in COMPONENTS:
        c = collections.Counter(r['components'][comp]['kind'] for r in rows if comp in r['components'])
        print(f'  {comp:22s} n={sum(c.values()):3d} ' + ' '.join(f'{k}={v}' for k, v in sorted(c.items())))


if __name__ == '__main__':
    main()
