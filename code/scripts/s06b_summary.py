"""Step 6b: per-component summary of version-based findings (advisories with a fix only)."""
import collections
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import DERIVED, dump, load  # noqa: E402

FAMILIES = [
    ('cosmos-sdk', r'^(github\.com/cosmos/cosmos-sdk|cosmossdk\.io/.*)$'),
    ('cometbft', r'^github\.com/(cometbft/cometbft|tendermint/tendermint)$'),
    ('ibc-go', r'^github\.com/cosmos/ibc-go(/v\d+)?$'),
    ('cosmwasm', r'^github\.com/CosmWasm/(wasmd|wasmvm(/v\d+)?)$'),
    ('cosmos-evm', r'^github\.com/(cosmos/evm|evmos/(evmos(/v\d+)?|ethermint))$'),
    ('go-ethereum', r'^github\.com/ethereum/go-ethereum$'),
]


def main():
    out = {}
    for view in ('current', 'latest', 'deployed'):
        rows = load(os.path.join(DERIVED, f'deps_{view}.json'))
        apps = {r['chain'] for r in rows if r.get('is_cosmos_sdk_app')}
        f = [x for x in load(os.path.join(DERIVED, f'version_findings_{view}.json')) if x['has_fix']]
        res = {}
        for fam, rx in FAMILIES:
            rxc = re.compile(rx)
            ff = [x for x in f if rxc.match(x['path'])]
            users = {(r['chain']) for r in rows if r.get('is_cosmos_sdk_app')
                     for d in r.get('deps', []) if rxc.match(d['path'])}
            forked = {(r['chain']) for r in rows if r.get('is_cosmos_sdk_app')
                      for d in r.get('deps', []) if rxc.match(d['path'])
                      and d['kind'] in ('fork-tag', 'fork-pseudo', 'local')}
            blind = [x for x in ff if x['blind']]
            res[fam] = {
                'chains_using': len(users),
                'chains_forked': len(forked),
                'advisories_in_db': len({x['id'] for x in ff}),
                'gv_flagged_chains': len({x['chain'] for x in ff if x['govulncheck']}),
                'gv_flagged_pairs': len({(x['chain'], x['id']) for x in ff if x['govulncheck']}),
                'hidden_pairs_version': len({(x['chain'], x['id']) for x in blind if x['version']}),
                'hidden_pairs_base': len({(x['chain'], x['id']) for x in blind if x['base_policy']}),
                'hidden_chains_version': len({x['chain'] for x in blind if x['version']}),
                'hidden_chains_base': len({x['chain'] for x in blind if x['base_policy']}),
                'policy_disagree_pairs': len({(x['chain'], x['id']) for x in blind
                                              if bool(x['version']) != bool(x['base_policy'])}),
            }
        out[view] = {'apps': len(apps), 'families': res}
        print(f'\n[{view}] Cosmos SDK apps = {len(apps)}')
        print(f"{'family':12s} {'use':>4s} {'fork':>4s} {'adv':>4s} | {'gv chains':>9s} {'gv pairs':>8s} | "
              f"{'hid(ver)':>8s} {'hid(base)':>9s} {'ch(ver)':>7s} {'ch(base)':>8s} {'disagree':>8s}")
        for fam, s in res.items():
            print(f"{fam:12s} {s['chains_using']:4d} {s['chains_forked']:4d} {s['advisories_in_db']:4d} | "
                  f"{s['gv_flagged_chains']:9d} {s['gv_flagged_pairs']:8d} | {s['hidden_pairs_version']:8d} "
                  f"{s['hidden_pairs_base']:9d} {s['hidden_chains_version']:7d} {s['hidden_chains_base']:8d} "
                  f"{s['policy_disagree_pairs']:8d}")
    dump(out, os.path.join(DERIVED, 'summary_version.json'))


if __name__ == '__main__':
    main()
