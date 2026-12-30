"""Step 8: RQ1 landscape metrics.

- registry metadata accuracy vs real go.mod (cosmos-sdk)
- staleness of the registry-recommended version vs latest release tag
- shared (third-party) forks and private replacement repositories
usage: python -I s08_landscape.py
"""
import collections
import concurrent.futures as cf
import datetime as dt
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import DERIVED, RAW, dump, load, parse, release_base, run  # noqa: E402

CORE = ('cosmos-sdk', 'cometbft', 'ibc-go', 'wasmd', 'wasmvm', 'cosmos-evm', 'go-ethereum', 'iavl')


def repo_of(mod_path):
    m = re.match(r'^(github\.com|gitlab\.com)/([^/]+)/([^/]+)', mod_path or '')
    return f'https://{m.group(1)}/{m.group(2)}/{m.group(3)}' if m else None


def norm_repo(u):
    return re.sub(r'(\.git)?/*$', '', (u or '').strip().lower().replace('http://', 'https://'))


def main():
    snap = {c['chain']: c for c in load(os.path.join(RAW, 'registry_snapshot.json'))['chains']}
    refs = {r['chain']: r for r in load(os.path.join(RAW, 'refs_resolved.json'))}
    cur = {r['chain']: r for r in load(os.path.join(DERIVED, 'deps_current.json')) if r.get('is_cosmos_sdk_app')}
    lat = {r['chain']: r for r in load(os.path.join(DERIVED, 'deps_latest.json')) if r.get('is_cosmos_sdk_app')}
    out = {}

    # ---- population funnel
    live = [c for c in snap.values() if c['status'] == 'live']
    out['funnel'] = {
        'live_mainnets': len(live),
        'with_git_repo': sum(1 for c in live if c['git_repo']),
        'repo_reachable': sum(1 for r in refs.values() if r['ls_remote_rc'] == 0),
        'recommended_ref_resolved': sum(1 for r in refs.values() if 'rec_ref' in r),
        'gomod_current': len(load(os.path.join(DERIVED, 'deps_current.json'))),
        'cosmos_sdk_apps_current': len(cur),
        'cosmos_sdk_apps_latest': len(lat),
        'current_is_fallback': collections.Counter(r.get('current_is_fallback') or 'registry_tag'
                                                   for r in cur.values()),
    }

    # ---- registry metadata vs go.mod (cosmos-sdk), only where current == registry tag
    acc = collections.Counter()
    rows = []
    for ch, r in cur.items():
        if r.get('current_is_fallback'):
            continue
        comp = r['components'].get('cosmos-sdk')
        decl = snap[ch]['declared'].get('sdk', {})
        if not comp:
            continue
        real_fork = comp['kind'].startswith('fork') or comp['kind'] == 'local'
        real_repo = norm_repo(repo_of(comp['eff_path'])) if comp['kind'].startswith('fork') else \
            'https://github.com/cosmos/cosmos-sdk'
        real_base = comp['base']
        d_ver = decl.get('version')
        d_repo = norm_repo(decl.get('repo'))
        d_tag = decl.get('tag')
        rec = {'chain': ch, 'real_kind': comp['kind'], 'real_repo': real_repo,
               'real_version': comp['eff_version'], 'real_base': real_base,
               'declared_version': d_ver, 'declared_repo': decl.get('repo'), 'declared_tag': d_tag}
        if not d_ver and not d_repo:
            rec['status'] = 'no-metadata'
        else:
            ver_ok = None
            if d_ver:
                dv = 'v' + d_ver.lstrip('v')
                ver_ok = bool(parse(dv)) and real_base is not None and \
                    release_base(dv) == real_base
            if d_repo:
                repo_ok = d_repo == real_repo
            else:
                repo_ok = None
            if real_fork and not d_repo:
                rec['status'] = 'fork-undeclared'
            elif repo_ok is False:
                rec['status'] = 'repo-mismatch'
            elif ver_ok is False:
                rec['status'] = 'version-mismatch'
            else:
                rec['status'] = 'consistent'
        acc[rec['status']] += 1
        rows.append(rec)
    out['registry_sdk_accuracy'] = dict(acc)
    dump(rows, os.path.join(DERIVED, 'registry_accuracy.json'))

    # ---- staleness: registry-recommended vs latest release
    st = collections.Counter()
    lag_days = []
    stale_rows = []
    for ch, r in cur.items():
        if r.get('current_is_fallback') or ch not in lat:
            continue
        a, b = r['sha'], lat[ch]['sha']
        if a == b:
            st['recommended_is_latest'] += 1
            continue
        ta = dt.datetime.fromisoformat(r['commit_time'].replace('Z', '+00:00'))
        tb = dt.datetime.fromisoformat(lat[ch]['commit_time'].replace('Z', '+00:00'))
        days = (tb - ta).days
        if days < 0:
            st['recommended_newer_than_latest_tag'] += 1
            continue
        st['recommended_older'] += 1
        lag_days.append(days)
        changed = [c for c in CORE if (r['components'].get(c) or {}).get('eff_version') !=
                   (lat[ch]['components'].get(c) or {}).get('eff_version')]
        stale_rows.append({'chain': ch, 'recommended': r['ref'], 'latest': lat[ch]['ref'],
                           'days_behind': days, 'core_deps_changed': changed})
    lag_days.sort()
    out['registry_staleness'] = dict(st)
    if lag_days:
        out['registry_staleness']['days_behind_median'] = lag_days[len(lag_days) // 2]
        out['registry_staleness']['days_behind_p75'] = lag_days[int(len(lag_days) * 0.75)]
        out['registry_staleness']['older_with_core_dep_change'] = sum(1 for x in stale_rows if x['core_deps_changed'])
    dump(stale_rows, os.path.join(DERIVED, 'registry_staleness.json'))

    # ---- shared forks and private replacement repositories (both views)
    users = collections.defaultdict(set)
    for view, rows_ in (('current', cur), ('latest', lat)):
        for ch, r in rows_.items():
            for comp, c in r['components'].items():
                if c['kind'].startswith('fork'):
                    users[(comp, c['eff_path'])].add(ch)
    shared = []
    for (comp, path), chs in users.items():
        owners = {ch for ch in chs}
        if len(owners) > 1:
            shared.append({'component': comp, 'fork': path, 'chains': sorted(owners)})
    shared.sort(key=lambda x: -len(x['chains']))
    out['shared_forks'] = shared

    repos = sorted({repo_of(p) for (_, p) in users if repo_of(p)})

    def probe(u):
        p = run(['git', 'ls-remote', '--heads', u + '.git'], timeout=60)
        return u, p.returncode == 0
    with cf.ThreadPoolExecutor(16) as ex:
        access = dict(ex.map(probe, repos))
    private = [u for u, ok in access.items() if not ok]
    out['fork_repos_total'] = len(repos)
    out['fork_repos_unreachable'] = private
    out['chains_depending_on_unreachable_fork'] = sorted({
        ch for (comp, p), chs in users.items() if repo_of(p) in private for ch in chs})
    dump(out, os.path.join(DERIVED, 'landscape.json'))

    f = out['funnel']
    print('funnel:', {k: v for k, v in f.items() if k != 'current_is_fallback'}, dict(f['current_is_fallback']))
    print('registry sdk metadata vs go.mod:', out['registry_sdk_accuracy'])
    print('staleness:', out['registry_staleness'])
    print('shared forks (>1 chain):')
    for s in shared[:15]:
        print(f"   {s['component']:12s} {s['fork']:45s} {len(s['chains'])} {s['chains']}")
    print(f"fork repos: {len(repos)}, unreachable: {len(private)} -> {private}")
    print('chains depending on unreachable fork repos:', out['chains_depending_on_unreachable_fork'])


if __name__ == '__main__':
    main()
