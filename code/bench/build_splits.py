"""Build the frozen silver-standard splits (dev / gate / final).

dev   : the Cosmos silver standard of s20_silver.py (same item rule, same repos).
gate  : general Go repos from bench/pool.json, random half (seed in pool.json).
final : the other half of the general repos + every blockchain/Cosmos-ecosystem repo.

Item rule (identical to s20): for every advisory with a fix on release line L, the last
`per_side` upstream releases on L before the fix are 'vuln' and the first `per_side` after it
are 'safe' (database ranges decide; the fix tag and its predecessor, which FADE calibrates on,
are excluded). External repos are capped at `max_advisories_per_repo` advisories (seeded sample).

usage: python -I bench/build_splits.py <vulndb ID dir> [--fetch]
"""
import functools
import hashlib
import json
import os
import random
import re
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), 'scripts'))
from common import compare, parse  # noqa: E402
import s07_fork_fix as ff  # noqa: E402
from s06_version_match import affected  # noqa: E402

POOL = json.load(open(os.path.join(HERE, 'pool.json'), encoding='utf-8'))
DEV_MODULES = {  # s20_silver.MODULES
    r'^github\.com/cosmos/cosmos-sdk$': 'cosmos_cosmos-sdk',
    r'^github\.com/cometbft/cometbft$': 'cometbft_cometbft',
    r'^github\.com/cosmos/ibc-go(/v\d+)?$': 'cosmos_ibc-go',
    r'^github\.com/CosmWasm/wasmd$': 'CosmWasm_wasmd',
    r'^github\.com/cosmos/evm$': 'cosmos_evm',
}


def slug(repo):
    return repo.replace('/', '_')


def major_of(path):
    m = re.search(r'/v(\d+)$', path)
    return int(m.group(1)) if m else None


def items_for(entries, path_to_slug, special_ibc=False):
    """s20_silver.items() generalised to a module-path -> repo-slug mapping."""
    out = []
    for e in entries:
        for a in e['affected']:
            path = a['package']['name']
            sl = path_to_slug(path)
            if not sl:
                continue
            repo = os.path.join(ff.NET, sl + '.git')
            tags = [t for t in ff.upstream_tags(repo) if parse(t)[3] is None]
            maj = major_of(path)
            if maj is not None:
                tags = [t for t in tags if parse(t)[0] == maj]
            elif special_ibc and 'ibc-go' in path:
                tags = [t for t in tags if parse(t)[0] in (0, 1)]
            fixes = [ev['fixed'] for r in a.get('ranges', []) for ev in r.get('events', []) if 'fixed' in ev]
            for f in fixes:
                fv = 'v' + f
                if not parse(fv):
                    continue
                line = parse(fv)[:2]
                on_line = sorted((t for t in tags if parse(t)[:2] == line), key=functools.cmp_to_key(compare))
                calib = {fv, ff.prev_tag(repo, fv)}
                vul = [t for t in on_line if compare(t, fv) < 0 and affected(t, a) and t not in calib]
                pat = [t for t in on_line if compare(t, fv) > 0 and not affected(t, a) and t not in calib]
                for t in vul[-POOL['per_side']:]:
                    out.append({'advisory': e['id'], 'path': path, 'slug': sl, 'tag': t, 'truth': 'vuln'})
                for t in pat[:POOL['per_side']]:
                    out.append({'advisory': e['id'], 'path': path, 'slug': sl, 'tag': t, 'truth': 'safe'})
    return out


def fetch(repo_slug, url):
    r = os.path.join(ff.NET, repo_slug + '.git')
    env = dict(os.environ, GIT_TERMINAL_PROMPT='0')
    if not os.path.isdir(r):
        subprocess.run(['git', 'init', '-q', '--bare', r], check=True)
        for kv in (('core.repositoryformatversion', '1'), ('core.longpaths', 'true'), ('remote.up.url', url),
                   ('remote.up.fetch', '+refs/heads/*:refs/remotes/up/*'), ('remote.up.promisor', 'true'),
                   ('remote.up.partialclonefilter', 'blob:none'), ('extensions.partialclone', 'up')):
            subprocess.run(['git', '-C', r, 'config', *kv], check=True)
    t0 = time.time()
    p = subprocess.run(['git', '-C', r, 'fetch', '-q', '--filter=blob:none', '--tags', 'up'],
                       capture_output=True, text=True, env=env, timeout=7200)
    return p.returncode, round(time.time() - t0, 1), p.stderr.strip()[:300]


def ext_entries(id_dir, owners):
    """vulndb entries touching a repo-root module of the given repos (aliases included)."""
    rx = {}
    for repo, aliases in owners.items():
        for name in [repo] + aliases:
            rx[name.lower()] = repo
    out = []
    for fn in sorted(os.listdir(id_dir)):
        if not fn.endswith('.json'):
            continue
        e = json.load(open(os.path.join(id_dir, fn), encoding='utf-8'))
        if e.get('withdrawn'):
            continue
        keep = []
        for a in e.get('affected', []):
            m = re.match(r'^github\.com/([^/]+/[^/]+)(/v\d+)?$', a['package']['name'])
            if m and m.group(1).lower() in rx:
                keep.append(a)
        if keep:
            out.append((e, {m: rx[m] for m in rx}))
    return [e for e, _ in out], rx


def sha256(path):
    return hashlib.sha256(open(path, 'rb').read()).hexdigest()


def main():
    id_dir = sys.argv[1]
    do_fetch = '--fetch' in sys.argv
    splits_dir = os.path.join(HERE, 'splits')
    vdir = os.path.join(HERE, 'data', 'vulndb')
    os.makedirs(splits_dir, exist_ok=True)
    os.makedirs(vdir, exist_ok=True)
    manifest = {'built': time.strftime('%Y-%m-%dT%H:%M:%S'), 'pool_sha256': sha256(os.path.join(HERE, 'pool.json')),
                'repos': {}}

    # ---- dev: Cosmos silver standard (entries from data/raw, as in s20)
    dev_entries = ff.load_entries()

    def dev_slug(p):
        for rx, s in DEV_MODULES.items():
            if re.match(rx, p):
                return s
        return None
    dev = items_for(dev_entries, dev_slug, special_ibc=True)
    for it in dev:
        it['entry_dir'] = 'data/raw'

    # ---- external pool
    repos = dict(POOL['general'], **POOL['chain'])
    if do_fetch:
        for repo in repos:
            rc, secs, err = fetch(slug(repo), f'https://github.com/{repo}.git')
            print(f'fetch {repo}: rc={rc} {secs}s {err}', flush=True)
    entries, alias = ext_entries(id_dir, repos)
    for e in entries:
        json.dump(e, open(os.path.join(vdir, e['id'] + '.json'), 'w', encoding='utf-8', newline='\n'),
                  indent=1, ensure_ascii=False)

    def ext_slug(p):
        m = re.match(r'^github\.com/([^/]+/[^/]+)(/v\d+)?$', p)
        if not m or m.group(1).lower() not in alias:
            return None
        s = slug(alias[m.group(1).lower()])
        return s if os.path.isdir(os.path.join(ff.NET, s + '.git')) else None
    ext = items_for(entries, ext_slug)
    for it in ext:
        it['entry_dir'] = 'bench/data/vulndb'

    rng = random.Random(POOL['seed'])
    by_repo = {}
    for it in ext:
        by_repo.setdefault(it['slug'], []).append(it)
    capped = []
    for sl in sorted(by_repo):
        advs = sorted({it['advisory'] for it in by_repo[sl]})
        keep = set(rng.sample(advs, min(len(advs), POOL['max_advisories_per_repo'])))
        capped += [it for it in by_repo[sl] if it['advisory'] in keep]
        manifest['repos'][sl] = {'advisories_with_items': len(advs), 'kept': len(keep),
                                 'items': sum(1 for it in by_repo[sl] if it['advisory'] in keep)}
    general = sorted(slug(r) for r in POOL['general'])
    rng2 = random.Random(POOL['seed'] + 1)
    shuffled = general[:]
    rng2.shuffle(shuffled)
    gate_repos = set(shuffled[:len(shuffled) // 2])
    gate = [it for it in capped if it['slug'] in gate_repos]
    final = [it for it in capped if it['slug'] not in gate_repos]
    manifest['gate_repos'] = sorted(gate_repos)
    manifest['final_repos'] = sorted({it['slug'] for it in final})
    for sl in list(manifest['repos']):
        r = os.path.join(ff.NET, sl + '.git')
        head = subprocess.run(['git', '-C', r, 'rev-parse', 'refs/remotes/up/HEAD'], capture_output=True, text=True)
        manifest['repos'][sl]['tags'] = len(ff.upstream_tags(r))
    for name, rows in (('dev', dev), ('gate', gate), ('final', final)):
        path = os.path.join(splits_dir, f'{name}.json')
        json.dump(rows, open(path, 'w', encoding='utf-8', newline='\n'), indent=0, ensure_ascii=False)
        manifest[name] = {'items': len(rows), 'advisories': len({(r['slug'], r['advisory']) for r in rows}),
                          'vuln': sum(r['truth'] == 'vuln' for r in rows),
                          'safe': sum(r['truth'] == 'safe' for r in rows), 'sha256': sha256(path)}
        print(name, manifest[name], flush=True)
    json.dump(manifest, open(os.path.join(splits_dir, 'MANIFEST.json'), 'w', encoding='utf-8', newline='\n'),
              indent=1, ensure_ascii=False)


if __name__ == '__main__':
    main()
