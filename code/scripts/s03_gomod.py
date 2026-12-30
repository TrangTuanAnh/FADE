"""Step 3: fetch every go.mod at the current and latest refs of each chain.

Shallow, blobless fetches into a scratch cache; only go.mod blobs are read.
usage: python -I s03_gomod.py
"""
import concurrent.futures as cf
import os
import re
import shutil
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import CACHE, RAW, dump, load, run  # noqa: E402

XMOD = re.compile(r'^((?:[^/]+/)*?)x/([^/]+)/')
SKIP = re.compile(r'(^|/)(vendor|testdata|node_modules)/')


def git(d, *args, timeout=300):
    return run(['git', '-C', d] + list(args), timeout=timeout)


def ensure_repo(chain, url):
    d = os.path.join(CACHE, 'chains', chain + '.git')
    if not os.path.isdir(d):
        os.makedirs(d)
        run(['git', 'init', '--bare', '-q', d], check=True)
        git(d, 'remote', 'add', 'origin', url)
        git(d, 'config', 'remote.origin.promisor', 'true')
        git(d, 'config', 'remote.origin.partialclonefilter', 'blob:none')
    return d


def fetch(d, kind, ref):
    if kind == 'tag':
        spec = f'+refs/tags/{ref}:refs/tags/{ref}'
    elif kind == 'branch':
        spec = f'+refs/heads/{ref}:refs/heads/{ref}'
    elif kind == 'head':
        spec = '+HEAD:refs/heads/__head'
    else:
        spec = ref
    p = git(d, 'fetch', '-q', '--depth', '1', '--filter=blob:none', '--no-tags', 'origin', spec,
            timeout=900)
    if p.returncode != 0:
        return None, p.stderr.strip()[:300]
    target = {'tag': f'refs/tags/{ref}^{{commit}}', 'branch': f'refs/heads/{ref}',
              'head': 'refs/heads/__head'}.get(kind, ref)
    r = git(d, 'rev-parse', target)
    return (r.stdout.strip(), None) if r.returncode == 0 else (None, r.stderr.strip()[:300])


def snapshot(chain, d, sha, outdir):
    info = git(d, 'log', '-1', '--format=%H%x09%cI', sha).stdout.strip().split('\t')
    files = git(d, 'ls-tree', '-r', '--name-only', sha, timeout=900).stdout.splitlines()
    gomods = [f for f in files if f.endswith('go.mod') and os.path.basename(f) == 'go.mod'
              and not SKIP.search(f)]
    xmods = sorted({m.group(1) + 'x/' + m.group(2) for f in files
                    for m in [XMOD.match(f)] if m and not SKIP.search(f)})
    saved = []
    for g in gomods:
        p = git(d, 'cat-file', 'blob', f'{sha}:{g}', timeout=300)
        if p.returncode != 0:
            continue
        dest = os.path.join(outdir, chain, sha[:12], g.replace('/', '__'))
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        with open(dest, 'w', encoding='utf-8', newline='\n') as f:
            f.write(p.stdout)
        saved.append(g)
    return {'sha': info[0], 'commit_time': info[1] if len(info) > 1 else None,
            'n_files': len(files), 'gomods': saved, 'xmodules': xmods}


def work(item):
    r, outdir = item
    chain = r['chain']
    res = {'chain': chain, 'repo': r['repo'], 'views': {}}
    if r['ls_remote_rc'] != 0:
        res['error'] = 'repo unreachable'
        return res
    views = {}
    if 'rec_ref' in r:
        views['current'] = (r['rec_kind'], r['rec_ref'] if r['rec_kind'] != 'commit' else r['rec_sha'])
    elif 'latest_tag' in r:
        views['current'] = ('tag', r['latest_tag'])
        res['current_is_fallback'] = 'latest_tag'
    else:
        views['current'] = ('head', 'HEAD')
        res['current_is_fallback'] = 'default_branch'
    if 'latest_tag' in r:
        views['latest'] = ('tag', r['latest_tag'])
    d = ensure_repo(chain, r['repo'])
    done = {}
    for view, (kind, ref) in views.items():
        if ref is None:
            res['views'][view] = {'kind': kind, 'error': 'commit sha unknown'}
            continue
        key = (kind, ref)
        if key not in done:
            sha, err = fetch(d, kind, ref)
            done[key] = snapshot(chain, d, sha, outdir) if sha else {'error': err}
        res['views'][view] = dict(done[key], kind=kind, ref=ref)
    return res


def main():
    refs = load(os.path.join(RAW, 'refs_resolved.json'))
    outdir = os.path.join(RAW, 'gomod')
    if os.path.isdir(outdir):
        shutil.rmtree(outdir)
    with cf.ThreadPoolExecutor(8) as ex:
        results = list(ex.map(work, [(r, outdir) for r in refs]))
    dump(results, os.path.join(RAW, 'gomod_manifest.json'))
    n = sum(1 for x in results if x['views'].get('current', {}).get('gomods'))
    print(f"chains={len(results)} with_current_gomod={n} "
          f"with_latest_gomod={sum(1 for x in results if x['views'].get('latest', {}).get('gomods'))}")
    for x in results:
        for v, s in x['views'].items():
            if s.get('error') or not s.get('gomods'):
                print('  issue:', x['chain'], v, s.get('ref'), (s.get('error') or 'no go.mod')[:150])


if __name__ == '__main__':
    main()
