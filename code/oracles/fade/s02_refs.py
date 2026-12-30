"""Step 2: resolve recommended tag and latest stable release tag per chain repo.

usage: python -I s02_refs.py
"""
import concurrent.futures as cf
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import RAW, compare, dump, load, parse, run  # noqa: E402

HEX = re.compile(r'^[0-9a-f]{7,40}$')


def norm_repo(url):
    url = url.strip().rstrip('/')
    if url.endswith('.git'):
        url = url[:-4]
    url = re.sub(r'/(tree|blob)/.*$', '', url)
    return url


def ls_remote(url):
    p = run(['git', 'ls-remote', '--tags', '--heads', url + '.git'], timeout=120)
    if p.returncode != 0:
        p = run(['git', 'ls-remote', '--tags', '--heads', url], timeout=120)
    refs = {}
    for line in p.stdout.splitlines():
        sha, ref = line.split('\t', 1)
        if ref.endswith('^{}'):
            refs[ref[:-3]] = sha  # peeled tag -> commit sha wins
        else:
            refs.setdefault(ref, sha)
    return p.returncode, p.stderr.strip()[:300], refs


def as_semver(name):
    v = name if name.startswith('v') else 'v' + name
    return v if parse(v) else None


def pick_latest(refs, prefix):
    best = None
    for ref in refs:
        if not ref.startswith('refs/tags/'):
            continue
        t = ref[len('refs/tags/'):]
        pre, _, last = t.rpartition('/')
        if pre != prefix:
            continue
        v = as_semver(last)
        if not v or parse(v)[3] is not None:  # stable releases only
            continue
        if best is None or compare(v, best[0]) > 0:
            best = (v, t)
    return best[1] if best else None


def resolve(c):
    url = norm_repo(c['git_repo'])
    rc, err, refs = ls_remote(url)
    out = {'chain': c['chain'], 'repo': url, 'ls_remote_rc': rc, 'n_refs': len(refs)}
    if rc != 0:
        out['error'] = err
        return out, refs
    cands = []
    if c.get('tag'):
        cands.append(c['tag'])
    rv = (c.get('recommended_version') or '').strip()
    if rv:
        cands += [rv, 'v' + rv.lstrip('v'), rv.lstrip('v')]
    rec = None
    for t in cands:
        if 'refs/tags/' + t in refs:
            rec = ('tag', t, refs['refs/tags/' + t])
            break
        if 'refs/heads/' + t in refs:
            rec = ('branch', t, refs['refs/heads/' + t])
            break
    if rec is None:  # case-insensitive / path-prefixed tags, e.g. V1.2.3, uniond/v1.2.3
        tags = {r[len('refs/tags/'):]: s for r, s in refs.items() if r.startswith('refs/tags/')}
        for t in cands:
            hits = sorted(n for n in tags
                          if n.lower() == t.lower() or n.rpartition('/')[2].lower() == t.lower())
            if hits:
                rec = ('tag', hits[0], tags[hits[0]])
                break
    if rec is None and rv and HEX.match(rv):
        rec = ('commit', rv, rv if len(rv) == 40 else None)
    if rec:
        out['rec_kind'], out['rec_ref'], out['rec_sha'] = rec
    prefix = rec[1].rpartition('/')[0] if rec and rec[0] == 'tag' else ''
    latest = pick_latest(refs, prefix)
    if latest:
        out['latest_tag'] = latest
        out['latest_sha'] = refs['refs/tags/' + latest]
    return out, refs


def main():
    snap = load(os.path.join(RAW, 'registry_snapshot.json'))
    live = [c for c in snap['chains'] if c['status'] == 'live' and c['git_repo']]
    results, allrefs = [], {}
    with cf.ThreadPoolExecutor(12) as ex:
        for out, refs in ex.map(resolve, live):
            results.append(out)
            allrefs[out['chain']] = refs
    results.sort(key=lambda r: r['chain'])
    dump(results, os.path.join(RAW, 'refs_resolved.json'))
    dump(allrefs, os.path.join(RAW, 'refs_all.json'))
    ok = [r for r in results if r['ls_remote_rc'] == 0]
    print(f"repos={len(results)} reachable={len(ok)} "
          f"rec_resolved={sum('rec_ref' in r for r in ok)} "
          f"latest_found={sum('latest_tag' in r for r in ok)}")
    for r in results:
        if r['ls_remote_rc'] != 0 or 'rec_ref' not in r:
            print('  unresolved:', r['chain'], r.get('repo'), r.get('error', '')[:120])


if __name__ == '__main__':
    main()
