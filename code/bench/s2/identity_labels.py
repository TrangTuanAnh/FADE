"""E3: identity labels for real fork pairs. No LLM and no patch-presence oracle is involved.

For a real pair (fork commit c, advisory a of module path m), S = the non-test .go files changed by
a's database-listed fix commits. For every fixed version F of a whose tag exists, let P be the release
before F on its line; when S differs between P and F, the fix changed S on that line, so the blob-ID
tuple of S at P is a known vulnerable state and the tuple at F a known patched state. The fork is
  vuln  when its tuple equals a vulnerable state and no patched state
  safe  when its tuple equals a patched state and no vulnerable state
  none  otherwise (no match, both, or no line on which the fix changed S)
Database affected ranges are not used: they can be broader or narrower than the code (preintro, and
whole-history ranges whose vulnerable function does not exist in old releases). Blob IDs come from
tree objects, so no file content is fetched.

Inputs: data/derived/fork_fix.json (1,339 resolved real pairs) and validation*_key.json (80 reviewed
pairs with blind LLM labels). Output (names forks, never commit): data/derived/s2_identity_labels.json
usage: PROP_SCRATCH=... python -I bench/s2/identity_labels.py
"""
import collections
import functools
import glob
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
DER = os.path.join(ROOT, 'data', 'derived')
sys.path.insert(0, os.path.join(ROOT, 'scripts'))
import s07_fork_fix as ff  # noqa: E402
from common import compare  # noqa: E402
from s06_version_match import fixed_versions  # noqa: E402

VULN_R = {'FIX_ABSENT': 'vuln', 'PARTIAL': 'vuln', 'FIX_PRESENT': 'safe', 'NOT_APPLICABLE': 'safe'}


def blob_ids(repo, rev, files):
    out = dict.fromkeys(files)
    for line in ff.git(repo, 'ls-tree', rev, '--', *files).stdout.splitlines():
        meta, path = line.split('\t', 1)
        out[path] = meta.split()[2]
    return tuple(out[f] for f in files)


@functools.lru_cache(maxsize=None)
def states(repo, adv, path, files):
    """Known vulnerable / patched blob-ID tuples of `files`: the releases just before and at each fix."""
    vuln, safe = {}, {}
    for a in ENTRIES[adv]['affected']:
        if a['package']['name'] != path:
            continue
        for fv in fixed_versions(a):
            F = 'v' + fv.lstrip('v')
            if not ff.verify_commit(repo, F):
                continue
            P = ff.prev_tag(repo, F)
            if not P:
                continue
            tp, tf = blob_ids(repo, P, files), blob_ids(repo, F, files)
            if tp != tf:
                vuln.setdefault(tp, []).append(P)
                safe.setdefault(tf, []).append(F)
    return vuln, safe


@functools.lru_cache(maxsize=None)
def fix_files(repo, adv):
    fcs = ff.fix_commits(repo, ENTRIES[adv])
    files = set()
    for c in fcs:
        files.update(ff.changed_go_files(repo, c + '^', c))
    return tuple(sorted(files)), tuple(fcs)


def label(repo, adv, path, sha):
    if not sha or not ff.has_commit(repo, sha):
        return {'identity': None, 'why': 'fork commit not in cache'}
    files, fcs = fix_files(repo, adv)
    if not fcs:
        return {'identity': None, 'why': 'no database fix commit'}
    if not files:
        return {'identity': None, 'why': 'fix touches no non-test go file'}
    vuln, safe = states(repo, adv, path, files)
    if not vuln:
        return {'identity': None, 'why': 'fix changed no fix file on any released line', 'n_files': len(files)}
    t = blob_ids(repo, sha, files)
    inv, ins = t in vuln, t in safe
    if inv and not ins:
        return {'identity': 'vuln', 'why': 'identical to the release before a fix', 'tags': vuln[t][:5],
                'n_files': len(files)}
    if ins and not inv:
        return {'identity': 'safe', 'why': 'identical to a fixed release', 'tags': safe[t][:5], 'n_files': len(files)}
    return {'identity': None, 'why': 'both states' if inv else 'no identical known state', 'n_files': len(files)}


def reviewed():
    out = []
    for kf, rp, rnd in (('validation_key.json', 'validation_result_part*.json', 'round1'),
                        ('validation2_key.json', 'validation2_result_part*.json', 'round2')):
        res = {}
        for f in glob.glob(os.path.join(DER, rp)):
            for r in json.load(open(f, encoding='utf-8')):
                res[int(r['case'])] = r['verdict']
        for k in json.load(open(os.path.join(DER, kf), encoding='utf-8')):
            v = res.get(int(k['case']))
            if v in VULN_R:
                slug = os.path.basename(k['repo_dir'])[:-4] if k.get('repo_dir') else None
                out.append({'case': k['case'], 'round': rnd, 'slug': slug, 'advisory': k['advisory'],
                            'module': k['module'], 'fork': k['fork'], 'sha': k['fork_commit'],
                            'llm': VULN_R[v]})
    return out


def main():
    global ENTRIES
    ENTRIES = {e['id']: e for e in ff.load_entries()}
    d = json.load(open(os.path.join(DER, 'fork_fix.json'), encoding='utf-8'))
    slug_of = {x['path']: x['slug'] for x in d['deps']}
    pairs = []
    for p in d['pairs']:
        if p.get('sha') and p['sha'] != 'None' and p['path'] in slug_of:
            repo = os.path.join(ff.NET, slug_of[p['path']] + '.git')
            r = label(repo, p['id'], p['path'], p['sha'])
            pairs.append(dict(key=f"{p['path']}|{p['fork_path']}|{p['fork_version']}|{p['id']}", **r))
    revs = []
    for k in reviewed():
        if not k['slug']:
            slug = slug_of.get(k['module'])
            k['slug'] = slug
        repo = os.path.join(ff.NET, k['slug'] + '.git')
        revs.append(dict(k, **label(repo, k['advisory'], k['module'], k['sha'])))
    agree = [r for r in revs if r['identity']]
    summary = {
        'pairs': {'n': len(pairs), 'labelled': sum(1 for r in pairs if r['identity']),
                  'vuln': sum(1 for r in pairs if r['identity'] == 'vuln'),
                  'safe': sum(1 for r in pairs if r['identity'] == 'safe'),
                  'why': dict(collections.Counter(r['why'] for r in pairs).most_common())},
        'reviewed': {'n': len(revs), 'labelled': len(agree),
                     'llm_agrees': sum(1 for r in agree if r['llm'] == r['identity']),
                     'by_round': {rnd: {'labelled': sum(1 for r in agree if r['round'] == rnd),
                                        'llm_agrees': sum(1 for r in agree if r['round'] == rnd
                                                          and r['llm'] == r['identity'])}
                                  for rnd in ('round1', 'round2')},
                     'why': dict(collections.Counter(r['why'] for r in revs).most_common())}}
    json.dump({'summary': summary, 'pairs': pairs, 'reviewed': revs},
              open(os.path.join(DER, 's2_identity_labels.json'), 'w', encoding='utf-8', newline='\n'), indent=1)
    print(json.dumps(summary, indent=1))


if __name__ == '__main__':
    main()
