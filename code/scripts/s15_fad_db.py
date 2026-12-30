"""Step 15: Fork-aware Advisory Derivation (FAD) -> govulncheck-compatible databases.

For every forked dependency (fork module path @ fork version) and upstream advisory, derive an
OSV entry that unmodified govulncheck matches against the fork:
  * indexed under the FORK module path (govulncheck looks replaced modules up by that path),
  * `affected.package.name` = ORIGINAL path (govulncheck keeps entries whose module path equals
    the replaced module's original path),
  * range = exactly the fork version (govulncheck compares the replacement's version),
  * vulnerable packages rewritten to the fork prefix (govulncheck rewrites import paths of
    replaced modules before matching symbols).
Variants:  official | version (alias by fork version string) | base (alias by claimed base
release) | fad (fork-aware verdicts: UNPATCHED, PARTIAL, LIKELY_UNPATCHED).
usage: python -I s15_fad_db.py [fork_fix.json]
"""
import datetime as dt
import glob
import hashlib
import json
import os
import shutil
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import DERIVED, RAW, load, parse, release_base  # noqa: E402
from s06_version_match import affected  # noqa: E402

VULNERABLE = {'UNPATCHED', 'PARTIAL', 'LIKELY_UNPATCHED'}
NOW = '2026-10-10T00:00:00Z'


def successor(v):
    """Smallest Go semver strictly greater than v (OSV form, no leading 'v')."""
    core = v.lstrip('v').split('+')[0]
    if '-' in core:
        return core + '.0'
    major, minor, patch = (int(x) for x in core.split('.'))
    return f'{major}.{minor}.{patch + 1}-0'


def official_entries():
    out = {}
    for f in glob.glob(os.path.join(RAW, 'vulndb', '*.json')) + glob.glob(os.path.join(RAW, 'supplementary', '*.json')):
        e = load(f)
        if not e.get('withdrawn'):
            out[e['id']] = e
    return out


def derive(e, path, fork_path, fork_version, meta):
    imports = []
    for a in e['affected']:
        if a['package']['name'] != path:
            continue
        for imp in a.get('ecosystem_specific', {}).get('imports', []):
            p = imp['path']
            if p == path or p.startswith(path + '/'):
                imports.append(dict(imp, path=fork_path + p[len(path):]))
    h = hashlib.sha256(f'{fork_path}@{fork_version}'.encode()).hexdigest()[:10]
    tag = {'fad': 'FAD', 'version': 'VER', 'base': 'BASE'}.get(meta.get('variant'), 'X')
    did = f"FORK-{tag}-{e['id']}-{h}"
    entry = {
        'schema_version': '1.3.1', 'id': did, 'modified': NOW,
        'published': e.get('published', NOW),
        'aliases': [e['id']] + [a for a in e.get('aliases', []) if a != e['id']],
        'summary': f"[fork {fork_path}@{fork_version}] {e.get('summary', '')}"[:300],
        'details': f"Derived from {e['id']} for the fork {fork_path}@{fork_version}.",
        'affected': [{
            'package': {'name': path, 'ecosystem': 'Go'},
            'ranges': [{'type': 'SEMVER', 'events': [{'introduced': fork_version.lstrip('v').split('+')[0]},
                                                     {'fixed': successor(fork_version)}]}],
            'ecosystem_specific': {'imports': imports} if imports else {},
        }],
        'database_specific': dict(meta, derived_from=e['id'], fork=fork_path, fork_version=fork_version),
    }
    return did, entry


def write_db(name, entries, index):
    root = os.path.join(DERIVED, 'fad_db', name)
    if os.path.isdir(root):
        shutil.rmtree(root)
    os.makedirs(os.path.join(root, 'ID'))
    os.makedirs(os.path.join(root, 'index'))
    for i, e in entries.items():
        with open(os.path.join(root, 'ID', f'{i}.json'), 'w', encoding='utf-8') as f:
            json.dump(e, f)
    mods = [{'path': p, 'vulns': sorted(v, key=lambda x: x['id'])} for p, v in sorted(index.items())]
    with open(os.path.join(root, 'index', 'modules.json'), 'w', encoding='utf-8') as f:
        json.dump(mods, f)
    with open(os.path.join(root, 'index', 'db.json'), 'w', encoding='utf-8') as f:
        json.dump({'modified': NOW}, f)
    return root


def main(fork_fix_path):
    off = official_entries()
    base_index = {}
    for i, e in off.items():
        for a in e['affected']:
            fx = [ev['fixed'] for r in a.get('ranges', []) for ev in r.get('events', []) if 'fixed' in ev]
            base_index.setdefault(a['package']['name'], {})[i] = {'id': i, 'modified': e.get('modified', NOW)}
    pairs = load(fork_fix_path)['pairs']
    variants = {'official': {}, 'version': {}, 'base': {}, 'fad': {}}
    stats = {k: 0 for k in variants}
    for p in pairs:
        e = off.get(p['id'])
        if not e or not p.get('fork_version'):
            continue
        affs = [a for a in e['affected'] if a['package']['name'] == p['path']]
        fv = p['fork_version']
        take = {
            'version': any(affected(fv, a) for a in affs),
            'base': bool(release_base(fv)) and any(affected(release_base(fv), a) for a in affs),
            'fad': p['verdict'] in VULNERABLE,
        }
        for v, ok in take.items():
            if ok:
                did, d = derive(e, p['path'], p['fork_path'], fv,
                                {'variant': v, 'verdict': p['verdict'], 'method': p['method']})
                variants[v][did] = (p['fork_path'], d)
                stats[v] += 1
    out = {}
    combined = {}
    for v in ('version', 'base', 'fad'):
        combined.update(variants[v])
    variants['combined'] = combined
    for v, derived in variants.items():
        entries = dict(off)
        index = {k: dict(x) for k, x in base_index.items()}
        for did, (fork_path, d) in derived.items():
            entries[did] = d
            index.setdefault(fork_path, {})[did] = {'id': did, 'modified': NOW}
        idx = {k: list(x.values()) for k, x in index.items()}
        out[v] = write_db(v, entries, idx)
    print('derived entries per variant:', stats)
    for v, root in out.items():
        print(f'  {v:8s} {root}')


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else os.path.join(DERIVED, 'fork_fix.json'))
