"""Step 6: version-based vulnerability matching under three policies.

  govulncheck : replicate golang.org/x/vuln v1.8.0 — a module replaced by a different
                path (fork or local dir) is looked up under the replacement path, so
                advisories of the original path are never consulted.
  version     : look up the ORIGINAL path, compare the effective (fork) version string.
  base        : same, but compare the upstream release the fork claims to build on
                (v0.50.14-fork.1 -> v0.50.14).
usage: python -I s06_version_match.py
"""
import collections
import functools
import glob
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import DERIVED, RAW, compare, dump, load, release_base  # noqa: E402


def v(x):
    return x if x.startswith('v') else 'v' + x


def in_range(ver, rng):
    """Port of x/vuln internal/semver.ContainsSemver (stable sort, '0' first)."""
    if rng.get('type') != 'SEMVER':
        return None
    events = rng.get('events', [])
    if not events:
        return True

    def key(e):
        val = e.get('introduced') or e.get('fixed')
        return (0, '') if e.get('introduced') == '0' else (1, val)

    order = sorted(range(len(events)), key=functools.cmp_to_key(
        lambda i, j: _ev_cmp(key(events[i]), key(events[j])) or (i > j) - (i < j)))
    aff = False
    for i in order:
        e = events[i]
        if not aff and e.get('introduced'):
            aff = e['introduced'] == '0' or compare(ver, v(e['introduced'])) >= 0
        elif aff and e.get('fixed'):
            aff = compare(ver, v(e['fixed'])) < 0
    return aff


def _ev_cmp(a, b):
    if a[0] != b[0]:
        return a[0] - b[0]
    if a[0] == 0:
        return 0
    return compare(v(a[1]), v(b[1]))


def affected(ver, aff):
    if not ver or ver in ('(devel)',):
        return None
    res = [in_range(ver, r) for r in aff.get('ranges', [])]
    res = [r for r in res if r is not None]
    if not res and not aff.get('ranges'):
        return True  # no range => all versions
    return any(res) if res else None


def load_db():
    by_path = collections.defaultdict(list)
    for f in glob.glob(os.path.join(RAW, 'vulndb', '*.json')) +             glob.glob(os.path.join(RAW, 'supplementary', '*.json')):
        e = load(f)
        if e.get('withdrawn'):
            continue
        for a in e.get('affected', []):
            by_path[a['package']['name']].append((e, a))
    return by_path


def fixed_versions(aff):
    out = []
    for r in aff.get('ranges', []):
        for ev in r.get('events', []):
            if 'fixed' in ev:
                out.append(v(ev['fixed']))
    return out


def main():
    db = load_db()
    summary = {}
    for view in ('current', 'latest', 'deployed'):
        rows = [r for r in load(os.path.join(DERIVED, f'deps_{view}.json'))
                if r.get('is_cosmos_sdk_app')]
        findings = []
        for r in rows:
            for d in r.get('deps', []):
                entries = db.get(d['path'], [])
                if not entries:
                    continue
                eff = d.get('new_version', d['version']) if 'local' not in d else None
                eff_path = d.get('new_path') or d['path']
                base = release_base(eff) if eff else None
                blind = d['kind'] in ('fork-tag', 'fork-pseudo', 'local')
                # govulncheck consults advisories registered under the effective path only
                gv_ids = set()
                if 'local' not in d:
                    gv_ids = {e['id'] for e, a in db.get(eff_path, []) if not e.get('source') and affected(eff, a)}
                for e, a in entries:
                    fx = fixed_versions(a)
                    findings.append({
                        'chain': r['chain'], 'path': d['path'], 'kind': d['kind'],
                        'eff_path': d.get('new_path') or d.get('local') or d['path'],
                        'eff_version': eff, 'base': base, 'indirect': d['indirect'],
                        'id': e['id'], 'aliases': e.get('aliases', []),
                        'published': e.get('published'), 'summary': e.get('summary'),
                        'fixed': fx, 'has_fix': bool(fx),
                        'source': 'supplementary' if e.get('source') else 'govulndb',
                        'govulncheck': e['id'] in gv_ids,
                        'version': affected(eff, a) if eff else None,
                        'base_policy': affected(base, a) if base else None,
                        'blind': blind,
                    })
        dump(findings, os.path.join(DERIVED, f'version_findings_{view}.json'))
        summary[view] = findings
        n_chain = len(rows)
        blind_pairs = [f for f in findings if f['blind']]
        print(f'[{view}] apps={n_chain} (chain,dep,advisory) pairs={len(findings)} '
              f'govulncheck-blind pairs={len(blind_pairs)}')
        print(f"   blind & version-policy affected={sum(1 for f in blind_pairs if f['version'])} "
              f"blind & base-policy affected={sum(1 for f in blind_pairs if f['base_policy'])}")
        print(f"   govulncheck-reported pairs={sum(1 for f in findings if f['govulncheck'])}")


if __name__ == '__main__':
    main()
