"""Post-lock probe: upstream releases BEFORE an advisory's vulnerability was introduced.

The silver standard only holds releases between introduction and fix (vuln) and after the fix
(safe), so it cannot show whether content evidence fires on code that predates the vulnerability.
For every (advisory, module) of dev/devx/gate/final with an 'introduced' event > 0, the up to 3
upstream releases just before it (same major, not affected by the database) are 'safe'.
Evaluated in the normal real-world mode (--mode full), where version evidence also exists.
usage: python -I bench/build_preintro.py
"""
import functools
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), 'scripts'))
sys.path.insert(0, HERE)
import s07_fork_fix as ff  # noqa: E402
from common import compare, parse  # noqa: E402
from evaluate import load_entries  # noqa: E402
from s06_version_match import affected  # noqa: E402
from build_splits import major_of  # noqa: E402


def main():
    seen, out = set(), []
    for split in ('dev', 'devx', 'gate', 'final'):
        items = json.load(open(os.path.join(HERE, 'splits', f'{split}.json'), encoding='utf-8'))
        entries = {}
        for d in sorted({it['entry_dir'] for it in items}):
            entries.update(load_entries(d))
        for it in items:
            k = (it['slug'], it['advisory'], it['path'])
            if k in seen:
                continue
            seen.add(k)
            e = entries[it['advisory']]
            repo = os.path.join(ff.NET, it['slug'] + '.git')
            tags = [t for t in ff.upstream_tags(repo) if parse(t)[3] is None]
            maj = major_of(it['path'])
            if maj is not None:
                tags = [t for t in tags if parse(t)[0] == maj]
            for a in e['affected']:
                if a['package']['name'] != it['path']:
                    continue
                intro = sorted({'v' + ev['introduced'] for r in a.get('ranges', []) for ev in r.get('events', [])
                                if ev.get('introduced') not in (None, '0') and parse('v' + ev['introduced'])},
                               key=functools.cmp_to_key(compare))
                if not intro:
                    continue
                first = intro[0]  # releases before the earliest introduction are unaffected on every line
                before = sorted((t for t in tags if compare(t, first) < 0 and affected(t, a) is False),
                                key=functools.cmp_to_key(compare))[-3:]
                for t in before:
                    out.append({'advisory': it['advisory'], 'path': it['path'], 'slug': it['slug'], 'tag': t,
                                'truth': 'safe', 'kind': 'pre-intro', 'introduced': first, 'origin': split,
                                'entry_dir': it['entry_dir']})
    path = os.path.join(HERE, 'splits', 'preintro.json')
    json.dump(out, open(path, 'w', encoding='utf-8', newline='\n'), indent=0, ensure_ascii=False)
    print('preintro items', len(out), 'advisories', len({(o['slug'], o['advisory']) for o in out}),
          {s: sum(o['origin'] == s for o in out) for s in ('dev', 'devx', 'gate', 'final')})


if __name__ == '__main__':
    main()
