"""Post-lock probe: upstream releases on release lines created AFTER an advisory's last fix.

The silver standard samples releases close to the fix (the 3 before and after it on each fixed
line), so it cannot show how content evidence behaves once the code has drifted far from the fix,
which is where deployed forks usually are (see the history/content conflicts in
bench/adjudication). For every (advisory, module) of dev/devx/gate/final, take the release lines
(same major) whose first release is newer than every fixed version of the module; of these, take
up to 3 evenly spaced lines (the first, the middle and the newest) and the latest release on
each, keeping releases the database does not mark affected. All are 'safe'. Whether a fix commit
or the last fixed release is an ancestor of the release is recorded.
usage: python -I bench/build_late.py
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

cmp = functools.cmp_to_key(compare)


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
            fcs = [c for c in ff.fix_commits(repo, e)
                   if ff.git(repo, 'rev-parse', '-q', '--verify', c + '^{commit}').returncode == 0]
            for a in e['affected']:
                if a['package']['name'] != it['path']:
                    continue
                fixed = sorted({'v' + ev['fixed'] for r in a.get('ranges', []) for ev in r.get('events', [])
                                if ev.get('fixed') and parse('v' + ev['fixed'])}, key=cmp)
                if not fixed:
                    continue
                last = fixed[-1]
                lines = {}
                for t in tags:
                    lines.setdefault(parse(t)[:2], []).append(t)
                late = sorted((sorted(ts, key=cmp) for ln, ts in lines.items()
                               if ln != parse(last)[:2] and compare(min(ts, key=cmp), last) > 0),
                              key=lambda ts: cmp(ts[0]))
                if not late:
                    continue
                for i in sorted({0, len(late) // 2, len(late) - 1}):
                    t = late[i][-1]
                    if affected(t, a) is not False:
                        continue
                    lt = last if ff.git(repo, 'rev-parse', '-q', '--verify', f'refs/tags/{last}').returncode == 0 \
                        else None
                    out.append({'advisory': it['advisory'], 'path': it['path'], 'slug': it['slug'], 'tag': t,
                                'truth': 'safe', 'kind': 'late', 'last_fix': last, 'late_line_index': i + 1,
                                'late_lines': len(late),
                                'fix_ancestor': bool((lt and ff.is_ancestor(repo, lt, t)) or
                                                     any(ff.is_ancestor(repo, c, t) for c in fcs)),
                                'origin': split, 'entry_dir': it['entry_dir']})
    path = os.path.join(HERE, 'splits', 'late.json')
    json.dump(out, open(path, 'w', encoding='utf-8', newline='\n'), indent=0, ensure_ascii=False)
    print('late items', len(out), 'advisories', len({(o['slug'], o['advisory']) for o in out}),
          'projects', len({o['slug'] for o in out}), 'fix_ancestor', sum(o['fix_ancestor'] for o in out),
          {s: sum(o['origin'] == s for o in out) for s in ('dev', 'devx', 'gate', 'final')})


if __name__ == '__main__':
    main()
