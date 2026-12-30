"""Build the synthetic validity suite for each split: does an oracle detect the FIX, or the release?

On a release line every change between the pre-fix tag P and the fix tag F separates the silver
items, so a "release fingerprint" scores well on the silver standard without detecting the fix.
For every (advisory, module, fix line) of a split with a fix commit whose patch applies cleanly:
  syn-backport  tree(P) + the fix only            -> truth 'safe'   (fork on an old release that
                                                                     cherry-picked the fix)
  syn-revert    tree(F) - the fix only            -> truth 'vuln'   (fork on a new release whose
                                                                     own changes drop the fix)
Commits are parentless (no ancestry or patch-id evidence) with fixed author/date (reproducible
SHAs) and are kept under refs/synthetic/. The fix as it landed on the line = the advisory's fix
commits inside P..F plus backports (non-merge commits in P..F whose normalised changed lines
cover >= 50% of a fix commit's); all of them are applied in order (and reverted in reverse
order). Only if the line has none, a single advisory fix commit is used. Non-test .go changes
only; full context, else 1 context line.

usage: python -I bench/build_synthetic.py dev gate final
"""
import functools
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), 'scripts'))
sys.path.insert(0, HERE)
import s07_fork_fix as ff  # noqa: E402
from common import compare, parse  # noqa: E402
from evaluate import load_entries  # noqa: E402
from s06_version_match import fixed_versions  # noqa: E402

ENV = dict(os.environ, GIT_AUTHOR_NAME='fade-bench', GIT_AUTHOR_EMAIL='bench@localhost',
           GIT_AUTHOR_DATE='2026-10-10T00:00:00+0000', GIT_COMMITTER_NAME='fade-bench',
           GIT_COMMITTER_EMAIL='bench@localhost', GIT_COMMITTER_DATE='2026-10-10T00:00:00+0000',
           GIT_TERMINAL_PROMPT='0')
TMP = os.path.join(HERE, 'out', 'syn_tmp')


def g(repo, *args, env=None):
    return subprocess.run(['git', '-C', repo, *args], capture_output=True, text=True,
                          encoding='utf-8', errors='replace', env=env or ENV, timeout=1800)


def synth(repo, base, patches, reverse, name, msg):
    """Commit (no parent) whose tree is tree(base) with `patches` applied in order (or reversed)."""
    os.makedirs(TMP, exist_ok=True)
    idx = os.path.join(TMP, 'idx_' + name.replace('/', '_'))
    if os.path.exists(idx):
        os.remove(idx)
    env = dict(ENV, GIT_INDEX_FILE=idx)
    if g(repo, 'read-tree', base, env=env).returncode != 0:
        return None
    for patch in patches:
        for ctx in ('-C3', '-C1'):
            args = ['apply', '--cached', ctx] + (['-R'] if reverse else [])
            p = subprocess.run(['git', '-C', repo, *args], input=patch, capture_output=True, env=env, timeout=600)
            if p.returncode == 0:
                break
        else:
            os.remove(idx)
            return None
    tree = g(repo, 'write-tree', env=env).stdout.strip()
    os.remove(idx)
    if not tree or tree == g(repo, 'rev-parse', base + '^{tree}').stdout.strip():
        return None
    sha = g(repo, 'commit-tree', tree, '-m', msg, env=env).stdout.strip()
    if sha:
        g(repo, 'update-ref', f'refs/synthetic/{name}', sha)
    return sha or None


def changed_lines(repo, c, files):
    """Normalised added and removed lines (len >= 8) of commit c on `files`."""
    rem, add = ff.diff_lines(repo, c + '^', c, files)
    out = set()
    for d, sign in ((add, '+'), (rem, '-')):
        for lines in d.values():
            out |= {sign + ff.norm(x) for x in lines if len(ff.norm(x)) >= 8}
    return out


def own_line_fix(e, path, tag):
    """Fixed version on the release line of `tag` (whether tag precedes or follows it)."""
    tp = parse(tag)
    fx = [f for a in e['affected'] if a['package']['name'] == path for f in fixed_versions(a)]
    same = sorted((f for f in fx if parse(f) and parse(f)[:2] == tp[:2]), key=functools.cmp_to_key(compare))
    return same[0] if same else None


def patch_of(repo, c):
    files = ff.changed_go_files(repo, c + '^', c)
    if not files:
        return None
    return subprocess.run(['git', '-C', repo, 'diff', '--no-color', '--full-index', c + '^', c, '--', *files],
                          capture_output=True, env=ENV, timeout=600).stdout or None


def main():
    for split in sys.argv[1:]:
        items = json.load(open(os.path.join(HERE, 'splits', f'{split}.json'), encoding='utf-8'))
        entries = {}
        for d in sorted({it['entry_dir'] for it in items}):
            entries.update(load_entries(d))
        groups = {}
        for it in items:
            F = own_line_fix(entries[it['advisory']], it['path'], it['tag'])
            if F:
                groups.setdefault((it['slug'], it['advisory'], it['path'], F), it['entry_dir'])
        out, log = [], []
        for (slug, adv, path, F), entry_dir in sorted(groups.items()):
            e = entries[adv]
            repo = os.path.join(ff.NET, slug + '.git')
            P = ff.prev_tag(repo, F)
            if not P or not ff.verify_commit(repo, F):
                log.append((slug, adv, F, 'no tag pair'))
                continue
            fcs = ff.fix_commits(repo, e)
            if not fcs:
                log.append((slug, adv, F, 'no fix commit'))
                continue
            cands = [(c, fs) for c, fs in ((c, ff.changed_go_files(repo, c + '^', c)) for c in fcs) if fs]
            if not cands:
                log.append((slug, adv, F, 'fix touches no non-test go file'))
                continue
            allfiles = sorted({f for _, fs in cands for f in fs})
            win = g(repo, 'log', '--reverse', '--no-merges', '--format=%H', f'{P}..{F}', '--',
                    *allfiles).stdout.split()[:40]
            ff.prefetch(repo, 'up', [(P, allfiles), (F, allfiles)] + [(x + '^', allfiles) for x in fcs + win] +
                        [(x, allfiles) for x in fcs + win])
            fix_lines = [changed_lines(repo, c, fs) for c, fs in cands]
            line_commits = []  # the fix as it landed on this line: fix commits in P..F and their backports
            for w in win:
                if w in fcs:
                    line_commits.append(w)
                    continue
                files = ff.changed_go_files(repo, w + '^', w)
                wl = changed_lines(repo, w, files) if files else set()
                if wl and any(fl and len(fl & wl) >= 0.5 * len(fl) for fl in fix_lines):
                    line_commits.append(w)
            seqs = [line_commits] if line_commits else [[c] for c, _ in cands]
            made = {}
            tag = f'{adv}/{path.replace("/", "_")}/{F}'
            for seq in seqs:
                patches = [patch_of(repo, c) for c in seq]
                if not all(patches):
                    continue
                short = '+'.join(c[:10] for c in seq)
                if 'safe' not in made:
                    sha = synth(repo, P, patches, False, f'backport/{tag}', f'synthetic backport {adv} {path} {P}+{short}')
                    if sha:
                        made['safe'] = (sha, P, seq)
                if 'vuln' not in made:
                    sha = synth(repo, F, patches[::-1], True, f'revert/{tag}', f'synthetic revert {adv} {path} {F}-{short}')
                    if sha:
                        made['vuln'] = (sha, F, seq)
            for truth, (sha, base, seq) in sorted(made.items()):
                out.append({'advisory': adv, 'path': path, 'slug': slug, 'tag': sha, 'base': base, 'truth': truth,
                            'kind': 'syn-backport' if truth == 'safe' else 'syn-revert', 'patch_commits': seq,
                            'fix_on_line': bool(line_commits), 'entry_dir': entry_dir})
            log.append((slug, adv, F, f'made {sorted(made)} from {len(line_commits)} line commits / '
                                      f'{len(cands)} fix commits'))
        path = os.path.join(HERE, 'splits', f'{split}_syn.json')
        json.dump(out, open(path, 'w', encoding='utf-8', newline='\n'), indent=0, ensure_ascii=False)
        json.dump(log, open(os.path.join(HERE, 'splits', f'{split}_syn.log.json'), 'w', encoding='utf-8',
                            newline='\n'), indent=0)
        print(split, 'groups', len(groups), 'synthetic items', len(out),
              'safe', sum(o['truth'] == 'safe' for o in out), 'vuln', sum(o['truth'] == 'vuln' for o in out),
              flush=True)


if __name__ == '__main__':
    main()
