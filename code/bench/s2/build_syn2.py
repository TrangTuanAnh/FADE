"""E1: independent synthetic suite and perturbations (S2, post-lock; content-only evaluation).

The original suite (bench/build_synthetic.py) builds the fix "as it landed on the line": fix commits in
P..F plus backports found by the same >= 50% changed-line rule that the oracle uses. This suite never
uses that rule and never searches the release window:
  fix        the database-listed fix commit(s) only (non-test .go); one commit, or all listed commits
             in order if several; a group whose patch does not apply is skipped
  backport   tree(P) + fix          truth safe    (fork on an old release that cherry-picked the fix)
  revert     tree(F) - fix          truth vuln    (fork on a new release that dropped the fix)
Perturbations of every base item, restricted to the functions the fix touches:
  fmt        comment and blank lines inserted around every changed region (normalisation should
             make this invisible)
  move       every touched function moved to a new file of the same package
  rename     one local identifier of a touched function renamed consistently
Commits are parentless (no history evidence) with fixed author/date. Output: splits/final_syn2*.json
usage: PROP_SCRATCH=... python -I bench/s2/build_syn2.py final
"""
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
BENCH = os.path.dirname(HERE)
ROOT = os.path.dirname(BENCH)
sys.path.insert(0, os.path.join(ROOT, 'scripts'))
sys.path.insert(0, BENCH)
import s07_fork_fix as ff  # noqa: E402
import build_synthetic as bsyn  # noqa: E402
from evaluate import load_entries  # noqa: E402

ENV = bsyn.ENV
KEYWORDS = set('break case chan const continue default defer else fallthrough for func go goto if import '
               'interface map package range return select struct switch type var nil true false iota len cap '
               'append make new panic recover copy delete err ctx'.split())


def g(repo, *args, inp=None, env=None):
    return subprocess.run(['git', '-C', repo, *args], input=inp, capture_output=True, env=env or ENV, timeout=1800)


def blob(repo, rev, path):
    p = g(repo, 'show', f'{rev}:{path}')
    return p.stdout if p.returncode == 0 else None


def functions(src):
    """Top-level func declarations of Go source: [(name, first_line, last_line)], 1-based, inclusive.
    A small lexer skips strings, raw strings, runes and comments so their braces do not count."""
    out, depth, i, n, line = [], 0, 0, len(src), 1
    cur = None  # (name, start_line) of the func being scanned
    while i < n:
        ch = src[i]
        if ch == '\n':
            line += 1
            i += 1
            if depth == 0 and cur is None:
                m = re.match(r'func\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)', src[i:i + 300])
                if m:
                    cur = (m.group(1), line)
            continue
        if src.startswith('//', i):
            j = src.find('\n', i)
            i = n if j < 0 else j
            continue
        if src.startswith('/*', i):
            j = src.find('*/', i + 2)
            j = n if j < 0 else j + 2
            line += src.count('\n', i, j)
            i = j
            continue
        if ch in '"\'':
            j = i + 1
            while j < n and src[j] != ch and src[j] != '\n':
                j += 2 if src[j] == '\\' else 1
            i = j + 1
            continue
        if ch == '`':
            j = src.find('`', i + 1)
            j = n if j < 0 else j + 1
            line += src.count('\n', i, j)
            i = j
            continue
        if ch == '{':
            depth += 1
        elif ch == '}':
            depth -= 1
            if depth == 0 and cur is not None:
                out.append((cur[0], cur[1], line))
                cur = None
        i += 1
    return out


def changed_regions(repo, base, syn, path):
    """New-side line ranges of `syn` that differ from `base` for one file: [(first, last)]."""
    d = g(repo, 'diff', '--unified=0', '--no-color', base, syn, '--', path).stdout.decode('utf-8', 'replace')
    out = []
    for h in d.splitlines():
        m = re.match(r'^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@', h)
        if m:
            start, cnt = int(m.group(1)), int(m.group(2) or 1)
            out.append((start, start + max(cnt, 1) - 1))
    return out


def touched(funcs, regions):
    return [f for f in funcs if any(not (b < f[1] or a > f[2]) for a, b in regions)]


def perturb_fmt(text, funcs, regions):
    lines = text.split('\n')
    marks = set()
    for a, b in regions:
        if any(f[1] <= a <= f[2] for f in funcs):
            marks.add(a - 1)  # insert before line a (0-based index a-1)
            marks.add(b)      # insert after line b
    for idx in sorted(marks, reverse=True):
        lines[idx:idx] = ['\t// fade-s2: reviewed', '']
    return '\n'.join(lines)


def perturb_move(text, funcs, path):
    lines = text.split('\n')
    pkg = next((ln for ln in lines if ln.startswith('package ')), None)
    if not pkg or not funcs:
        return None
    imports, i = [], 0
    while i < len(lines):
        if lines[i].startswith('import ('):
            j = i
            while j < len(lines) and lines[j].strip() != ')':
                j += 1
            imports = lines[i:j + 1]
            break
        if lines[i].startswith('import '):
            imports.append(lines[i])
        i += 1
    moved = []
    for _, a, b in sorted(funcs, key=lambda f: f[1], reverse=True):
        moved[0:0] = lines[a - 1:b] + ['']
        del lines[a - 1:b]
    newpath = os.path.join(os.path.dirname(path), 'fade_s2_moved_' + os.path.basename(path)).replace('\\', '/')
    return '\n'.join(lines), newpath, '\n'.join([pkg, ''] + imports + [''] + moved)


def perturb_rename(text, funcs, regions):
    lines = text.split('\n')
    best = None
    for name, a, b in funcs:
        body = '\n'.join(lines[a - 1:b])
        changed = '\n'.join(lines[x - 1] for r0, r1 in regions for x in range(r0, r1 + 1) if a <= x <= b
                            and x - 1 < len(lines))
        decl = set(re.findall(r'\b([a-z][A-Za-z0-9_]{2,})\s*(?:,\s*[a-z]\w*\s*)*:=', body))
        decl |= set(re.findall(r'\bvar\s+([a-z][A-Za-z0-9_]{2,})\b', body))
        for ident in sorted(decl - KEYWORDS):
            occ = len(re.findall(rf'\b{ident}\b', body))
            score = (ident in changed, occ)
            if occ >= 2 and (best is None or score > best[0]):
                best = (score, ident, a, b)
    if not best:
        return None
    _, ident, a, b = best
    for k in range(a - 1, b):
        lines[k] = re.sub(rf'\b{ident}\b', ident + 'Fs2', lines[k])
    return '\n'.join(lines)


def commit_files(repo, base_sha, changes, name, msg):
    """Parentless commit: tree(base_sha) with {path: bytes} replaced/added."""
    os.makedirs(bsyn.TMP, exist_ok=True)
    idx = os.path.join(bsyn.TMP, 'idx2_' + name.replace('/', '_'))
    if os.path.exists(idx):
        os.remove(idx)
    env = dict(ENV, GIT_INDEX_FILE=idx)
    g(repo, 'read-tree', base_sha, env=env)
    for path, data in changes.items():
        sha = g(repo, 'hash-object', '-w', '--stdin', inp=data).stdout.decode().strip()
        g(repo, 'update-index', '--add', '--cacheinfo', f'100644,{sha},{path}', env=env)
    tree = g(repo, 'write-tree', env=env).stdout.decode().strip()
    os.remove(idx)
    sha = g(repo, 'commit-tree', tree, '-m', msg).stdout.decode().strip()
    if sha:
        g(repo, 'update-ref', f'refs/synthetic2/{name}', sha)
    return sha or None


def main():
    split = sys.argv[1]
    items = json.load(open(os.path.join(BENCH, 'splits', f'{split}.json'), encoding='utf-8'))
    entries = {}
    for d in sorted({it['entry_dir'] for it in items}):
        entries.update(load_entries(d))
    groups = {}
    for it in items:
        F = bsyn.own_line_fix(entries[it['advisory']], it['path'], it['tag'])
        if F:
            groups.setdefault((it['slug'], it['advisory'], it['path'], F), it['entry_dir'])
    variants = {'': [], 'fmt': [], 'move': [], 'rename': []}
    log = []
    for (slug, adv, path, F), entry_dir in sorted(groups.items()):
        repo = os.path.join(ff.NET, slug + '.git')
        P = ff.prev_tag(repo, F)
        fcs = ff.fix_commits(repo, entries[adv])
        if not P or not ff.verify_commit(repo, F) or not fcs:
            log.append((slug, adv, F, 'no tag pair or no database fix commit'))
            continue
        files = sorted({f for c in fcs for f in ff.changed_go_files(repo, c + '^', c)})
        if not files:
            log.append((slug, adv, F, 'fix touches no non-test go file'))
            continue
        ff.prefetch(repo, 'up', [(P, files), (F, files)] + [(c + '^', files) for c in fcs] + [(c, files) for c in fcs])
        patches = [bsyn.patch_of(repo, c) for c in fcs]
        if not all(patches):
            log.append((slug, adv, F, 'no patch'))
            continue
        tag = f'{adv}/{path.replace("/", "_")}/{F}'
        made = []
        for truth, base, rev in (('safe', P, False), ('vuln', F, True)):
            kind = 'backport' if truth == 'safe' else 'revert'
            sha = bsyn.synth(repo, base, patches[::-1] if rev else patches, rev, f'db-{kind}/{tag}',
                             f'synthetic2 {kind} {adv} {path} {base} db-fix {"+".join(c[:10] for c in fcs)}')
            if not sha:
                continue
            rec = {'advisory': adv, 'path': path, 'slug': slug, 'tag': sha, 'base': base, 'truth': truth,
                   'kind': f'syn2-{kind}', 'patch_commits': fcs, 'entry_dir': entry_dir}
            variants[''].append(dict(rec, variant='none'))
            made.append(kind)
            fmt_ch, mv_ch, rn_ch = {}, {}, {}
            for f in files:
                data = blob(repo, sha, f)
                if data is None:
                    continue
                text = data.decode('utf-8', 'replace')
                regions = changed_regions(repo, base, sha, f)
                funcs = touched(functions(text), regions)
                if not funcs:
                    continue
                fmt_ch[f] = perturb_fmt(text, funcs, regions).encode()
                mv = perturb_move(text, funcs, f)
                if mv:
                    mv_ch[f], mv_ch[mv[1]] = mv[0].encode(), mv[2].encode()
                rn = perturb_rename(text, funcs, regions)
                if rn and rn != text:
                    rn_ch[f] = rn.encode()
            for v, ch in (('fmt', fmt_ch), ('move', mv_ch), ('rename', rn_ch)):
                if ch:
                    s2 = commit_files(repo, sha, ch, f'{v}-{kind}/{tag}', f'synthetic2 {v} {kind} {adv} {path}')
                    if s2:
                        variants[v].append(dict(rec, tag=s2, variant=v, files_changed=sorted(ch)))
        log.append((slug, adv, F, f'made {made}'))
    for v, rows in variants.items():
        name = f'{split}_syn2' + (f'_{v}' if v else '')
        json.dump(rows, open(os.path.join(BENCH, 'splits', f'{name}.json'), 'w', encoding='utf-8', newline='\n'),
                  indent=0, ensure_ascii=False)
        print(name, len(rows), 'safe', sum(r['truth'] == 'safe' for r in rows),
              'vuln', sum(r['truth'] == 'vuln' for r in rows), flush=True)
    json.dump(log, open(os.path.join(HERE, 'out', f'{split}_syn2.log.json'), 'w', encoding='utf-8', newline='\n'),
              indent=0)


if __name__ == '__main__':
    main()
