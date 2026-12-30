"""E2: forks that merged a fixed release and then dropped the fix (S2, post-lock; deployment mode).

Source: late-probe releases L (bench/splits/late.json, built after the oracle was locked) whose history
contains the fix (fix_ancestor). Every fork below is a real child commit of L, so history evidence
(fixed tag or fix commit is an ancestor) says PATCHED for all of them:
  drop       tree(L) - the database-listed fix commits (reverse-applied)    truth vuln
  keep-fmt   tree(L) with comment/blank lines inserted in the fix's functions   truth safe
  keep-move  tree(L) with the fix's functions moved to a new file             truth safe
The keep forks change the fix files without removing the fix, so they measure false alarms of a rule
that distrusts history when content disagrees. Fixed author/date; refs under refs/drop/.
usage: PROP_SCRATCH=... python -I bench/s2/build_drop.py
"""
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
BENCH = os.path.dirname(HERE)
ROOT = os.path.dirname(BENCH)
sys.path.insert(0, os.path.join(ROOT, 'scripts'))
sys.path.insert(0, BENCH)
sys.path.insert(0, HERE)
import s07_fork_fix as ff  # noqa: E402
import build_synthetic as bsyn  # noqa: E402
import build_syn2 as b2  # noqa: E402
from evaluate import load_entries  # noqa: E402

ENV = bsyn.ENV


def child(repo, parent, changes=None, patches=None, name='', msg=''):
    """Commit with parent `parent`: its tree with `patches` reverse-applied or files replaced."""
    os.makedirs(bsyn.TMP, exist_ok=True)
    idx = os.path.join(bsyn.TMP, 'idxd_' + name.replace('/', '_'))
    if os.path.exists(idx):
        os.remove(idx)
    env = dict(ENV, GIT_INDEX_FILE=idx)
    if b2.g(repo, 'read-tree', parent, env=env).returncode != 0:
        return None
    for patch in patches or []:
        for ctx in ('-C3', '-C1'):
            p = subprocess.run(['git', '-C', repo, 'apply', '--cached', ctx, '-R'], input=patch,
                               capture_output=True, env=env, timeout=600)
            if p.returncode == 0:
                break
        else:
            os.remove(idx)
            return None
    for path, data in (changes or {}).items():
        sha = b2.g(repo, 'hash-object', '-w', '--stdin', inp=data).stdout.decode().strip()
        b2.g(repo, 'update-index', '--add', '--cacheinfo', f'100644,{sha},{path}', env=env)
    tree = b2.g(repo, 'write-tree', env=env).stdout.decode().strip()
    os.remove(idx)
    if not tree or tree == b2.g(repo, 'rev-parse', parent + '^{tree}').stdout.decode().strip():
        return None
    sha = b2.g(repo, 'commit-tree', tree, '-p', parent, '-m', msg).stdout.decode().strip()
    if sha:
        b2.g(repo, 'update-ref', f'refs/drop/{name}', sha)
    return sha or None


def main():
    src = sys.argv[1] if len(sys.argv) > 1 else 'late'
    items = json.load(open(os.path.join(BENCH, 'splits', f'{src}.json'), encoding='utf-8'))
    entries = {}
    for d in sorted({it['entry_dir'] for it in items}):
        entries.update(load_entries(d))
    if src == 'late':
        items = [it for it in items if it.get('fix_ancestor')]
    else:  # post-fix releases whose history contains the fixed tag of their own line (S2a test data)
        keep = []
        for it in items:
            if it['truth'] != 'safe':
                continue
            repo = os.path.join(ff.NET, it['slug'] + '.git')
            F = bsyn.own_line_fix(entries[it['advisory']], it['path'], it['tag'])
            Ft = 'v' + F.lstrip('v') if F else None
            if Ft and ff.verify_commit(repo, Ft) and ff.is_ancestor(repo, Ft, it['tag']):
                keep.append(it)
        items = keep
    out = {'drop': [], 'keep_fmt': [], 'keep_move': []}
    log = []
    for it in items:
        repo = os.path.join(ff.NET, it['slug'] + '.git')
        L = ff.verify_commit(repo, it['tag'])
        fcs = ff.fix_commits(repo, entries[it['advisory']])
        if not L or not fcs:
            log.append((it['slug'], it['advisory'], it['tag'], 'no commit or no database fix commit'))
            continue
        files = sorted({f for c in fcs for f in ff.changed_go_files(repo, c + '^', c)})
        if not files:
            log.append((it['slug'], it['advisory'], it['tag'], 'fix touches no non-test go file'))
            continue
        ff.prefetch(repo, 'up', [(L, files)] + [(c + '^', files) for c in fcs] + [(c, files) for c in fcs])
        patches = [bsyn.patch_of(repo, c) for c in fcs]
        tag = f"{it['advisory']}/{it['path'].replace('/', '_')}/{it['tag']}"
        base = dict({k: it[k] for k in ('advisory', 'path', 'slug', 'entry_dir')}, base=it['tag'], late_tag=it['tag'],
                    patch_commits=fcs)
        made = []
        if all(patches):
            d = child(repo, L, patches=patches[::-1], name=f'drop/{tag}',
                      msg=f"drop {it['advisory']} {it['path']} {it['tag']} - db fix")
            if d:
                out['drop'].append(dict(base, tag=d, truth='vuln', kind='drop'))
                made.append('drop')
        fmt_ch, mv_ch = {}, {}
        for f in files:
            data = b2.blob(repo, L, f)
            if data is None:
                continue
            text = data.decode('utf-8', 'replace')
            # functions the fix touched, located in L by the fix commit's added lines
            fnames = set()
            for c in fcs:
                post = b2.blob(repo, c, f)
                if post is None:
                    continue
                pt = post.decode('utf-8', 'replace')
                regs = b2.changed_regions(repo, c + '^', c, f)
                fnames |= {n for n, _, _ in b2.touched(b2.functions(pt), regs)}
            funcs = [x for x in b2.functions(text) if x[0] in fnames]
            if not funcs:
                continue
            regions = [(a, a) for _, a, _ in funcs] + [(e, e) for _, _, e in funcs]
            fmt_ch[f] = b2.perturb_fmt(text, funcs, regions).encode()
            mv = b2.perturb_move(text, funcs, f)
            if mv:
                mv_ch[f], mv_ch[mv[1]] = mv[0].encode(), mv[2].encode()
        for v, ch in (('keep_fmt', fmt_ch), ('keep_move', mv_ch)):
            if ch:
                s = child(repo, L, changes=ch, name=f'{v}/{tag}', msg=f"{v} {it['advisory']} {it['path']} {it['tag']}")
                if s:
                    out[v].append(dict(base, tag=s, truth='safe', kind=v, files_changed=sorted(ch)))
                    made.append(v)
        log.append((it['slug'], it['advisory'], it['tag'], f'made {made}'))
    for v, rows in out.items():
        json.dump(rows, open(os.path.join(BENCH, 'splits', f'{src}_{v}.json'), 'w', encoding='utf-8', newline='\n'),
                  indent=0, ensure_ascii=False)
        print(f'{src}_{v}', len(rows), flush=True)
    json.dump(log, open(os.path.join(HERE, 'out', f'{src}_drop.log.json'), 'w', encoding='utf-8', newline='\n'), indent=0)


if __name__ == '__main__':
    main()
