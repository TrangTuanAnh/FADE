"""S4 Q1: bench/s2/blockscope_eval.py with one change, the fix commits (anchors) that select the
BlockScope hunks and target files (bench/s4/PROTOCOL_S4.md): --anchors adv (as in S2), fade or line
(read from bench/s4/out/anchors_<split>.json). BlockScope and the adapter are otherwise unchanged.

Original docstring follows.

E5: BlockScope (Yi et al., NDSS 2023; github.com/VPRLab/BlockScope @2bfbc6e) as a baseline.

BlockScope's own code decides; this adapter only supplies inputs and reads its output:
  patch    BlockScope takes one hand-written hunk per vulnerability (sha, file, add/del line range; its
           Ethereum input file has one hunk for each of its 6 CVEs). Here the hunk is chosen without a
           human: the largest hand-written (not generated) non-test .go hunk of at most 60 lines of the advisory's database-listed fix commits. A second
           reading runs the 4 largest such hunks and calls the target vulnerable if any hunk reads VULN.
  target   BlockScope greps a checked-out target repository. The target here is a git directory holding
           the non-test .go files the fix commits change, at the item's commit: the same scope that the
           ReDeBug and PaReco re-implementations read (a whole-repository checkout per item is out of reach
           for 2,000+ items; a fix moved to another file is therefore missed, as by those two).
  output   "* VULN DETECTED *" -> vuln, "* VULN FIXED *" -> safe, anything else -> unknown.
Unused BlockScope imports (selenium, PyGithub, requests: fix-delay feature only) are stubbed.
Run with the venv that has nltk, strsimpy, GitPython and PyDriller:
  PROP_SCRATCH=... <venv>/python -I bench/s2/blockscope_eval.py --split final --out bench/out/blockscope_final.json
"""
import argparse
import concurrent.futures as cf
import contextlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import types

HERE = os.path.dirname(os.path.abspath(__file__))
BENCH = os.path.dirname(HERE)
ROOT = os.path.dirname(BENCH)
BS = os.environ.get('BLOCKSCOPE', os.path.join(os.environ.get('PROP_SCRATCH', os.path.join(os.path.expanduser('~'), '.cache', 'fade')), 'tools', 'BlockScope'))
sys.path.insert(0, os.path.join(ROOT, 'scripts'))
sys.path.insert(0, BENCH)
import s07_fork_fix as ff  # noqa: E402
from evaluate import load_entries, metrics  # noqa: E402

for name in ('selenium', 'selenium.webdriver', 'selenium.webdriver.common', 'selenium.webdriver.common.by',
             'selenium.common', 'selenium.common.exceptions', 'github', 'github.GithubException', 'requests',
             'requests.exceptions'):
    sys.modules.setdefault(name, types.ModuleType(name))
sys.modules['selenium'].webdriver = sys.modules['selenium.webdriver']
sys.modules['selenium.common.exceptions'].NoSuchElementException = Exception
sys.modules['selenium.webdriver.common.by'].By = object
sys.modules['github'].Github = object
sys.modules['github.GithubException'].UnknownObjectException = Exception
sys.modules['requests.exceptions'].ReadTimeout = Exception
sys.modules['requests'].exceptions = sys.modules['requests.exceptions']
sys.path.insert(0, BS)
sys.path.insert(0, os.path.join(BS, 'src'))
from src import block_scope as bs  # noqa: E402
from src.util import select_code_lines  # noqa: E402
from src.extractor import extract_patch_keyinfo  # noqa: E402

HUNK = re.compile(r'^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@')
LOCK = threading.Lock()  # BlockScope prints; stdout capture is process-wide


GENERATED = ('.pb.go', '.pulsar.go', '.pb.gw.go', '_gen.go', '.gen.go')
MAX_HUNK = 60  # BlockScope's own inputs are hunks of a few lines


def generated(repo, c, f):
    if f.endswith(GENERATED):
        return True
    head = ff.git(repo, 'show', f'{c}:{f}').stdout[:600]
    return 'Code generated' in head and 'DO NOT EDIT' in head


def hunks(repo, fcs):
    """Hand-written, non-test .go hunks of the fix, largest first, as BlockScope inputs. Generated code
    is skipped and hunks longer than MAX_HUNK lines are used only if nothing smaller exists."""
    out = []
    for c in fcs:
        files = ff.changed_go_files(repo, c + '^', c)
        ff.prefetch(repo, 'up', [(c, files), (c + '^', files)])
        for f in files:
            if generated(repo, c, f):
                continue
            for h in ff.git(repo, 'diff', '--unified=0', '--no-color', c + '^', c, '--', f).stdout.splitlines():
                m = HUNK.match(h)
                if not m:
                    continue
                os_, oc, ns, nc = int(m.group(1)), int(m.group(2) or 1), int(m.group(3)), int(m.group(4) or 1)
                out.append({'sha': c, 'file': f, 'size': oc + nc,
                            'del_info': (os_, os_ + oc - 1) if oc else None,
                            'add_info': (ns, ns + nc - 1) if nc else None, 'up_info': None, 'down_info': None})
    small = sorted((h for h in out if h['size'] <= MAX_HUNK), key=lambda h: -h['size'])
    return small or sorted(out, key=lambda h: h['size'])[:1]


def commit_info(repo, sha, path, del_info, add_info):
    """BlockScope's fetcher.fetch_commit_info() with the file versions read by `git show` instead of
    PyDriller (which cannot read a blobless repository); the code-line selection is BlockScope's own."""
    old = ff.git(repo, 'show', f'{sha}^:{path}').stdout
    new = ff.git(repo, 'show', f'{sha}:{path}').stdout
    if not old or not new:
        return {}
    old_lines, new_lines = old.split('\n'), new.split('\n')
    if del_info and add_info:
        return {'del': select_code_lines(old_lines, del_info[0] - 1, 'down', end=del_info[1]),
                'add': select_code_lines(new_lines, add_info[0] - 1, 'down', end=add_info[1]),
                'up': sorted(select_code_lines(old_lines, del_info[0], 'up'), key=lambda t: t[0]),
                'down': select_code_lines(new_lines, add_info[1], 'down')}
    if del_info:
        return {'del': select_code_lines(old_lines, del_info[0] - 1, 'down', end=del_info[1]), 'add': None,
                'up': sorted(select_code_lines(old_lines, del_info[0], 'up'), key=lambda t: t[0]),
                'down': select_code_lines(old_lines, del_info[1], 'down')}
    return {'del': None, 'add': select_code_lines(new_lines, add_info[0] - 1, 'down', end=add_info[1]),
            'up': sorted(select_code_lines(new_lines, add_info[0], 'up'), key=lambda t: t[0]),
            'down': select_code_lines(new_lines, add_info[1], 'down')}


def process(repo, h):
    """BlockScope's process_patches() for one hunk."""
    ff.prefetch(repo, 'up', [(h['sha'] + '^', [h['file']]), (h['sha'], [h['file']])])
    ptype = 'CHA' if h['add_info'] and h['del_info'] else 'ADD' if h['add_info'] else 'DEL'
    patch_info, general = commit_info(repo, h['sha'], h['file'], h['del_info'], h['add_info']), {}
    if 'up' not in patch_info or 'down' not in patch_info:
        return None
    return {'sha': h['sha'], 'code_file': h['file'], 'func_info': None, 'patch_type': ptype,
            'up_info': None, 'down_info': None, 'patch_info': patch_info, 'general_info': general,
            'key_info': extract_patch_keyinfo(patch_info)}


def target_dir(repo, sha, files, remote='up'):
    """A git directory holding `files` as they are at `sha` (absent files are left out)."""
    present = [f for f in ff.git(repo, 'ls-tree', '-r', '--name-only', sha, '--', *files).stdout.split()]
    ff.prefetch(repo, remote, [(sha, present)])
    d = tempfile.mkdtemp(prefix='bs_', dir=os.path.join(HERE, 'out'))
    for f in present:
        data = subprocess.run(['git', '-C', repo, 'show', f'{sha}:{f}'], capture_output=True).stdout
        p = os.path.join(d, f)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        open(p, 'wb').write(data)
    subprocess.run(['git', '-C', d, 'init', '-q'], check=True)
    subprocess.run(['git', '-C', d, '-c', 'core.autocrlf=false', 'add', '-A'], check=True)
    return d


def run_bs(target, patch):
    buf = io.StringIO()
    with LOCK, contextlib.redirect_stdout(buf):
        try:
            bs.main(target, patch)
        except Exception as ex:  # BlockScope crashes on some inputs; that is an abstention
            print('* ERROR *', repr(ex)[:120])
    out = buf.getvalue()
    return 'vuln' if '* VULN DETECTED *' in out else 'safe' if '* VULN FIXED *' in out else 'unknown'


ENTRIES, PCACHE, ANCH = {}, {}, {}
MODE = ['adv']


def init_worker(entry_dirs, anchors_file=None, mode='adv'):
    for d in entry_dirs:
        ENTRIES.update(load_entries(d))
    MODE[0] = mode
    if anchors_file:
        ANCH.update(json.load(open(anchors_file, encoding='utf-8'))['anchors'])


def pick(it, repo):
    if MODE[0] == 'adv':
        return ff.fix_commits(repo, ENTRIES[it['advisory']])
    a = ANCH['|'.join(str(it[k]) for k in ('slug', 'advisory', 'path', 'tag'))]
    return list(a['line']) if MODE[0] == 'line' and a['line'] else list(a['fade'])


def patches(repo, adv, fcs):
    if (repo, adv, tuple(fcs)) not in PCACHE:
        hs = hunks(repo, fcs)[:4] if fcs else []
        files = sorted({f for c in fcs for f in ff.changed_go_files(repo, c + '^', c) if not generated(repo, c, f)})
        PCACHE[(repo, adv, tuple(fcs))] = ([process(repo, h) for h in hs], files)
    return PCACHE[(repo, adv, tuple(fcs))]


def one(it):
    repo = os.path.join(ff.NET, it['slug'] + '.git')
    sha = ff.verify_commit(repo, it['tag'])
    if not sha:
        return 'unknown', 'unknown', 'tag unresolved'
    ps, files = patches(repo, it['advisory'], pick(it, repo))
    if not ps or ps[0] is None:
        return 'unknown', 'unknown', 'no usable hunk'
    d = target_dir(repo, sha, files, remote=it.get('remote', 'up'))
    try:
        first = run_bs(d, ps[0])
        every = [run_bs(d, p) for p in ps if p is not None]
    finally:  # git marks its objects read-only on Windows
        shutil.rmtree(d, onerror=lambda f, p, e: (os.chmod(p, 0o666), f(p)))
    anyv = 'vuln' if 'vuln' in every else 'safe' if 'safe' in every else 'unknown'
    return first, anyv, f'{len(every)} hunks'


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--split', required=True)
    ap.add_argument('--out', required=True)
    ap.add_argument('--workers', type=int, default=6)
    ap.add_argument('--limit', type=int, default=0)
    ap.add_argument('--anchors', default='adv', choices=['adv', 'fade', 'line'])
    ap.add_argument('--anchors-file')
    args = ap.parse_args()
    items = json.load(open(os.path.join(BENCH, 'splits', f'{args.split}.json'), encoding='utf-8'))
    if args.limit:
        items = items[:args.limit]
    order = sorted(range(len(items)), key=lambda i: (items[i]['slug'], items[i]['advisory']))
    t0 = time.time()
    with cf.ProcessPoolExecutor(args.workers, initializer=init_worker,
                                initargs=(sorted({it['entry_dir'] for it in items}), args.anchors_file, args.anchors)) as ex:
        res_sorted = list(ex.map(one, [items[i] for i in order], chunksize=6))
    res = [None] * len(items)
    for i, r in zip(order, res_sorted):
        res[i] = r
    rows = [dict({k: it[k] for k in ('advisory', 'path', 'slug', 'tag', 'truth')}, label=a, label_any=b, how=h)
            for it, (a, b, h) in zip(items, res)]
    out = {'meta': {'split': args.split, 'method': 'blockscope', 'blockscope_commit': '2bfbc6e', 'anchors': args.anchors,
                    'scope': 'files changed by the database-listed fix commits', 'wall_seconds': round(time.time() - t0, 1)},
           'metrics': metrics(rows), 'metrics_any_hunk': metrics(rows, key='label_any'), 'rows': rows}
    json.dump(out, open(os.path.join(ROOT, args.out), 'w', encoding='utf-8', newline='\n'), indent=1)
    print(args.split, json.dumps(out['metrics']), json.dumps(out['metrics_any_hunk']), out['meta']['wall_seconds'])


if __name__ == '__main__':
    main()
