"""S4 Q1: bench/evaluate.py with one change, the fix commits (anchors) given to the baselines
(bench/s4/PROTOCOL_S4.md). --anchors adv reproduces bench/evaluate.py; fade and line read the
per-item anchors computed by bench/s4/anchors.py with the locked FADE oracle. Matching code is unchanged.

Original docstring follows.

Frozen evaluator for patch-presence oracles on the silver-standard splits.

Runs one method over one split and writes per-item verdicts, metrics, runtime and memory.
  fade     analyse_pair() of the oracle in --oracle, content-only mode (ancestry evidence off,
           so the answer cannot leak from git history), exactly as s20_silver.py does
  redebug  ReDeBug-style window matcher of s20_silver.py (pre-patch window found -> vulnerable)
  pareco   PaReco-style per-hunk classifier (missed / patched / split / unidentified, majority vote)

The oracle is imported from --oracle (a scripts/ directory, e.g. inside a git worktree), so a
candidate cannot change this evaluator. Items and advisories are read from this checkout.
Primary metric: correct-decision rate C = (TP+TN)/N (abstentions count as not correct).
Guardrail:      wrong-decision rate W = (FP+FN)/N.

usage: python -I bench/evaluate.py --split dev --method fade --out bench/out/x.json
                                   [--oracle <scripts dir>] [--workers 6] [--limit N] [--full]
"""
import argparse
import collections
import concurrent.futures as cf
import glob
import hashlib
import importlib
import json
import os
import re
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # bench/, as in evaluate.py
ROOT = os.path.dirname(HERE)
EVAL_VERSION = 'bench-eval-1'
TO_LABEL = {'UNPATCHED': 'vuln', 'PARTIAL': 'vuln', 'LIKELY_UNPATCHED': 'vuln', 'PATCHED': 'safe',
            'NOT_AFFECTED': 'safe', 'LIKELY_PATCHED': 'safe'}
HUNK_HDR = re.compile(r'^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@')


def sha256_file(path):
    return hashlib.sha256(open(path, 'rb').read()).hexdigest()


def load_entries(entry_dir):
    out = {}
    d = os.path.join(ROOT, entry_dir)
    for f in glob.glob(os.path.join(d, 'vulndb', '*.json')) + glob.glob(os.path.join(d, 'supplementary', '*.json')) \
            + glob.glob(os.path.join(d, '*.json')):
        e = json.load(open(f, encoding='utf-8'))
        if isinstance(e, dict) and 'id' in e and 'affected' in e:
            out[e['id']] = e
    return out


def metrics(rows, key='label'):
    n = len(rows)
    tp = sum(1 for r in rows if r[key] == 'vuln' and r['truth'] == 'vuln')
    fp = sum(1 for r in rows if r[key] == 'vuln' and r['truth'] == 'safe')
    tn = sum(1 for r in rows if r[key] == 'safe' and r['truth'] == 'safe')
    fn = sum(1 for r in rows if r[key] == 'safe' and r['truth'] == 'vuln')
    dec = tp + fp + tn + fn
    nv = sum(1 for r in rows if r['truth'] == 'vuln')
    ns = n - nv
    rnd = lambda x: round(x, 4) if x is not None else None  # noqa: E731
    return {'n': n, 'decided': dec, 'TP': tp, 'FP': fp, 'TN': tn, 'FN': fn,
            'C_correct_rate': rnd((tp + tn) / n) if n else None,
            'W_wrong_rate': rnd((fp + fn) / n) if n else None,
            'coverage': rnd(dec / n) if n else None,
            'accuracy_decided': rnd((tp + tn) / dec) if dec else None,
            'precision_vuln': rnd(tp / (tp + fp)) if tp + fp else None,
            'recall_vuln_all': rnd(tp / nv) if nv else None,
            'FPR_all_safe': rnd(fp / ns) if ns else None,
            'safe_correct_all': rnd(tn / ns) if ns else None}


class MemSampler(threading.Thread):
    """Peak RSS of this process plus its git children, sampled every 0.25 s."""

    def __init__(self):
        super().__init__(daemon=True)
        self.peak, self.stop = 0, False

    def run(self):
        try:
            import psutil
        except ImportError:
            return
        me = psutil.Process()
        while not self.stop:
            try:
                rss = me.memory_info().rss + sum(c.memory_info().rss for c in me.children(recursive=True))
                self.peak = max(self.peak, rss)
            except Exception:
                pass
            time.sleep(0.25)


def git_state(path):
    top = subprocess.run(['git', '-C', path, 'rev-parse', '--show-toplevel'], capture_output=True, text=True)
    if top.returncode != 0:
        return None, None
    head = subprocess.run(['git', '-C', path, 'rev-parse', 'HEAD'], capture_output=True, text=True).stdout.strip()
    dirty = subprocess.run(['git', '-C', path, 'status', '--porcelain', '--', '.'], capture_output=True,
                           text=True).stdout.strip()
    return head, bool(dirty)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--split', required=True,
                    choices=['dev', 'gate', 'final', 'dev_syn', 'gate_syn', 'final_syn', 'devx', 'devx_syn', 'preintro', 'late',
                             # S2 post-lock probes (bench/s2/PROTOCOL_S2.md)
                             'final_syn2', 'final_syn2_fmt', 'final_syn2_move', 'final_syn2_rename',
                             'late_drop', 'late_keep_fmt', 'late_keep_move',
                             'final_drop', 'final_keep_fmt', 'final_keep_move'])
    ap.add_argument('--method', default='fade', choices=['redebug', 'pareco'])
    ap.add_argument('--anchors', default='adv', choices=['adv', 'fade', 'line'])
    ap.add_argument('--anchors-file', help='bench/s4/out/anchors_<split>.json (fade, line)')
    ap.add_argument('--oracle', default=os.path.join(ROOT, 'scripts'))
    ap.add_argument('--out', required=True)
    ap.add_argument('--workers', type=int, default=6)
    ap.add_argument('--limit', type=int, default=0)
    ap.add_argument('--full', action='store_true', help='keep the full oracle record per item (diagnostics)')
    ap.add_argument('--flags', default='', help='oracle switches for ablations, e.g. own_line=0,fix_only_sig=0')
    ap.add_argument('--mode', default='content', choices=['content', 'full'],
                    help='content: ancestry evidence off (silver protocol); full: normal real-world mode')
    args = ap.parse_args()
    flags = {k: bool(int(v)) for k, v in (kv.split('=') for kv in args.flags.split(',') if kv)}

    oracle = os.path.abspath(args.oracle)
    sys.path.insert(0, oracle)
    ff = importlib.import_module('s07_fork_fix')
    assert os.path.dirname(os.path.abspath(ff.__file__)) == oracle, ff.__file__

    split_path = os.path.join(HERE, 'splits', f'{args.split}.json')
    items = json.load(open(split_path, encoding='utf-8'))
    if args.limit:
        items = items[:args.limit]
    entries = {}
    for d in sorted({it['entry_dir'] for it in items}):
        entries.update(load_entries(d))
    sig_cache = {}
    anch = json.load(open(args.anchors_file, encoding='utf-8'))['anchors'] if args.anchors != 'adv' else None

    def pick(it, repo, e):
        if args.anchors == 'adv':
            return ff.fix_commits(repo, e)
        a = anch['|'.join(str(it[k]) for k in ('slug', 'advisory', 'path', 'tag'))]
        if args.anchors == 'line' and a['line']:
            return list(a['line'])
        return list(a['fade'])

    def fade(it, e, repo):
        sha = ff.verify_commit(repo, it['tag'])
        if not sha:
            return 'unknown', {'verdict': 'UNKNOWN', 'method': 'tag unresolved'}
        c = {'sha': sha, 'ancestry_base': it.get('base', it['tag']), 'remote': 'up'}
        ff._CFG.ancestry = args.mode == 'full'
        for k, v in flags.items():
            setattr(ff._CFG, k, v)
        try:
            rec = ff.analyse_pair(repo, e, it['path'], c, sig_cache)
        finally:
            ff._CFG.ancestry = True
            for k in flags:
                delattr(ff._CFG, k)
        return TO_LABEL.get(rec['verdict'], 'unknown'), rec

    def redebug(it, e, repo, n=3):
        sha = ff.verify_commit(repo, it['tag'])
        fcs = pick(it, repo, e)
        if not sha or not fcs:
            return 'unknown', {'method': 'no fix commit' if sha else 'tag unresolved'}
        _, files = ff.fix_scope(repo, e, it['path'], fcs)
        if not files:
            return 'unknown', {'method': 'no fix files'}
        windows = []
        for fc in fcs:
            ff.prefetch(repo, 'up', [(fc + '^', files)])
            for f in files:
                pre = ff.git(repo, 'show', f'{fc}^:{f}').stdout.splitlines()
                for h in ff.git(repo, 'diff', '--unified=0', f'{fc}^', fc, '--', f).stdout.splitlines():
                    if not h.startswith('@@'):
                        continue
                    old = h.split()[1].lstrip('-').split(',')
                    start, cnt = int(old[0]), int(old[1]) if len(old) > 1 else 1
                    lo, hi = max(0, start - 1 - n), min(len(pre), start - 1 + max(cnt, 0) + n)
                    win = [x for x in (ff.norm(y) for y in pre[lo:hi]) if x]
                    if len(win) >= 3:
                        windows.append((f, win))
        if not windows:
            return 'unknown', {'method': 'no window'}
        ff.prefetch(repo, 'up', [(sha, files)])
        for f, win in windows:
            text = ff.norm_text(repo, sha, f)[0]
            if text and ''.join(win) in text:
                return 'vuln', {'method': 'window found'}
        return 'safe', {'method': 'no window found'}

    def pareco(it, e, repo, n=4):
        """PaReco-style re-implementation for Go (Ramkisoen et al., ESEC/FSE 2022): every hunk of the
        advisory's fix commits gets a normalised pre-window (n context + deleted + n context lines of the
        parent) and post-window (n context + added + n context lines of the fix); in the target file (same
        path; moved files count as missing) a hunk is 'missed' (pre found, post not), 'patched' (post found,
        pre not), 'split' (both) or 'unidentified' (neither). The patch is missed / patched by majority of
        the missed and patched hunks; a tie or no such hunk abstains. No calibration, no quorum."""
        sha = ff.verify_commit(repo, it['tag'])
        fcs = pick(it, repo, e)
        if not sha or not fcs:
            return 'unknown', {'method': 'no fix commit' if sha else 'tag unresolved'}
        _, files = ff.fix_scope(repo, e, it['path'], fcs)
        if not files:
            return 'unknown', {'method': 'no fix files'}
        hunks = []
        for fc in fcs:
            ff.prefetch(repo, 'up', [(fc + '^', files), (fc, files)])
            for f in files:
                pre = ff.git(repo, 'show', f'{fc}^:{f}').stdout.splitlines()
                post = ff.git(repo, 'show', f'{fc}:{f}').stdout.splitlines()
                for h in ff.git(repo, 'diff', '--unified=0', f'{fc}^', fc, '--', f).stdout.splitlines():
                    m = HUNK_HDR.match(h)
                    if not m:
                        continue
                    os_, oc = int(m.group(1)), int(m.group(2) or 1)
                    ns, nc = int(m.group(3)), int(m.group(4) or 1)
                    o0 = os_ - 1 if oc else os_
                    n0 = ns - 1 if nc else ns
                    prew = [x for x in (ff.norm(y) for y in pre[max(0, o0 - n):o0 + oc + n]) if x]
                    postw = [x for x in (ff.norm(y) for y in post[max(0, n0 - n):n0 + nc + n]) if x]
                    if prew != postw and len(prew) >= 2 and len(postw) >= 2:
                        hunks.append((f, ''.join(prew), ''.join(postw)))
        if not hunks:
            return 'unknown', {'method': 'no hunk window'}
        ff.prefetch(repo, 'up', [(sha, files)])
        votes = collections.Counter()
        texts = {}
        for f, prew, postw in hunks:
            if f not in texts:
                p = ff.git(repo, 'show', f'{sha}:{f}')
                texts[f] = ''.join(ff.norm(x) for x in p.stdout.splitlines()) if p.returncode == 0 else None
            text = texts[f]
            if text is None:
                votes['unidentified'] += 1
                continue
            a, b = prew in text, postw in text
            votes['missed' if a and not b else 'patched' if b and not a else 'split' if a and b else 'unidentified'] += 1
        how = 'hunks ' + ','.join(f'{k}={v}' for k, v in sorted(votes.items()))
        if votes['missed'] > votes['patched']:
            return 'vuln', {'method': how}
        if votes['patched'] > votes['missed']:
            return 'safe', {'method': how}
        return 'unknown', {'method': how}

    fn = {'fade': fade, 'redebug': redebug, 'pareco': pareco}[args.method]

    def one(it):
        e = entries[it['advisory']]
        repo = os.path.join(ff.NET, it['slug'] + '.git')
        r = {k: it[k] for k in ('advisory', 'path', 'slug', 'tag', 'truth', 'base', 'kind') if k in it}
        t0 = time.time()
        try:
            lab, rec = fn(it, e, repo)
            r['label'], r['verdict'], r['how'] = lab, rec.get('verdict'), str(rec.get('method'))[:160]
            if args.full:
                r['rec'] = json.loads(json.dumps(rec, default=str))
        except Exception as ex:  # an execution failure is recorded, never silently dropped
            r['label'], r['verdict'], r['how'] = 'unknown', 'ERROR', repr(ex)[:160]
        r['secs'] = round(time.time() - t0, 2)
        return r

    mem = MemSampler()
    mem.start()
    t0 = time.time()
    with cf.ThreadPoolExecutor(args.workers) as ex:
        rows = list(ex.map(one, items))
    wall = time.time() - t0
    mem.stop = True
    head, dirty = git_state(oracle)
    res = {
        'meta': {'evaluator': EVAL_VERSION, 'evaluator_sha256': sha256_file(os.path.abspath(__file__)),
                 'split': args.split, 'split_sha256': sha256_file(split_path), 'method': args.method,
                 'oracle_dir': oracle, 'oracle_commit': head, 'oracle_dirty': dirty,
                 'oracle_s07_sha256': sha256_file(os.path.join(oracle, 's07_fork_fix.py')),
                 'workers': args.workers, 'limit': args.limit, 'flags': flags, 'mode': args.mode, 'anchors': args.anchors,
                 'started': time.strftime('%Y-%m-%dT%H:%M:%S', time.localtime(t0)),
                 'wall_seconds': round(wall, 1), 'item_seconds_sum': round(sum(r['secs'] for r in rows), 1),
                 'peak_rss_mb': round(mem.peak / 2 ** 20, 1),
                 'errors': sum(1 for r in rows if r['verdict'] == 'ERROR')},
        'metrics': metrics(rows),
        'by_repo': {s: metrics([r for r in rows if r['slug'] == s]) for s in sorted({r['slug'] for r in rows})},
        'how': dict(collections.Counter(f"{r['truth']}|{r['label']}|{r['how'][:60]}" for r in rows).most_common()),
        'rows': rows,
    }
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, 'w', encoding='utf-8', newline='\n') as f:
        json.dump(res, f, indent=1, ensure_ascii=False)
    m = res['metrics']
    print(json.dumps({'split': args.split, 'method': args.method, 'C': m['C_correct_rate'], 'W': m['W_wrong_rate'],
                      'coverage': m['coverage'], 'TP': m['TP'], 'FP': m['FP'], 'TN': m['TN'], 'FN': m['FN'],
                      'precision_vuln': m['precision_vuln'], 'wall_s': res['meta']['wall_seconds'],
                      'peak_rss_mb': res['meta']['peak_rss_mb'], 'errors': res['meta']['errors'],
                      'oracle_commit': head, 'oracle_dirty': dirty}))


if __name__ == '__main__':
    main()
