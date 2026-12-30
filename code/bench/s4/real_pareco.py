"""S4 Q2: PaReco-style on the real fork pairs (223 identity-labelled, 80 reviewed), and the aggregate of
every method on those pairs under the audited labels (bench/s4/PROTOCOL_S4.md).

The matcher is bench/evaluate.py's PaReco-style, unchanged, except that the target is the fork commit
(fetched from the fork's remote) instead of an upstream release. Helpers come from scripts/ (the module
the baselines used in S2). Anchors: adv = database-listed fix commits; fade = FADE's anchors
(bench/s4/anchors.py --real); line = FADE's release-line commits (amendment S4a).

Per-pair outputs name forks: they go to <PROP_DATA>/derived/s4_real_pareco_<anchors>.json (never commit).
usage: PROP_SCRATCH=... PROP_DATA=<main>/data python -I bench/s4/real_pareco.py run --anchors adv
       PROP_SCRATCH=... PROP_DATA=<main>/data python -I bench/s4/real_pareco.py aggregate --labels <final_labels.json>
"""
import argparse
import collections
import concurrent.futures as cf
import json
import os
import re
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
BENCH = os.path.dirname(HERE)
ROOT = os.path.dirname(BENCH)
sys.path.insert(0, os.path.join(ROOT, 'scripts'))
sys.path.insert(0, os.path.join(BENCH, 's2'))
import common  # noqa: E402
import s07_fork_fix as ff  # noqa: E402
import eval_real  # noqa: E402

DER = os.path.join(common.DATA, 'derived')
eval_real.DER = DER
HUNK_HDR = re.compile(r'^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@')


def pareco(k, e, fcs, n=4):
    """bench/evaluate.py pareco(), target = fork commit k['fork_commit'] read through the fork remote."""
    repo = k['repo_dir']
    fpath, _ = k['fork'].rsplit('@', 1)
    remote = ff.remote_name(ff.fork_url(fpath))
    sha = ff.verify_commit(repo, k['fork_commit'])
    if not sha or not fcs:
        return 'unknown', 'no fix commit' if sha else 'commit unresolved'
    _, files = ff.fix_scope(repo, e, k['module'], fcs)
    if not files:
        return 'unknown', 'no fix files'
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
        return 'unknown', 'no hunk window'
    ff.prefetch(repo, remote, [(sha, files)])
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
        return 'vuln', how
    if votes['patched'] > votes['missed']:
        return 'safe', how
    return 'unknown', how


def run(args):
    entries = {e['id']: e for e in ff.load_entries()}
    items = eval_real.targets(ff)
    anch = None
    if args.anchors in ('fade', 'line'):
        anch = json.load(open(os.path.join(DER, 's4_anchors_real.json'), encoding='utf-8'))['anchors']

    def one(it):
        e = entries[it['advisory']]
        a = anch[it['set'] + '|' + it['key']] if anch else None
        fcs = ff.fix_commits(it['repo_dir'], e) if a is None else (a['line'] or a['fade']) if args.anchors == 'line' else a['fade']
        try:
            lab, how = pareco(it, e, fcs)
        except Exception as ex:
            lab, how = 'unknown', 'ERROR ' + repr(ex)[:120]
        return {'pareco': lab, 'how': how}

    t0 = time.time()
    with cf.ThreadPoolExecutor(args.workers) as ex:
        res = list(ex.map(one, items))
    rows = [dict({k: it[k] for k in ('set', 'key', 'truth', 'advisory', 'module')}, identity=it.get('identity'), **r)
            for it, r in zip(items, res)]
    out = {'meta': {'method': 'pareco', 'anchors': args.anchors, 'wall_s': round(time.time() - t0, 1)}, 'rows': rows}
    json.dump(out, open(os.path.join(DER, f's4_real_pareco_{args.anchors}.json'), 'w', encoding='utf-8', newline='\n'),
              indent=1)
    print('pareco', args.anchors, 'items', len(rows), 'wall_s', out['meta']['wall_s'],
          'errors', sum(1 for r in rows if r['how'].startswith('ERROR')))


def stats(pred, truth):
    n = len(truth)
    tp = sum(p == 'vuln' and t == 'vuln' for p, t in zip(pred, truth))
    fp = sum(p == 'vuln' and t == 'safe' for p, t in zip(pred, truth))
    tn = sum(p == 'safe' and t == 'safe' for p, t in zip(pred, truth))
    fn = sum(p == 'safe' and t == 'vuln' for p, t in zip(pred, truth))
    nv = sum(t == 'vuln' for t in truth)
    pr = tp / (tp + fp) if tp + fp else None
    rc = tp / nv if nv else None
    f1 = 2 * pr * rc / (pr + rc) if pr and rc else None
    r = lambda x: None if x is None else round(x, 4)  # noqa: E731
    return {'n': n, 'TP': tp, 'FP': fp, 'TN': tn, 'FN': fn, 'unknown': n - tp - fp - tn - fn,
            'C': r((tp + tn) / n), 'W': r((fp + fn) / n), 'precision': r(pr), 'recall': r(rc), 'f1': r(f1)}


def aggregate(args):
    """Every method on the identity pairs (identity labels) and on the reviewed pairs (audited labels)."""
    lab = json.load(open(args.labels, encoding='utf-8'))
    priv = os.path.dirname(os.path.dirname(os.path.abspath(args.labels)))
    key_of = {}
    for n in ('real1', 'real2'):
        for r in json.load(open(os.path.join(priv, n + '_manifest.json'), encoding='utf-8')):
            key_of[f"case{r['source_case']}"] = r['audit_id']
    to = {'VULNERABLE': 'vuln', 'NOT_VULNERABLE': 'safe', 'UNCLEAR': None}
    load = lambda f: json.load(open(os.path.join(DER, f), encoding='utf-8'))['rows']  # noqa: E731
    per = {}
    for name, f, col in (('FADE', 's2_real_dropfix_full.json', 'oracle'), ('FADE (no step 2b)', 's2_real_n12_full.json', 'oracle'),
                         ('LineSig', 's2_real_m0_full.json', 'oracle'),
                         ('LineSig + relaxed thresholds', 's2_real_t0_full.json', 'oracle'),
                         ('PaReco-style (adv)', 's4_real_pareco_adv.json', 'pareco'),
                         ('PaReco-style (fade)', 's4_real_pareco_fade.json', 'pareco'),
                         ('PaReco-style (line, S4a)', 's4_real_pareco_line.json', 'pareco')):
        per[name] = {(r['set'], r['key']): r[col] for r in load(f)}
    base = {(r['set'], r['key']): r for r in load('s2_real_baselines.json')}
    for m in ('version', 'base', 'history', 'history+patch-id', 'redebug'):
        per[m] = {k: r[m] for k, r in base.items()}
    rows = load('s4_real_pareco_adv.json')
    sets = {'identity': [], 'reviewed_all': [], 'reviewed_round2': []}
    for r in rows:
        k = (r['set'], r['key'])
        if r['set'] == 'identity':
            sets['identity'].append((k, r['truth']))
        else:
            t = to[lab[key_of[r['key']]]]
            if t is None:
                continue
            sets['reviewed_all'].append((k, t))
            if r['set'] == 'reviewed_round2':
                sets['reviewed_round2'].append((k, t))
    out = {}
    for s, kt in sets.items():
        out[s] = {m: stats([per[m][k] for k, _ in kt], [t for _, t in kt]) for m in per}
        print(f"== {s}: n={len(kt)} vuln={sum(t == 'vuln' for _, t in kt)}")
        for m, v in out[s].items():
            print(f"  {m:30s} C={v['C']} W={v['W']} P={v['precision']} R={v['recall']} F1={v['f1']} unk={v['unknown']}")
    json.dump(out, open(os.path.join(HERE, 'results_real_s4.json'), 'w', encoding='utf-8', newline='\n'), indent=1)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('cmd', choices=['run', 'aggregate'])
    ap.add_argument('--anchors', default='adv', choices=['adv', 'fade', 'line'])
    ap.add_argument('--labels')
    ap.add_argument('--workers', type=int, default=6)
    args = ap.parse_args()
    run(args) if args.cmd == 'run' else aggregate(args)


if __name__ == '__main__':
    main()
