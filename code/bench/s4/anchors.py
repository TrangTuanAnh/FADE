"""S4 Q1/Q2: the fix commits (anchors) that FADE uses for each item, computed with the locked oracle's
own functions and in the same order as its _analyse_pair (bench/s4/PROTOCOL_S4.md).

  adv   database-listed FIX commits (what the baselines receive today)
  fade  adv; if empty, recover_fix_commits on the release-line window P..F of the item's base
  line  line_commits(P, F, fade): the fix and its backports on that line, when there are fix files;
        empty otherwise (the baseline then falls back to fade)

usage: PROP_SCRATCH=... python -I bench/s4/anchors.py --split final --out bench/s4/out/anchors_final.json
       PROP_SCRATCH=... PROP_DATA=<main>/data python -I bench/s4/anchors.py --real --out <main>/data/derived/s4_anchors_real.json
"""
import argparse
import concurrent.futures as cf
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
BENCH = os.path.dirname(HERE)
ROOT = os.path.dirname(BENCH)
sys.path.insert(0, os.path.join(ROOT, 'oracles', 'fade'))
sys.path.insert(0, BENCH)
import s07_fork_fix as ff  # noqa: E402
from evaluate import load_entries  # noqa: E402


def item_key(it):
    return '|'.join(str(it[k]) for k in ('slug', 'advisory', 'path', 'tag'))


def anchors(repo, e, path, base):
    out = {'adv': [], 'fade': [], 'line': [], 'rule': None, 'fixtag': None, 'prev_tag': None}
    fixv = ff.line_fix(e, path, base)
    fixtag = None
    if fixv:
        t = 'v' + fixv.lstrip('v')
        if ff.git(repo, 'rev-parse', '-q', '--verify', f'refs/tags/{t}').returncode == 0:
            fixtag = t
    fcs = ff.fix_commits(repo, e)
    out['adv'] = list(fcs)
    if not fcs and fixtag and ff.flag('recover_fix'):
        fcs, rule = ff.recover_fix_commits(repo, e, ff.prev_tag(repo, fixtag), fixtag)
        out['rule'] = rule
    out['fade'] = list(fcs)
    _, files = ff.fix_scope(repo, e, path, fcs)
    pt = ff.prev_tag(repo, fixtag) if fixtag else None
    out['fixtag'], out['prev_tag'] = fixtag, pt
    if pt and fixtag and files and fcs:
        out['line'] = ff.line_commits(repo, pt, fixtag, fcs)
    return out


def bench_items(split):
    items = json.load(open(os.path.join(BENCH, 'splits', f'{split}.json'), encoding='utf-8'))
    entries = {}
    for d in sorted({it['entry_dir'] for it in items}):
        entries.update(load_entries(d))
    return [(item_key(it), os.path.join(ff.NET, it['slug'] + '.git'), entries[it['advisory']], it['path'],
             it.get('base', it['tag'])) for it in items]


def real_items():
    sys.path.insert(0, os.path.join(BENCH, 's2'))
    import eval_real  # noqa: E402
    import common  # noqa: E402
    eval_real.DER = os.path.join(common.DATA, 'derived')
    entries = {e['id']: e for e in ff.load_entries()}
    tg = eval_real.targets(ff)
    keys = {}
    for kf in ('validation_key.json', 'validation2_key.json'):
        for k in json.load(open(os.path.join(eval_real.DER, kf), encoding='utf-8')):
            keys[f"case{k['case']}"] = k.get('ancestry_base')
    out = []
    for it in tg:
        base = keys.get(it['key']) if it['set'].startswith('reviewed') else it['ancestry_base']
        out.append((it['set'] + '|' + it['key'], it['repo_dir'], entries[it['advisory']], it['module'], base))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--split')
    ap.add_argument('--real', action='store_true')
    ap.add_argument('--out', required=True)
    ap.add_argument('--workers', type=int, default=6)
    args = ap.parse_args()
    todo = real_items() if args.real else bench_items(args.split)

    def one(t):
        key, repo, e, path, base = t
        try:
            return key, anchors(repo, e, path, base)
        except Exception as ex:  # recorded, never dropped
            return key, {'adv': [], 'fade': [], 'line': [], 'error': repr(ex)[:160]}

    with cf.ThreadPoolExecutor(args.workers) as ex:
        res = dict(ex.map(one, todo))
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    json.dump({'meta': {'split': 'real' if args.real else args.split, 'oracle': 'oracles/fade'}, 'anchors': res},
              open(args.out, 'w', encoding='utf-8', newline='\n'), indent=1)
    n = len(res)
    print(args.split or 'real', 'items', n,
          'adv', sum(1 for v in res.values() if v['adv']), 'fade', sum(1 for v in res.values() if v['fade']),
          'recovered', sum(1 for v in res.values() if v['fade'] and not v['adv']),
          'line', sum(1 for v in res.values() if v['line']), 'errors', sum(1 for v in res.values() if 'error' in v))


if __name__ == '__main__':
    main()
