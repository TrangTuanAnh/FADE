"""Step 20: silver-standard evaluation of content-based patch presence on upstream releases.

For every advisory with a fix on release line L, upstream releases on L before the fix are
vulnerable and releases after it are patched (database ranges; only lines that received a fix).
FADE runs in content-only mode (ancestry evidence switched off, so the answer cannot leak from
git history) next to a ReDeBug-style window matcher. The two tags FADE calibrates on (the fix
release and its predecessor) are excluded.
usage: python -I s20_silver.py
"""
import collections
import concurrent.futures as cf
import functools
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import DERIVED, compare, dump, parse  # noqa: E402
import s07_fork_fix as ff  # noqa: E402
from s06_version_match import affected  # noqa: E402

MODULES = {  # module path regex -> repo slug
    r'^github\.com/cosmos/cosmos-sdk$': 'cosmos_cosmos-sdk',
    r'^github\.com/cometbft/cometbft$': 'cometbft_cometbft',
    r'^github\.com/cosmos/ibc-go(/v\d+)?$': 'cosmos_ibc-go',
    r'^github\.com/CosmWasm/wasmd$': 'CosmWasm_wasmd',
    r'^github\.com/cosmos/evm$': 'cosmos_evm',
}
PER_SIDE = 3
SIG_CACHE = {}


def slug_of(path):
    for rx, slug in MODULES.items():
        if re.match(rx, path):
            return slug
    return None


def major_of(path):
    m = re.search(r'/v(\d+)$', path)
    return int(m.group(1)) if m else None


def items():
    out = []
    for e in ff.load_entries():
        for a in e['affected']:
            path = a['package']['name']
            slug = slug_of(path)
            if not slug:
                continue
            repo = os.path.join(ff.NET, slug + '.git')
            tags = [t for t in ff.upstream_tags(repo) if parse(t)[3] is None]
            maj = major_of(path)
            if maj is not None:
                tags = [t for t in tags if parse(t)[0] == maj]
            elif 'ibc-go' in path:
                tags = [t for t in tags if parse(t)[0] in (0, 1)]
            fixes = [ev['fixed'] for r in a.get('ranges', []) for ev in r.get('events', []) if 'fixed' in ev]
            for f in fixes:
                fv = 'v' + f
                if not parse(fv):
                    continue
                line = parse(fv)[:2]
                on_line = sorted((t for t in tags if parse(t)[:2] == line), key=functools.cmp_to_key(compare))
                calib = {fv, ff.prev_tag(repo, fv)}
                vul = [t for t in on_line if compare(t, fv) < 0 and affected(t, a) and t not in calib]
                pat = [t for t in on_line if compare(t, fv) > 0 and not affected(t, a) and t not in calib]
                for t in vul[-PER_SIDE:]:
                    out.append((e, path, repo, t, 'vuln'))
                for t in pat[:PER_SIDE]:
                    out.append((e, path, repo, t, 'safe'))
    return out


def fade_content_only(e, path, repo, tag):
    sha = ff.verify_commit(repo, tag)
    if not sha:
        return 'unknown'
    c = {'sha': sha, 'ancestry_base': tag, 'remote': 'up'}
    ff._CFG.ancestry = False
    try:
        v = ff.analyse_pair(repo, e, path, c, SIG_CACHE)['verdict']
    finally:
        ff._CFG.ancestry = True
    return {'UNPATCHED': 'vuln', 'PARTIAL': 'vuln', 'LIKELY_UNPATCHED': 'vuln', 'PATCHED': 'safe',
            'NOT_AFFECTED': 'safe', 'LIKELY_PATCHED': 'safe'}.get(v, 'unknown')


def redebug(e, path, repo, tag, n=3):
    """ReDeBug-style: a pre-patch window (deleted lines + n lines of context) present -> vulnerable."""
    sha = ff.verify_commit(repo, tag)
    fcs = ff.fix_commits(repo, e)
    if not sha or not fcs:
        return 'unknown'
    _, files = ff.fix_scope(repo, e, path, fcs)
    if not files:
        return 'unknown'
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
        return 'unknown'
    ff.prefetch(repo, 'up', [(sha, files)])
    for f, win in windows:
        text = ff.norm_text(repo, sha, f)[0]
        if text and ''.join(win) in text:
            return 'vuln'
    return 'safe'


def main():
    its = items()
    print(f'{len(its)} (release, advisory) items', flush=True)

    def run(it):
        e, path, repo, tag, truth = it
        r = {'advisory': e['id'], 'path': path, 'tag': tag, 'truth': truth}
        for name, fn in (('fade_content_only', fade_content_only), ('redebug', redebug)):
            try:
                r[name] = fn(e, path, repo, tag)
            except Exception as ex:
                r[name] = 'unknown'
                r[name + '_error'] = repr(ex)[:120]
        return r

    with cf.ThreadPoolExecutor(6) as ex:
        rows = list(ex.map(run, its))
    dump(rows, os.path.join(DERIVED, 'silver_rows.json'))
    res = {}
    for m in ('fade_content_only', 'redebug'):
        dec = [r for r in rows if r[m] in ('vuln', 'safe')]
        vul = [r for r in rows if r['truth'] == 'vuln']
        saf = [r for r in rows if r['truth'] == 'safe']
        tp = sum(1 for r in dec if r[m] == 'vuln' and r['truth'] == 'vuln')
        fp = sum(1 for r in dec if r[m] == 'vuln' and r['truth'] == 'safe')
        tn = sum(1 for r in dec if r[m] == 'safe' and r['truth'] == 'safe')
        fn = sum(1 for r in dec if r[m] == 'safe' and r['truth'] == 'vuln')
        res[m] = {'items': len(rows), 'decided': len(dec), 'coverage': round(len(dec) / len(rows), 3),
                  'TP': tp, 'FP': fp, 'TN': tn, 'FN': fn,
                  'accuracy_decided': round((tp + tn) / len(dec), 3) if dec else None,
                  'TPR_all_vuln': round(tp / len(vul), 3) if vul else None,
                  'FPR_all_safe': round(fp / len(saf), 3) if saf else None,
                  'precision': round(tp / (tp + fp), 3) if tp + fp else None}
        by_mod = collections.Counter((r['path'].split('/')[2], r['truth'], r[m]) for r in rows)
        res[m]['by_module'] = {f'{a}|{b}|{c}': n for (a, b, c), n in sorted(by_mod.items())}
    dump(res, os.path.join(DERIVED, 'silver_table.json'))
    for m, v in res.items():
        print(m, {k: x for k, x in v.items() if k != 'by_module'})


if __name__ == '__main__':
    main()
