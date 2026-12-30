"""Step 18: baselines and ablations on the blind-validated cases.

Ground truth: independent reviewers (FIX_ABSENT/PARTIAL = vulnerable; FIX_PRESENT/NOT_APPLICABLE = safe).
Methods:
  govulncheck     replaced modules are never reported (Section 1)
  version         OSV range on the fork's version string
  base            OSV range on the release the fork claims to build on
  git-ancestry    fix commit / fixed tag reachable from the fork commit -> safe, else vulnerable
  git-ancestry+cherry  ... or a fork commit with the same patch-id -> safe
  redebug         ReDeBug-style: pre-patch window (deleted lines + 3 lines context) found -> vulnerable
  ours            full fork-aware oracle (s07)
  ours-no-symbols / ours-no-calibration / ours-no-fixcommit-signature   ablations
usage: python -I s18_ablation.py
"""
import collections
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import DERIVED, dump, load, release_base  # noqa: E402
import s07_fork_fix as ff  # noqa: E402
from s06_version_match import affected  # noqa: E402

VULN_R = {'FIX_ABSENT': 'vuln', 'PARTIAL': 'vuln', 'FIX_PRESENT': 'safe', 'NOT_APPLICABLE': 'safe'}
VULN_T = {'UNPATCHED': 'vuln', 'PARTIAL': 'vuln', 'LIKELY_UNPATCHED': 'vuln',
          'PATCHED': 'safe', 'NOT_AFFECTED': 'safe', 'LIKELY_PATCHED': 'safe'}


def cases():
    out = []
    for kf, rp in (('validation_key.json', 'validation_result_part*.json'),
                   ('validation2_key.json', 'validation2_result_part*.json')):
        import glob
        res = {}
        for f in glob.glob(os.path.join(DERIVED, rp)):
            for r in load(f):
                res[int(r['case'])] = r['verdict']
        rnd = 'round2' if kf.startswith('validation2') else 'round1'
        for k in load(os.path.join(DERIVED, kf)):
            if k['case'] in res and res[k['case']] in VULN_R:
                out.append(dict(k, truth=VULN_R[res[k['case']]], round=rnd))
    return out


def ctx(k):
    fpath, fver = k['fork'].rsplit('@', 1)
    return fpath, fver, {'sha': k['fork_commit'], 'ancestry_base': k.get('ancestry_base'),
                         'remote': ff.remote_name(ff.fork_url(fpath))}


def m_version(k, e):
    _, fver, _ = ctx(k)
    return 'vuln' if any(affected(fver, a) for a in e['affected'] if a['package']['name'] == k['module']) else 'safe'


def m_base(k, e):
    _, fver, _ = ctx(k)
    b = release_base(fver)
    return 'vuln' if b and any(affected(b, a) for a in e['affected'] if a['package']['name'] == k['module']) else 'safe'


def m_ancestry(k, e, cherry=False):
    repo = k['repo_dir']
    _, _, c = ctx(k)
    fixv = ff.line_fix(e, k['module'], c['ancestry_base'])
    if fixv:
        t = 'v' + fixv.lstrip('v')
        if ff.git(repo, 'rev-parse', '-q', '--verify', f'refs/tags/{t}').returncode == 0 and ff.is_ancestor(repo, t, c['sha']):
            return 'safe'
    fcs = ff.fix_commits(repo, e)
    if any(ff.is_ancestor(repo, s, c['sha']) for s in fcs):
        return 'safe'
    if cherry and fcs:
        dirs, files = ff.fix_scope(repo, e, k['module'], fcs)
        scope = files or [d for d in dirs if d != '.']
        if scope:
            fork_only = ff.git(repo, 'rev-list', '--max-count=50', c['sha'], '--not', '--remotes=up', '--tags',
                               '--', *scope).stdout.split()
            ff.prefetch(repo, c['remote'], [(x, scope) for x in fork_only] + [(x + '^', scope) for x in fork_only])
            if set(ff.patch_ids(repo, fcs, scope)) & set(ff.patch_ids(repo, fork_only, scope)):
                return 'safe'
    return 'vuln'


def m_redebug(k, e, n=3):
    """Pre-patch code window of any fix hunk present in the fork -> vulnerable."""
    repo = k['repo_dir']
    _, _, c = ctx(k)
    fcs = ff.fix_commits(repo, e)
    if not fcs:
        return 'unknown'
    dirs, files = ff.fix_scope(repo, e, k['module'], fcs)
    if not files:
        return 'unknown'
    windows = []
    for fc in fcs:
        ff.prefetch(repo, 'up', [(fc + '^', files)])
        for f in files:
            pre = ff.git(repo, 'show', f'{fc}^:{f}').stdout.splitlines()
            hunks = ff.git(repo, 'diff', '--unified=0', f'{fc}^', fc, '--', f).stdout.splitlines()
            for h in hunks:
                if not h.startswith('@@'):
                    continue
                old = h.split()[1].lstrip('-').split(',')
                start, cnt = int(old[0]), int(old[1]) if len(old) > 1 else 1
                lo, hi = max(0, start - 1 - n), min(len(pre), start - 1 + max(cnt, 0) + n)
                win = [ff.norm(x) for x in pre[lo:hi]]
                win = [x for x in win if x]
                if len(win) >= 3:
                    windows.append((f, win))
    if not windows:
        return 'unknown'
    ff.prefetch(repo, c['remote'], [(c['sha'], files)])
    for f, win in windows:
        text = ff.norm_text(repo, c['sha'], f)[0]
        if text and ''.join(win) in text:
            return 'vuln'
    return 'safe'


def m_ours(k, e, variant=None):
    """Full oracle, or one component switched off through thread-local flags (thread-safe)."""
    repo = k['repo_dir']
    _, _, c = ctx(k)
    ff._CFG.symbols = variant != 'no-symbols'
    ff._CFG.calibrate = variant != 'no-calibration'
    ff._CFG.fixcommit_sig = variant != 'no-fixcommit-signature'
    try:
        v = ff.analyse_pair(repo, e, k['module'], c, {})['verdict']
    finally:
        ff._CFG.symbols = ff._CFG.calibrate = ff._CFG.fixcommit_sig = True
    return VULN_T.get(v, 'unknown')


def main():
    cs = cases()
    entries = {e['id']: e for e in ff.load_entries()}
    methods = {
        'govulncheck': lambda k, e: 'safe',
        'version': m_version, 'base': m_base,
        'git-ancestry': lambda k, e: m_ancestry(k, e, False),
        'git-ancestry+cherry': lambda k, e: m_ancestry(k, e, True),
        'redebug': m_redebug,
        'ours': lambda k, e: m_ours(k, e),
        'ours-no-symbols': lambda k, e: m_ours(k, e, 'no-symbols'),
        'ours-no-calibration': lambda k, e: m_ours(k, e, 'no-calibration'),
        'ours-no-fixcommit-signature': lambda k, e: m_ours(k, e, 'no-fixcommit-signature'),
    }
    def one(k):
        e = entries[k['advisory']]
        r = {'case': k['case'], 'round': k['round'], 'advisory': k['advisory'], 'fork': k['fork'], 'truth': k['truth']}
        for name, fn in methods.items():
            try:
                r[name] = fn(k, e)
            except Exception as ex:
                r[name] = 'unknown'
                r[name + '_error'] = repr(ex)[:120]
        print(k['case'], k['truth'], {m: r[m] for m in methods}, flush=True)
        return r

    import concurrent.futures as cf
    with cf.ThreadPoolExecutor(6) as ex:
        rows = list(ex.map(one, cs))
    dump(rows, os.path.join(DERIVED, 'ablation_rows.json'))
    table = {}
    for rnd in ('round1', 'round2', 'all'):
        R = [r for r in rows if rnd == 'all' or r['round'] == rnd]
        for m in methods:
            dec = [r for r in R if r[m] in ('vuln', 'safe')]
            tp = sum(1 for r in dec if r[m] == 'vuln' and r['truth'] == 'vuln')
            fp = sum(1 for r in dec if r[m] == 'vuln' and r['truth'] == 'safe')
            fn = sum(1 for r in dec if r[m] == 'safe' and r['truth'] == 'vuln')
            acc = sum(1 for r in dec if r[m] == r['truth'])
            vul_all = sum(1 for r in R if r['truth'] == 'vuln')
            p = tp / (tp + fp) if tp + fp else None
            rec = tp / vul_all if vul_all else None
            table[(rnd, m)] = {'n': len(R), 'decided': len(dec), 'accuracy': round(acc / len(dec), 3) if dec else None,
                               'precision': round(p, 3) if p is not None else None,
                               'recall': round(rec, 3) if rec is not None else None,
                               'f1': round(2 * p * rec / (p + rec), 3) if p and rec else None}
    dump({f'{a}|{b}': v for (a, b), v in table.items()}, os.path.join(DERIVED, 'ablation_table.json'))
    for rnd in ('round2', 'all'):
        print(f'\n[{rnd}]')
        for m in methods:
            t = table[(rnd, m)]
            print(f"  {m:28s} decided {t['decided']:2d}/{t['n']}  acc={t['accuracy']}  P={t['precision']}  "
                  f"R={t['recall']}  F1={t['f1']}")


if __name__ == '__main__':
    main()
