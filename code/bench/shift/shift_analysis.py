"""Shift analysis: how replaced-fork data departs from the assumptions of prior tools.

Four shifts, each measured on data that already exists (no oracle is re-run):
  A identity  the fork changes the module path and the version string, so metadata matching
              (stock govulncheck, version alias, base alias) loses the link to the advisory
  B reference the database's fix commit is missing or sits on another release line
  C history   the fork rewrites history (cherry-pick, squash) or drops a merged fix
  D drift     the target release lies far from the fix, so content evidence decays

Inputs (read only): bench/out, bench/splits, data/derived, the S4 worktree outputs and the audited
label map. Outputs: bench/analysis-output/shift/{stats.json,tables.md,figures/}.
Only aggregates are written; no chain or fork name leaves this script.
usage: python -I bench/shift/shift_analysis.py
       python -I bench/shift/shift_analysis.py --from-stats ../dataset/aggregates/shift_stats.json  (figures only)
"""
import collections
import json
import math
import os
import random
import sys

import numpy as np
from scipy import stats as sst

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, 'scripts'))
from common import compare, is_pseudo, parse, release_base  # noqa: E402

OUT = os.path.join(ROOT, 'bench', 'out')
S4 = os.path.join(ROOT, 'bench', 's4', 'out')
DER = os.path.join(ROOT, 'data', 'derived')
SPL = os.path.join(ROOT, 'bench', 'splits')
PRIV = os.path.join(ROOT, 'bench', 'label_audit_20261017', 'private')
DEST = os.path.join(ROOT, 'bench', 'analysis-output', 'shift')
FIG = os.path.join(ROOT, 'bench', 'shift', 'figures')  # main figures
FIG_DETAIL = os.path.join(DEST, 'figures', 'detail')
B = 10000  # as bench/compare.py
SEED = 20261010


def load(p):
    with open(p, encoding='utf-8') as f:
        return json.load(f)


def rows(p):
    d = load(p)
    return d['rows'] if isinstance(d, dict) and 'rows' in d else d


def key(r):
    return (r['advisory'], r['path'], r['tag'])


# ------------------------------------------------------------------ statistics
def wilson(k, n, z=1.96):
    if n == 0:
        return (None, None)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


def cluster_boot(units, stat, b=B, seed=SEED):
    """units: {cluster: [unit, ...]}; stat: list[unit] -> float. Percentile 95% CI."""
    rng = random.Random(seed)
    cl = list(units)
    vals = []
    for _ in range(b):
        pick = [units[cl[rng.randrange(len(cl))]] for _ in cl]
        vals.append(stat([u for g in pick for u in g]))
    vals = [v for v in vals if v is not None and not math.isnan(v)]
    if not vals:
        return (None, None)
    return (float(np.percentile(vals, 2.5)), float(np.percentile(vals, 97.5)))


def by_cluster(items, cl):
    g = collections.defaultdict(list)
    for it in items:
        g[cl(it)].append(it)
    return dict(g)


def rate(items, f):
    return sum(1 for x in items if f(x)) / len(items) if items else float('nan')


def cohen_h(p1, p2):
    return 2 * math.asin(math.sqrt(p1)) - 2 * math.asin(math.sqrt(p2))


def paired_cluster(items, ok_a, ok_b, cl):
    """Paired contrast a - b of a per-item 0/1 outcome, clustered. Returns dict with point estimate,
    cluster-bootstrap CI, Wilcoxon signed-rank over per-cluster mean differences, better/worse counts."""
    g = by_cluster(items, cl)
    diff = rate(items, ok_a) - rate(items, ok_b)
    ci = cluster_boot(g, lambda xs: rate(xs, ok_a) - rate(xs, ok_b))
    per = [rate(v, ok_a) - rate(v, ok_b) for v in g.values()]
    nz = [d for d in per if abs(d) > 1e-12]
    p = float(sst.wilcoxon(nz).pvalue) if len(nz) >= 1 else 1.0
    return {'diff': diff, 'ci': ci, 'clusters': len(g), 'better': sum(d > 0 for d in per),
            'worse': sum(d < 0 for d in per), 'p_wilcoxon': p,
            'cohen_h': cohen_h(rate(items, ok_a), rate(items, ok_b))}


def holm(ps):
    order = sorted(range(len(ps)), key=lambda i: ps[i])
    adj, run = [0.0] * len(ps), 0.0
    for r, i in enumerate(order):
        run = max(run, min(1.0, (len(ps) - r) * ps[i]))
        adj[i] = run
    return adj


def summ(items, pred, cl):
    """C, W (and CIs) of a predictor over labelled items with truth in {'vuln','safe'}."""
    ok = lambda x: pred(x) == x['truth']  # noqa: E731
    bad = lambda x: pred(x) in ('vuln', 'safe') and pred(x) != x['truth']  # noqa: E731
    g = by_cluster(items, cl)
    vul = [x for x in items if x['truth'] == 'vuln']
    saf = [x for x in items if x['truth'] == 'safe']
    flag = lambda x: pred(x) == 'vuln'  # noqa: E731
    out = {'n': len(items), 'clusters': len(g),
           'C': rate(items, ok), 'C_ci': cluster_boot(g, lambda xs: rate(xs, ok)),
           'W': rate(items, bad), 'W_ci': cluster_boot(g, lambda xs: rate(xs, bad)),
           'abstain': rate(items, lambda x: pred(x) not in ('vuln', 'safe'))}
    if vul:
        gv = by_cluster(vul, cl)
        out.update(n_vuln=len(vul), recall=rate(vul, flag), recall_ci=cluster_boot(gv, lambda xs: rate(xs, flag)))
    if saf:
        gs = by_cluster(saf, cl)
        out.update(n_safe=len(saf), fpr=rate(saf, flag), fpr_ci=cluster_boot(gs, lambda xs: rate(xs, flag)))
    return out


# ------------------------------------------------------------------ A identity shift
def identity_population():
    ff = load(os.path.join(DER, 'fork_fix.json'))
    vers = {}
    for k, c in ff['commits'].items():
        path, fpath, fver = k.split('|')
        vers[(path, fpath, fver)] = c
    n = len(vers)
    cls = collections.Counter()
    lineage = collections.Counter()
    for (path, fpath, fver), c in vers.items():
        core = fver.split('+')[0]
        if is_pseudo(core):
            cls['pseudo-version'] += 1
        elif parse(core) and parse(core)[3]:
            cls['suffixed tag'] += 1
        elif parse(core):
            cls['plain release-like tag'] += 1
        else:
            cls['unparseable'] += 1
        if not c.get('sha'):
            lineage['commit unresolved'] += 1
            continue
        claimed, actual = release_base(core), c.get('ancestry_base')
        if not claimed or not actual:
            lineage['no claimed or no actual base'] += 1
        elif claimed == actual:
            lineage['string base = code base'] += 1
        else:
            lineage['string base != code base'] += 1
            lineage['string newer than code' if compare(claimed, actual) > 0 else 'string older than code'] += 1
    resolved = n - lineage['commit unresolved']
    comparable = resolved - lineage['no claimed or no actual base']
    chains = {d['chain'] for d in ff['deps']}
    return {'fork_versions': n, 'chains_with_fork_dep': len(chains), 'string_class': dict(cls),
            'lineage': dict(lineage), 'resolved': resolved, 'comparable': comparable,
            'module_path_changed': n}


def audited_truth():
    lab = load(os.path.join(PRIV, 'blind_review', 'final_labels.json'))
    man = {}
    for n in ('real1', 'real2'):
        for r in load(os.path.join(PRIV, n + '_manifest.json')):
            man[r['audit_id']] = r
    to = {'VULNERABLE': 'vuln', 'NOT_VULNERABLE': 'safe', 'UNCLEAR': None}
    return {f"case{m['source_case']}": to[lab[a]] for a, m in man.items()}


def real_items():
    """303 labelled real pairs (223 identity + 80 reviewed); reviewed truth = audited labels."""
    aud = audited_truth()
    base = {r['key']: r for r in rows(os.path.join(DER, 's2_real_baselines.json'))}
    fade = {r['key']: r['oracle'] for r in rows(os.path.join(DER, 's2_real_dropfix_full.json'))}
    lsig = {r['key']: r['oracle'] for r in rows(os.path.join(DER, 's2_real_m0_full.json'))}
    par = {a: {r['key']: r['pareco'] for r in rows(os.path.join(DER, f's4_real_pareco_{a}.json'))}
           for a in ('adv', 'line')}
    items = []
    for k, r in base.items():
        t = r['truth'] if r['set'] == 'identity' else aud.get(k)
        if t not in ('vuln', 'safe'):
            continue
        items.append({'key': k, 'set': 'identity' if r['set'] == 'identity' else 'reviewed',
                      'advisory': r['advisory'], 'cl': r['advisory'], 'truth': t,
                      'pred': {'govulncheck (stock)': 'safe', 'Version alias': r['version'],
                               'Base alias': r['base'], 'History only': r['history'],
                               'History + patch-id': r['history+patch-id'], 'ReDeBug': r['redebug'],
                               'PaReco-style (DB anchors)': par['adv'][k],
                               'PaReco-style (line anchors)': par['line'][k],
                               'LineSig': lsig[k], 'FADE': fade[k]}})
    return items


REAL_METHODS = ['govulncheck (stock)', 'Version alias', 'Base alias', 'History only', 'History + patch-id',
                'ReDeBug', 'PaReco-style (DB anchors)', 'LineSig', 'FADE']


def analyse_identity():
    pop = identity_population()
    items = real_items()
    out = {'population': pop, 'sets': {}}
    for s in ('identity', 'reviewed'):
        its = [x for x in items if x['set'] == s]
        out['sets'][s] = {m: summ(its, lambda x, m=m: x['pred'][m], lambda x: x['cl'])
                          for m in REAL_METHODS + ['PaReco-style (line anchors)']}
        # FADE minus metadata matchers: recall and false-alarm contrasts
        con = {}
        vul = [x for x in its if x['truth'] == 'vuln']
        saf = [x for x in its if x['truth'] == 'safe']
        for m in ('govulncheck (stock)', 'Version alias', 'Base alias'):
            con[m] = {
                'recall': paired_cluster(vul, lambda x: x['pred']['FADE'] == 'vuln',
                                         lambda x, m=m: x['pred'][m] == 'vuln', lambda x: x['cl']),
                'false_alarm': paired_cluster(saf, lambda x: x['pred']['FADE'] == 'vuln',
                                              lambda x, m=m: x['pred'][m] == 'vuln', lambda x: x['cl'])}
        out['sets'][s]['_contrasts_FADE_minus'] = con
    out['pooled'] = {m: summ(items, lambda x, m=m: x['pred'][m], lambda x: x['cl']) for m in REAL_METHODS}
    # version-alias errors by direction, pooled over both label sets
    err = collections.Counter()
    for x in items:
        v = x['pred']['Version alias']
        if v in ('vuln', 'safe') and v != x['truth']:
            err['missed (says safe, is vulnerable)' if x['truth'] == 'vuln' else 'false alarm (says vulnerable, is safe)'] += 1
    out['version_alias_errors'] = dict(err)
    return out, items


# ------------------------------------------------------------------ B reference shift
REF_METHODS = [('FADE', os.path.join(OUT, 'final_n12.json')),
               ('LineSig', os.path.join(OUT, 'final_m0.json')),
               ('PaReco-style', os.path.join(OUT, 'pareco_final.json')),
               ('ReDeBug', os.path.join(OUT, 'final_redebug.json')),
               ('BlockScope adapter', os.path.join(OUT, 'blockscope_final.json'))]
REF_LINE = [('PaReco-style', os.path.join(S4, 'final_pareco_line.json')),
            ('ReDeBug', os.path.join(S4, 'final_redebug_line.json')),
            ('BlockScope adapter', os.path.join(S4, 'final_blockscope_line.json'))]
STRATA = ['fix commit on target line', 'fix commit on another line', 'no fix commit in database']


def ref_stratum(a):
    adv, line = set(a.get('adv') or []), set(a.get('line') or [])
    if not adv:
        return STRATA[2]
    if line and not line <= adv:
        return STRATA[1]
    return STRATA[0]


def gap(items, sel, ok_a, ok_b):
    sh = [x for x in items if sel(x)]
    on = [x for x in items if x['stratum'] == STRATA[0]]
    g_sh, g_on = by_cluster(sh, lambda x: x['cl']), by_cluster(on, lambda x: x['cl'])
    rng = random.Random(SEED)
    ks, ko = list(g_sh), list(g_on)
    vals = []
    for _ in range(B):
        a = [x for _ in ks for x in g_sh[ks[rng.randrange(len(ks))]]]
        b = [x for _ in ko for x in g_on[ko[rng.randrange(len(ko))]]]
        vals.append((rate(a, ok_a) - rate(a, ok_b)) - (rate(b, ok_a) - rate(b, ok_b)))
    est = (rate(sh, ok_a) - rate(sh, ok_b)) - (rate(on, ok_a) - rate(on, ok_b))
    return {'shifted_minus_online': est, 'ci': (float(np.percentile(vals, 2.5)), float(np.percentile(vals, 97.5))),
            'n_shifted': len(sh), 'n_online': len(on)}


def analyse_reference():
    anc = load(os.path.join(S4, 'anchors_final.json'))['anchors']
    strat = {}
    for k, a in anc.items():
        slug, adv, path, tag = k.split('|')
        strat[(adv, path, tag)] = ref_stratum(a)
    truth = {key(r): r['truth'] for r in rows(os.path.join(OUT, 'final_n12.json'))}
    pred = {}
    for m, p in REF_METHODS:
        pred[m] = {key(r): r['label'] for r in rows(p)}
    for m, p in REF_LINE:
        pred[m + ' + FADE line anchors'] = {key(r): r['label'] for r in rows(p)}
    items = [{'k': k, 'advisory': k[0], 'cl': (k[0], k[1]), 'truth': t, 'stratum': strat[k]} for k, t in truth.items()]
    out = {'n': len(items), 'strata': {}, 'contrasts': {}, 'gap_widening': {}}
    for s in STRATA:
        its = [x for x in items if x['stratum'] == s]
        out['strata'][s] = {'n': len(its), 'advisories': len({x['advisory'] for x in its}),
                            'share': len(its) / len(items),
                            'share_ci': cluster_boot(by_cluster(items, lambda x: x['cl']),
                                                     lambda xs, s=s: rate(xs, lambda x: x['stratum'] == s)),
                            'vuln': sum(x['truth'] == 'vuln' for x in its),
                            'methods': {m: summ(its, lambda x, m=m: pred[m][x['k']], lambda x: x['cl'])
                                        for m in pred}}
    ok = lambda m: (lambda x: pred[m][x['k']] == x['truth'])  # noqa: E731
    notwrong = lambda m: (lambda x: not (pred[m][x['k']] in ('vuln', 'safe') and pred[m][x['k']] != x['truth']))  # noqa: E731
    out['gap_widening_W'] = {}
    tests = []
    for m in [m for m, _ in REF_METHODS if m != 'FADE']:
        for s in STRATA:
            its = [x for x in items if x['stratum'] == s]
            c = paired_cluster(its, ok('FADE'), ok(m), lambda x: x['cl'])
            out['contrasts'][f'{m} | {s}'] = c
            tests.append(f'{m} | {s}')
        # does the FADE-minus-baseline gap widen under shift? (each shifted stratum, and both, vs on-line)
        for tag_, sel in (('another line', lambda x: x['stratum'] == STRATA[1]),
                          ('no fix commit', lambda x: x['stratum'] == STRATA[2]),
                          ('both shifted strata', lambda x: x['stratum'] != STRATA[0])):
            out['gap_widening'].setdefault(m, {})[tag_] = gap(items, sel, ok('FADE'), ok(m))
        # same for wrong decisions: (W_baseline - W_FADE) on the shifted stratum minus on the on-line one
        out['gap_widening_W'][m] = gap(items, lambda x: x['stratum'] == STRATA[1], notwrong('FADE'), notwrong(m))
    adj = holm([out['contrasts'][t]['p_wilcoxon'] for t in tests])
    for t, p in zip(tests, adj):
        out['contrasts'][t]['p_holm'] = p
    return out


# ------------------------------------------------------------------ C history shift
def _fa(its, m):
    """False-alarm rate of method m over all safe pairs of `its`, with its cluster-bootstrap interval."""
    sm = summ(its, lambda x, m=m: x['pred'][m], lambda x: x['cl'])
    return sm.get('fpr'), sm.get('fpr_ci')


def analyse_history(real):
    out = {'real': {}, 'dropped': {}, 'keep_controls': {}}
    for s in ('identity', 'reviewed', 'all'):
        its = [x for x in real if s == 'all' or x['set'] == s]
        saf = [x for x in its if x['truth'] == 'safe']
        rew = [x for x in saf if x['pred']['History only'] == 'vuln']  # fix present, fix commit not an ancestor
        out['real'][s] = {
            'safe': len(saf), 'rewritten': len(rew),
            'rewritten_share_ci': cluster_boot(by_cluster(saf, lambda x: x['cl']),
                                               lambda xs: rate(xs, lambda x: x['pred']['History only'] == 'vuln')),
            'false_alarm_on_rewritten': {m: rate(rew, lambda x, m=m: x['pred'][m] == 'vuln') for m in
                                         ('History only', 'History + patch-id', 'ReDeBug', 'PaReco-style (DB anchors)',
                                          'LineSig', 'FADE')},
            'false_alarm_on_rewritten_ci': {m: cluster_boot(by_cluster(rew, lambda x: x['cl']),
                                                            lambda xs, m=m: rate(xs, lambda x: x['pred'][m] == 'vuln'))
                                            for m in ('History only', 'History + patch-id', 'FADE')} if rew else {},
            'false_alarm_all_safe': {m: _fa(its, m)[0] for m in ('History only', 'History + patch-id', 'FADE')},
            'false_alarm_all_safe_ci': {m: _fa(its, m)[1] for m in ('History only', 'History + patch-id', 'FADE')}}
    for split in ('final_drop', 'late_drop'):
        res = {}
        for name, f in (('History first, no dropped-fix check', f'{split}_n12_full.json'),
                        ('FADE', f'{split}_dropstrict_full.json')):
            rs = rows(os.path.join(OUT, f))
            det = lambda r: r['label'] == 'vuln'  # noqa: E731
            k = sum(det(r) for r in rs)
            res[name] = {'n': len(rs), 'detected': k, 'rate': k / len(rs), 'wilson': wilson(k, len(rs)),
                         'cluster_ci': cluster_boot(by_cluster(rs, lambda r: (r['slug'], r['advisory'])), lambda xs: rate(xs, det))}
        out['dropped'][split] = res
    pooled = {}
    for name, suffix in (('History first, no dropped-fix check', 'n12_full'), ('FADE', 'dropstrict_full')):
        rs = [r for split in ('final_drop', 'late_drop') for r in rows(os.path.join(OUT, f'{split}_{suffix}.json'))]
        det = lambda r: r['label'] == 'vuln'  # noqa: E731
        pooled[name] = {'n': len(rs), 'detected': sum(det(r) for r in rs), 'rate': rate(rs, det),
                        'cluster_ci': cluster_boot(by_cluster(rs, lambda r: (r['slug'], r['advisory'])), lambda xs: rate(xs, det))}
    out['dropped']['pooled'] = pooled
    for split in ('final_keep_fmt', 'final_keep_move', 'late_keep_fmt', 'late_keep_move'):
        rs = rows(os.path.join(OUT, f'{split}_dropstrict_full.json'))
        k = sum(r['label'] == 'vuln' for r in rs)
        out['keep_controls'][split] = {'n': len(rs), 'false_flips': k, 'rate': k / len(rs), 'wilson': wilson(k, len(rs))}
    return out


# ------------------------------------------------------------------ D drift shift
LATE = [('FADE (content only)', 'late_n12.json'), ('LineSig (content only)', 'late_m0.json'),
        ('PaReco-style', 'late_pareco.json'), ('ReDeBug', 'late_redebug.json'),
        ('FADE (deployment mode)', 'late_dropstrict_full.json')]
BUCKETS = ['1', '2', '3+']


def bucket(i):
    return '1' if i <= 1 else '2' if i == 2 else '3+'


def analyse_drift():
    meta = {key(r): r for r in load(os.path.join(SPL, 'late.json'))}
    out = {'n': len(meta), 'buckets': {}, 'methods': {}, 'trend': {}}
    for b_ in BUCKETS:
        its = [m for m in meta.values() if bucket(m['late_line_index']) == b_]
        out['buckets'][b_] = {'n': len(its), 'advisories': len({m['advisory'] for m in its})}
    for name, f in LATE:
        pr = {key(r): r['label'] for r in rows(os.path.join(OUT, f))}
        items = [{'k': k, 'advisory': k[0], 'cl': (k[0], k[1]), 'b': bucket(m['late_line_index']), 'p': pr[k]} for k, m in meta.items()]
        fa = lambda x: x['p'] == 'vuln'  # noqa: E731  every late item is safe
        res = {}
        for b_ in BUCKETS:
            its = [x for x in items if x['b'] == b_]
            res[b_] = {'n': len(its), 'false_alarm': rate(its, fa),
                       'ci': cluster_boot(by_cluster(its, lambda x: x['cl']), lambda xs: rate(xs, fa)),
                       'decided': rate(its, lambda x: x['p'] in ('vuln', 'safe'))}
        res['all'] = {'n': len(items), 'false_alarm': rate(items, fa),
                      'ci': cluster_boot(by_cluster(items, lambda x: x['cl']), lambda xs: rate(xs, fa))}
        out['methods'][name] = res
        # far minus near, cluster bootstrap with independent resampling of the two buckets
        near = by_cluster([x for x in items if x['b'] == '1'], lambda x: x['cl'])
        far = by_cluster([x for x in items if x['b'] == '3+'], lambda x: x['cl'])
        rng = random.Random(SEED)
        vals = []
        kn, kf = list(near), list(far)
        for _ in range(B):
            a = [x for _ in kf for x in far[kf[rng.randrange(len(kf))]]]
            c = [x for _ in kn for x in near[kn[rng.randrange(len(kn))]]]
            vals.append(rate(a, fa) - rate(c, fa))
        out['trend'][name] = {'far_minus_near': res['3+']['false_alarm'] - res['1']['false_alarm'],
                              'ci': (float(np.percentile(vals, 2.5)), float(np.percentile(vals, 97.5)))}
    return out


# ------------------------------------------------------------------ figures
def figures(A, Bq, C, D):
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    plt.rcParams.update({'font.family': 'Arial', 'font.size': 8, 'axes.labelsize': 8,
                         'xtick.labelsize': 7.5, 'ytick.labelsize': 7.5, 'legend.fontsize': 7,
                         'axes.spines.top': False, 'axes.spines.right': False, 'pdf.fonttype': 42,
                         'axes.linewidth': 0.6, 'xtick.major.width': 0.6, 'ytick.major.width': 0.6})
    BLUE, GREY = '#1f5fae', '#6b6b6b'
    W = 4.8  # LNCS text width in inches
    detail = '--detail' in sys.argv  # per-shift detail figures, only on request
    if detail:
        os.makedirs(FIG_DETAIL, exist_ok=True)

    def save(fig, name, sub=''):
        # vector PDF only (no raster output)
        if sub != 'detail' or detail:
            out = FIG_DETAIL if sub == 'detail' else FIG
            fig.savefig(os.path.join(out, name + '.pdf'), bbox_inches='tight', pad_inches=0.02)
        plt.close(fig)

    # Fig 1: prevalence of each shift
    pop = A['population']
    ref = Bq['strata']
    nB = Bq['n']
    real_all = C['real']['all']
    nv = pop['fork_versions']
    kv = pop['string_class'].get('pseudo-version', 0) + pop['string_class'].get('suffixed tag', 0)
    kl = pop['lineage'].get('string base != code base', 0)
    bars = [  # label, share, (lo, hi), n; Wilson for distinct fork versions, cluster bootstrap otherwise
        ('Identity: pseudo-version\nor fork suffix', kv / nv, wilson(kv, nv), nv),
        ('Identity: string names another\nbase than the code', kl / pop['comparable'],
         wilson(kl, pop['comparable']), pop['comparable']),
        ('Reference: fix commit on\nanother release line', ref[STRATA[1]]['share'], ref[STRATA[1]]['share_ci'], nB),
        ('Reference: no fix commit\nin the database', ref[STRATA[2]]['share'], ref[STRATA[2]]['share_ci'], nB),
        ('History: fix commit absent\nfrom a safe fork', real_all['rewritten'] / real_all['safe'],
         real_all['rewritten_share_ci'], real_all['safe']),
    ]
    fig, ax = plt.subplots(figsize=(W * 0.58, 2.6))
    ys = list(range(len(bars)))[::-1]
    for y, (lab, p, (lo, hi), n) in zip(ys, bars):
        ax.barh(y, p * 100, color='#9db7d9', edgecolor=BLUE, linewidth=0.6, height=0.6)
        ax.errorbar(p * 100, y, xerr=[[p * 100 - lo * 100], [hi * 100 - p * 100]], fmt='none', ecolor='#222222',
                    elinewidth=0.7, capsize=2)
    ax.set_yticks(ys)
    ax.set_yticklabels([f'{b[0]} (n = {b[3]})' for b in bars])
    ax.set_xlabel('Share of units (%)')
    ax.set_xlim(0, 100)
    ax.grid(axis='x', color='#e6e6e6', linewidth=0.5)
    ax.set_axisbelow(True)
    save(fig, 'shift-prevalence', 'detail')

    # Fig 2: identity shift on labelled real forks (recall and false-alarm rate)
    meths = REAL_METHODS
    fig, axes = plt.subplots(1, 2, figsize=(W, 2.5), sharey=True)
    for ax, metric, xl in ((axes[0], 'recall', 'Vulnerable pairs flagged (%)'),
                           (axes[1], 'fpr', 'Safe pairs flagged (%)')):
        for j, (s, mk) in enumerate((('identity', 'o'), ('reviewed', 's'))):
            sm = A['sets'][s]
            for i, m in enumerate(meths):
                y = len(meths) - 1 - i + (0.15 if j == 0 else -0.15)
                v = sm[m].get(metric)
                ci = sm[m].get(metric + '_ci')
                col = BLUE if m == 'FADE' else GREY
                ax.errorbar(v * 100, y, xerr=[[v * 100 - ci[0] * 100], [ci[1] * 100 - v * 100]], fmt=mk,
                            color=col, ms=3.5, mfc=col if j == 0 else 'white', elinewidth=0.7, capsize=1.5,
                            label=('Identity labels' if j == 0 else 'Audited labels') if i == 0 else None)
        ax.set_xlim(-3, 103)
        ax.set_xlabel(xl)
        ax.grid(axis='x', color='#e6e6e6', linewidth=0.5)
    axes[0].set_yticks(range(len(meths)))
    axes[0].set_yticklabels(meths[::-1])
    axes[1].legend(loc='lower right', frameon=False, handletextpad=0.3)
    fig.tight_layout(w_pad=1.0)
    save(fig, 'figure-02-identity-shift', 'detail')

    # Fig 3: reference shift on the release benchmark
    ms = ['FADE', 'LineSig', 'PaReco-style', 'ReDeBug', 'BlockScope adapter']
    marks = {'FADE': 'o', 'LineSig': 'D', 'PaReco-style': 's', 'ReDeBug': '^', 'BlockScope adapter': 'v'}
    fig, axes = plt.subplots(2, 2, figsize=(W, 3.5), sharex=True, sharey='row')
    for col, line in enumerate((False, True)):
        for row, metric in enumerate(('C', 'W')):
            ax = axes[row][col]
            for i, m in enumerate(ms):
                mm = m if (not line or m in ('FADE', 'LineSig')) else m + ' + FADE line anchors'
                if line and m == 'LineSig':
                    continue
                xs, ys_, lo, hi = [], [], [], []
                for si, s in enumerate(STRATA):
                    r = ref[s]['methods'][mm]
                    xs.append(si + (i - 2) * 0.1)
                    ys_.append(r[metric] * 100)
                    lo.append(r[metric] * 100 - r[metric + '_ci'][0] * 100)
                    hi.append(r[metric + '_ci'][1] * 100 - r[metric] * 100)
                c_ = BLUE if m == 'FADE' else GREY
                ax.errorbar(xs, ys_, yerr=[lo, hi], fmt=marks[m], color=c_, ms=3.5, elinewidth=0.7, capsize=1.5,
                            label=m, linestyle='none')
            ax.grid(axis='y', color='#e6e6e6', linewidth=0.5)
            ax.set_axisbelow(True)
        axes[0][col].set_ylim(0, 100)
        axes[1][col].set_ylim(-1, 40)
        axes[1][col].set_xticks(range(len(STRATA)))
        axes[1][col].set_xticklabels(['Fix commit on\ntarget line', 'Fix commit on\nanother line', 'No fix\ncommit'])
    axes[1][0].set_xlabel('(a) Baselines with database anchors')
    axes[1][1].set_xlabel("(b) Baselines with FADE's line anchors")
    axes[0][0].set_ylabel('Correct decisions (%)')
    axes[1][0].set_ylabel('Wrong decisions (%)')
    h, lab = axes[0][0].get_legend_handles_labels()
    fig.legend(h, lab, loc='lower center', ncol=5, frameon=False, bbox_to_anchor=(0.5, -0.01),
               handletextpad=0.2, columnspacing=0.8)
    fig.tight_layout(rect=(0, 0.05, 1, 1), w_pad=1.0, h_pad=0.6)
    save(fig, 'figure-03-reference-shift', 'detail')

    # Fig 4: history shift: rewritten history on real forks, dropped fixes on constructed forks
    fig, axes = plt.subplots(1, 2, figsize=(W, 2.2), gridspec_kw={'width_ratios': [1.15, 0.85]})
    ax = axes[0]
    hm = ['History only', 'History + patch-id', 'FADE']
    for j, (s, mk) in enumerate((('identity', 'o'), ('reviewed', 's'))):
        r = C['real'][s]
        for i, m in enumerate(hm):
            if not r['rewritten']:
                continue
            v = r['false_alarm_on_rewritten'][m]
            ci = r['false_alarm_on_rewritten_ci'][m]
            y = len(hm) - 1 - i + (0.12 if j == 0 else -0.12)
            col = BLUE if m == 'FADE' else GREY
            ax.errorbar(v * 100, y, xerr=[[v * 100 - ci[0] * 100], [ci[1] * 100 - v * 100]], fmt=mk, color=col,
                        mfc=col if j == 0 else 'white', ms=3.5, elinewidth=0.7, capsize=1.5,
                        label=(f"Identity (n = {C['real']['identity']['rewritten']})" if j == 0 else
                               f"Audited (n = {C['real']['reviewed']['rewritten']})") if i == 0 else None)
    ax.set_yticks(range(len(hm)))
    ax.set_yticklabels(hm[::-1])
    ax.set_xlim(-3, 103)
    ax.set_xlabel('False alarms on safe forks without\nthe fix commit in their history (%)')
    ax.legend(loc='lower left', frameon=False, bbox_to_anchor=(0.0, 1.0), ncol=2, handletextpad=0.2,
              columnspacing=0.6)
    ax.grid(axis='x', color='#e6e6e6', linewidth=0.5)
    ax = axes[1]
    sp = [('final_drop', 'Held-out'), ('late_drop', 'Post-fix lines')]
    for i, (split, lab) in enumerate(sp):
        for j, name in enumerate(('History first, no dropped-fix check', 'FADE')):
            r = C['dropped'][split][name]
            ci = r['cluster_ci']
            x = i + (-0.12 if j == 0 else 0.12)
            col = BLUE if name == 'FADE' else GREY
            ax.errorbar(x, r['rate'] * 100, yerr=[[r['rate'] * 100 - ci[0] * 100], [ci[1] * 100 - r['rate'] * 100]],
                        fmt='o' if name == 'FADE' else 'x', color=col, ms=3.5, elinewidth=0.7, capsize=1.5,
                        label=('History first' if j == 0 else 'FADE') if i == 0 else None)
    ax.set_xticks(range(len(sp)))
    ax.set_xticklabels([f"{lab}\n(n = {C['dropped'][s]['FADE']['n']})" for s, lab in sp])
    ax.set_xlim(-0.5, 1.5)
    ax.set_ylim(-3, 103)
    ax.set_ylabel('Dropped fixes detected (%)')
    ax.set_xlabel('Forks that lost a merged fix')
    ax.legend(loc='center', frameon=False, handletextpad=0.2)
    ax.grid(axis='y', color='#e6e6e6', linewidth=0.5)
    fig.tight_layout(w_pad=1.2)
    save(fig, 'figure-04-history-shift', 'detail')

    # Fig 5: drift shift on post-fix release lines
    marks = {'FADE (content only)': 'o', 'LineSig (content only)': 'D', 'PaReco-style': 's', 'ReDeBug': '^',
             'FADE (deployment mode)': 'o'}
    fig, ax = plt.subplots(figsize=(W * 0.62, 2.2))
    for i, (name, _) in enumerate(LATE):
        r = D['methods'][name]
        xs = [k + (i - 2) * 0.07 for k in range(len(BUCKETS))]
        ys_ = [r[b_]['false_alarm'] * 100 for b_ in BUCKETS]
        lo = [r[b_]['false_alarm'] * 100 - r[b_]['ci'][0] * 100 for b_ in BUCKETS]
        hi = [r[b_]['ci'][1] * 100 - r[b_]['false_alarm'] * 100 for b_ in BUCKETS]
        blue = name.startswith('FADE')
        col = BLUE if blue else GREY
        ax.errorbar(xs, ys_, yerr=[lo, hi], fmt=marks[name], color=col, ms=3.5, elinewidth=0.7, capsize=1.5,
                    linestyle='-' if name == 'FADE (deployment mode)' else ':', linewidth=0.8,
                    mfc='white' if name == 'FADE (content only)' else col, label=name)
    ax.set_xticks(range(len(BUCKETS)))
    ax.set_xticklabels([f"{b_} (n = {D['buckets'][b_]['n']})" for b_ in BUCKETS])
    ax.set_xlabel('Release lines after the last fixed line')
    ax.set_ylabel('False alarms (%)')
    ax.set_ylim(bottom=-1)
    ax.grid(axis='y', color='#e6e6e6', linewidth=0.5)
    ax.legend(loc='upper left', frameon=False, bbox_to_anchor=(1.0, 1.0), handletextpad=0.3)
    save(fig, 'figure-05-drift-shift', 'detail')

    # Fig 2 (main): one panel per shift, the affected family against FADE, lower is better everywhere
    def flip(v, c):  # failure = 1 - success, with the interval flipped
        return 1 - v, (1 - c[1], 1 - c[0])

    pa, pr = A['pooled'], C['real']['all']
    nv_, ns_ = pa['FADE']['n_vuln'], pa['FADE']['n_safe']
    drop = C['dropped']['final_drop']  # held-out set; late_drop was used to refine the check
    panels = [
        ('(a) Identity shift (%)', (-3, 103),
         [('govulncheck (stock)',) * 2, ('Version alias',) * 2, ('Base alias',) * 2, ('FADE',) * 2],
         (f'Missed: vulnerable pairs (n = {nv_})', lambda m: flip(pa[m]['recall'], pa[m]['recall_ci'])),
         (f'Flagged: safe pairs (n = {ns_})', lambda m: (pa[m]['fpr'], pa[m]['fpr_ci']))),
        ('(b) Reference shift (%)', (-3, 103),
         [(m, m) for m in ('LineSig', 'PaReco-style', 'ReDeBug', 'BlockScope adapter', 'FADE')],
         (f"Not correct: no fix commit (n = {ref[STRATA[2]]['n']})",
          lambda m: flip(ref[STRATA[2]]['methods'][m]['C'], ref[STRATA[2]]['methods'][m]['C_ci'])),
         (f"Not correct: fix on another line (n = {ref[STRATA[1]]['n']})",
          lambda m: flip(ref[STRATA[1]]['methods'][m]['C'], ref[STRATA[1]]['methods'][m]['C_ci']))),
        ('(c) History shift (%)', (-3, 103),
         [('History-based', 'hist'), ('FADE', 'FADE')],
         (f"Flagged: all safe pairs (n = {pr['safe']})",
          lambda m: (pr['false_alarm_all_safe']['History only' if m == 'hist' else 'FADE'],
                     pr['false_alarm_all_safe_ci']['History only' if m == 'hist' else 'FADE'])),
         (f"Missed: lost fix, constructed (n = {drop['FADE']['n']})",
          lambda m: flip(drop['History first, no dropped-fix check' if m == 'hist' else 'FADE']['rate'],
                         drop['History first, no dropped-fix check' if m == 'hist' else 'FADE']['cluster_ci']))),
        ('(d) Drift shift (%)', (-1, 36),
         [('ReDeBug', 'ReDeBug'), ('PaReco-style', 'PaReco-style'), ('LineSig, content only', 'LineSig (content only)'),
          ('FADE, content only', 'FADE (content only)'), ('FADE', 'FADE (deployment mode)')],
         (f"False alarm: 3+ lines after fix (n = {D['buckets']['3+']['n']})",
          lambda m: (D['methods'][m]['3+']['false_alarm'], D['methods'][m]['3+']['ci'])),
         (f"False alarm: first line after fix (n = {D['buckets']['1']['n']})",
          lambda m: (D['methods'][m]['1']['false_alarm'], D['methods'][m]['1']['ci']))),
    ]
    fig, axes = plt.subplots(2, 2, figsize=(W, 4.2), gridspec_kw={'height_ratios': [1, 1]})
    for ax, (xl, xlim, rows_, (l1, f1), (l2, f2)) in zip(axes.flat, panels):
        for i, (lab, m) in enumerate(rows_):
            y = 4 - i
            col = BLUE if lab == 'FADE' else GREY
            for j, (f, mfc, off, ll) in enumerate(((f1, col, 0.13, l1), (f2, 'white', -0.13, l2))):
                v, c = f(m)
                ax.errorbar(v * 100, y + off, xerr=[[max(0, v - c[0]) * 100], [max(0, c[1] - v) * 100]], fmt='o',
                            color=col, mfc=mfc, ms=3.6, elinewidth=0.7, capsize=1.5,
                            label=ll if i == 0 else None)
        ax.set_yticks([4 - i for i in range(len(rows_))])
        ax.set_yticklabels([r[0] for r in rows_])
        ylow = 4 - len(rows_) + 0.4
        ax.set_ylim(ylow, 5.75)
        ax.set_xlim(*xlim)
        ax.set_xlabel(xl)
        ticks = [0, 50, 100] if xlim[1] > 50 else [0, 10, 20, 30]
        ax.vlines(ticks, ylow, 4.55, color='#e6e6e6', linewidth=0.5, zorder=0)  # grid stops below the legend band
        ax.spines['left'].set_bounds(ylow, 4.55)
        h, lab_ = ax.get_legend_handles_labels()  # legend markers in neutral grey
        leg = ax.legend(h, lab_, loc='upper left', frameon=False, fontsize=6.2, handletextpad=0.2,
                        borderaxespad=0.1, labelspacing=0.2)
        leg.set_in_layout(False)
        for t in leg.legend_handles:
            t.set_color('#555555')
        ax.set_xticks(ticks)
    fig.tight_layout(w_pad=0.8, h_pad=0.9)
    fig.canvas.draw()
    rend = fig.canvas.get_renderer()
    for ax in axes.flat:  # start each legend at the left edge of the tick labels, in the band above the rows
        tb, ab = ax.get_tightbbox(rend), ax.get_window_extent(rend)
        ax.get_legend().set_bbox_to_anchor(((tb.x0 - ab.x0) / ab.width, 1.0), transform=ax.transAxes)
    save(fig, 'shift-failures')


# ------------------------------------------------------------------ tables
def pct(x):
    return 'n/a' if x is None or (isinstance(x, float) and math.isnan(x)) else f'{100 * x:.1f}'


def ci(c):
    return '' if not c or c[0] is None else f' [{100 * c[0]:.1f}, {100 * c[1]:.1f}]'


def tables(A, Bq, C, D):
    L = ['# Shift analysis: exact numbers', '',
         'Generated by `bench/shift/shift_analysis.py`. Brackets are 95% cluster-bootstrap intervals '
         f'(clusters = project-advisory for release items, advisory for real pairs; B = {B}) unless marked Wilson. Rates are over all items, so abstentions '
         'count as neither correct nor wrong.', '']
    p = A['population']
    L += ['## A. Identity shift', '', f"Field population: {p['fork_versions']} distinct replaced fork versions in "
          f"{p['chains_with_fork_dep']} chains (all views). Every one changes the module path.", '',
          '| Version string | Count | Share [Wilson] |', '| --- | --- | --- |']
    for k, v in sorted(p['string_class'].items(), key=lambda kv: -kv[1]):
        lo, hi = wilson(v, p['fork_versions'])
        L.append(f"| {k} | {v} | {pct(v / p['fork_versions'])} [{100 * lo:.1f}, {100 * hi:.1f}] |")
    L += ['', '| Lineage check (resolved commits) | Count |', '| --- | --- |']
    for k, v in p['lineage'].items():
        L.append(f'| {k} | {v} |')
    k = p['lineage'].get('string base != code base', 0)
    lo, hi = wilson(k, p['comparable'])
    L += ['', f"Version string names another base than the code: {k}/{p['comparable']} = "
          f"{pct(k / p['comparable'])}% [Wilson {100 * lo:.1f}, {100 * hi:.1f}].", '']
    for s in ('identity', 'reviewed'):
        sm = A['sets'][s]
        L += [f'### Labelled real pairs: {s} labels', '',
              '| Method | n | C % | W % | Recall % | False-alarm % | Abstain % |', '| --- | --- | --- | --- | --- | --- | --- |']
        for m in REAL_METHODS + ['PaReco-style (line anchors)']:
            r = sm[m]
            L.append(f"| {m} | {r['n']} | {pct(r['C'])}{ci(r['C_ci'])} | {pct(r['W'])}{ci(r['W_ci'])} | "
                     f"{pct(r.get('recall'))}{ci(r.get('recall_ci'))} | {pct(r.get('fpr'))}{ci(r.get('fpr_ci'))} | "
                     f"{pct(r['abstain'])} |")
        L += ['', '| FADE minus | Recall diff [CI] | better/worse adv. | p (Wilcoxon) | False-alarm diff [CI] |',
              '| --- | --- | --- | --- | --- |']
        for m, c in sm['_contrasts_FADE_minus'].items():
            L.append(f"| {m} | {100 * c['recall']['diff']:+.1f}{ci(c['recall']['ci'])} | "
                     f"{c['recall']['better']}/{c['recall']['worse']} | {c['recall']['p_wilcoxon']:.2g} | "
                     f"{100 * c['false_alarm']['diff']:+.1f}{ci(c['false_alarm']['ci'])} |")
        L.append('')
    L += [f"Version-alias errors (both label sets): {A['version_alias_errors']}", '']
    L += ['## B. Reference shift (final, 864 items, content-only)', '',
          '| Stratum | Items | Advisories | Vulnerable |', '| --- | --- | --- | --- |']
    for s in STRATA:
        r = Bq['strata'][s]
        L.append(f"| {s} | {r['n']} | {r['advisories']} | {r['vuln']} |")
    L += ['', '| Method | ' + ' | '.join(f'C % {s}' for s in STRATA) + ' |', '| --- |' + ' --- |' * len(STRATA)]
    for m in Bq['strata'][STRATA[0]]['methods']:
        L.append(f'| {m} | ' + ' | '.join(f"{pct(Bq['strata'][s]['methods'][m]['C'])}{ci(Bq['strata'][s]['methods'][m]['C_ci'])}"
                                          for s in STRATA) + ' |')
    L += ['', '| Method | ' + ' | '.join(f'W % {s}' for s in STRATA) + ' |', '| --- |' + ' --- |' * len(STRATA)]
    for m in Bq['strata'][STRATA[0]]['methods']:
        L.append(f'| {m} | ' + ' | '.join(f"{pct(Bq['strata'][s]['methods'][m]['W'])}" for s in STRATA) + ' |')
    L += ['', '| FADE minus (DB anchors) | dC points [CI] | better/worse adv. | p Holm (12 tests) | Cohen h |',
          '| --- | --- | --- | --- | --- |']
    for t, c in Bq['contrasts'].items():
        L.append(f"| {t} | {100 * c['diff']:+.1f}{ci(c['ci'])} | {c['better']}/{c['worse']} | {c['p_holm']:.2g} | "
                 f"{c['cohen_h']:.2f} |")
    L += ['', '| Baseline | Gap widening: (FADE - baseline) shifted minus on-line [CI] |', '| --- | --- |']
    for m, gs in Bq['gap_widening'].items():
        for t_, g in gs.items():
            L.append(f"| {m} ({t_}) | {100 * g['shifted_minus_online']:+.1f}{ci(g['ci'])} (shifted n = {g['n_shifted']}, "
                     f"on-line n = {g['n_online']}) |")
    L += ['', '| Baseline | W widening on "another line": (W_baseline - W_FADE) there minus on-line [CI] |',
          '| --- | --- |']
    for m, g in Bq['gap_widening_W'].items():
        L.append(f"| {m} | {100 * g['shifted_minus_online']:+.1f}{ci(g['ci'])} |")
    L += ['', '| Stratum | Share of items [cluster CI] |', '| --- | --- |']
    for s in STRATA:
        L.append(f"| {s} | {pct(Bq['strata'][s]['share'])}{ci(Bq['strata'][s]['share_ci'])} |")
    L += ['', '## C. History shift', '']
    for s in ('identity', 'reviewed', 'all'):
        r = C['real'][s]
        L += [f"- {s}: {r['rewritten']}/{r['safe']} safe pairs have neither the fixed release nor a database fix "
              f"commit in their ancestry ({pct(r['rewritten'] / r['safe']) if r['safe'] else 'n/a'}%{ci(r['rewritten_share_ci'])}). "
              'False alarms on them: ' + ', '.join(f'{m} {pct(v)}' for m, v in r['false_alarm_on_rewritten'].items())]
    L += ['', '| Dropped-fix set | Method | Detected / n | Rate % [cluster CI] |', '| --- | --- | --- | --- |']
    for split, res in C['dropped'].items():
        for m, r in res.items():
            L.append(f"| {split} | {m} | {r['detected']}/{r['n']} | {pct(r['rate'])}{ci(r['cluster_ci'])} |")
    L += ['', '| KEEP control (FADE) | False flips / n | Rate % [Wilson] |', '| --- | --- | --- |']
    for split, r in C['keep_controls'].items():
        L.append(f"| {split} | {r['false_flips']}/{r['n']} | {pct(r['rate'])}{ci(r['wilson'])} |")
    L += ['', '## D. Drift shift (late, 733 safe releases)', '',
          '| Method | ' + ' | '.join(f"FA % line {b_} (n={D['buckets'][b_]['n']})" for b_ in BUCKETS) +
          ' | FA % all | Far minus near [CI] |', '| --- |' + ' --- |' * (len(BUCKETS) + 2)]
    for name, r in D['methods'].items():
        t = D['trend'][name]
        L.append(f'| {name} | ' + ' | '.join(f"{pct(r[b_]['false_alarm'])}{ci(r[b_]['ci'])}" for b_ in BUCKETS) +
                 f" | {pct(r['all']['false_alarm'])}{ci(r['all']['ci'])} | {100 * t['far_minus_near']:+.1f}{ci(t['ci'])} |")
    return '\n'.join(L) + '\n'


def prevalence_tex(A, Bq, C):
    """Five-row prevalence table for the paper (replaces the prevalence figure)."""
    pop, ref, real = A['population'], Bq['strata'], C['real']['all']
    nv = pop['fork_versions']
    kv = pop['string_class'].get('pseudo-version', 0) + pop['string_class'].get('suffixed tag', 0)
    kl, nc = pop['lineage'].get('string base != code base', 0), pop['comparable']
    rows_ = [('Identity', 'Fork versions with a pseudo-version or fork suffix', nv, kv / nv, wilson(kv, nv)),
             ('Identity', 'Fork versions whose string names another base than the code', nc, kl / nc, wilson(kl, nc)),
             ('Reference', 'Release pairs whose fix commit lies on another release line', Bq['n'],
              ref[STRATA[1]]['share'], ref[STRATA[1]]['share_ci']),
             ('Reference', 'Release pairs with no fix commit in the database', Bq['n'],
              ref[STRATA[2]]['share'], ref[STRATA[2]]['share_ci']),
             ('History', 'Safe real pairs whose fix commit is absent from their history', real['safe'],
              real['rewritten'] / real['safe'], real['rewritten_share_ci'])]
    L = [r'\begin{table}[t]', r'\centering',
         r'\caption{Prevalence of the shifts. Intervals are 95\% Wilson intervals for fork versions and 95\% '
         r'cluster-bootstrap intervals otherwise.}', r'\label{tab:shift-prevalence}', r'\small',
         r'\begin{tabular}{@{}lp{5.6cm}rr@{}}', r'\toprule',
         r'Shift & Condition & $n$ & Share (\%) \\', r'\midrule']
    for sh, cond, n, v, c in rows_:
        L.append(f'{sh} & {cond} & {n} & {100 * v:.1f} [{100 * c[0]:.1f}, {100 * c[1]:.1f}] \\\\')
    L += [r'\bottomrule', r'\end{tabular}', r'\end{table}']
    return '\n'.join(L) + '\n'


def main():
    os.makedirs(DEST, exist_ok=True)
    A, real = analyse_identity()
    Bq = analyse_reference()
    C = analyse_history(real)
    D = analyse_drift()
    res = {'meta': {'script': 'bench/shift/shift_analysis.py', 'bootstrap_B': B, 'seed': SEED,
                    'clusters': 'project-advisory (release items), advisory (real pairs)', 'fade': 'locked-n12 + strict dropped-fix (deployment), n12 (content)'},
           'A_identity': A, 'B_reference': Bq, 'C_history': C, 'D_drift': D}
    with open(os.path.join(DEST, 'stats.json'), 'w', encoding='utf-8') as f:
        json.dump(res, f, indent=1, default=lambda o: list(o) if isinstance(o, tuple) else str(o))
    with open(os.path.join(DEST, 'tables.md'), 'w', encoding='utf-8') as f:
        f.write(tables(A, Bq, C, D))
    with open(os.path.join(DEST, 'prevalence-table.tex'), 'w', encoding='utf-8') as f:
        f.write(prevalence_tex(A, Bq, C))
    figures(A, Bq, C, D)
    print('wrote', DEST)


def figures_from_stats(path):
    """Redraw the figures from a published stats.json (no withheld data needed)."""
    with open(path, encoding='utf-8') as f:
        res = json.load(f)
    os.makedirs(FIG, exist_ok=True)
    figures(res['A_identity'], res['B_reference'], res['C_history'], res['D_drift'])
    print('wrote', FIG)


if __name__ == '__main__':
    if '--from-stats' in sys.argv:
        figures_from_stats(sys.argv[sys.argv.index('--from-stats') + 1])
    else:
        main()
