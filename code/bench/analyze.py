"""Statistics and figures for the analysis bundle (bench/analysis-output/).

Unit of analysis: the advisory cluster (items of one advisory share a signature and are not
independent). The oracles are deterministic, so there are no seeds; uncertainty comes from the
choice of advisories and is estimated by the cluster bootstrap (B=10,000, percentile CI) and by
paired cluster-level tests (Wilcoxon signed-rank on per-advisory differences of the correct
fraction; sign test as the assumption-light check), with Holm correction inside each family.

usage: python -I bench/analyze.py   (reads bench/out/*.json, writes bench/analysis-output/)
"""
import json
import math
import os
import random

import numpy as np
from scipy import stats

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, 'out')
DST = os.path.join(HERE, 'analysis-output')
B, SEED = 10000, 20261010
METHODS = [('redebug', 'ReDeBug'), ('pareco', 'PaReco-style'), ('m0', 'M_0 (FADE v2)'), ('t0', 't0 (tuning only)'),
           ('n12', 'n12 (locked)')]
SPLITS = ['dev', 'devx', 'gate', 'final']
FILES = {  # (split, method) -> result file
    ('dev', 'm0'): 'm0_dev', ('dev', 'redebug'): 'redebug_dev', ('dev', 't0'): 't0_dev', ('dev', 'n12'): 'n12_dev',
    ('devx', 'm0'): 'm0_devx', ('devx', 't0'): 't0_devx', ('devx', 'n12'): 'n12_devx',
    ('gate', 'm0'): 'm0_gate', ('gate', 'n12'): 'n12_gate',
    ('final', 'm0'): 'final_m0', ('final', 'redebug'): 'final_redebug', ('final', 't0'): 'final_t0',
    ('final', 'n12'): 'final_n12',
    ('dev_syn', 'm0'): 'm0_dev_syn', ('dev_syn', 't0'): 't0_dev_syn', ('dev_syn', 'n12'): 'n12_dev_syn',
    ('devx_syn', 'm0'): 'm0_devx_syn', ('devx_syn', 't0'): 't0_devx_syn', ('devx_syn', 'n12'): 'n12_devx_syn',
    ('gate_syn', 'm0'): 'm0_gate_syn', ('gate_syn', 'n12'): 'n12_gate_syn',
    ('final_syn', 'm0'): 'final_syn_m0', ('final_syn', 'redebug'): 'final_syn_redebug',
    ('final_syn', 't0'): 'final_syn_t0', ('final_syn', 'n12'): 'final_syn_n12',
    ('preintro', 'm0'): 'preintro_m0', ('preintro', 'n12'): 'preintro_n12',
    ('dev', 'pareco'): 'pareco_dev', ('dev_syn', 'pareco'): 'pareco_dev_syn', ('devx', 'pareco'): 'pareco_devx',
    ('devx_syn', 'pareco'): 'pareco_devx_syn', ('final', 'pareco'): 'pareco_final', ('final_syn', 'pareco'): 'pareco_final_syn',
}
COMPONENTS = ['own_line', 'recover_fix', 'hunk_votes', 'fix_only_sig', 'symgate_r']


def load(name):
    p = os.path.join(OUT, name + '.json')
    return json.load(open(p, encoding='utf-8')) if os.path.exists(p) else None


def key(r):
    return (r['slug'], r['advisory'], r['path'], r['tag'])


def clusters_of(rows):
    cl = {}
    for r in rows:
        cl.setdefault((r['slug'], r['advisory']), []).append(r)
    return cl


def correct(r):
    return r['label'] == r['truth']


def wrong(r):
    return r['label'] in ('vuln', 'safe') and r['label'] != r['truth']


def describe(res):
    rows = res['rows']
    cl = clusters_of(rows)
    names = sorted(cl)
    cc = np.array([sum(correct(r) for r in cl[c]) for c in names], float)
    ww = np.array([sum(wrong(r) for r in cl[c]) for c in names], float)
    nn = np.array([len(cl[c]) for c in names], float)
    rng = np.random.default_rng(SEED)
    idx = rng.integers(0, len(names), size=(B, len(names)))
    C_bs = cc[idx].sum(1) / nn[idx].sum(1)
    W_bs = ww[idx].sum(1) / nn[idx].sum(1)
    m = res['metrics']
    return {'n': int(nn.sum()), 'clusters': len(names), 'C': m['C_correct_rate'], 'W': m['W_wrong_rate'],
            'C_ci': [float(np.percentile(C_bs, 2.5)), float(np.percentile(C_bs, 97.5))],
            'W_ci': [float(np.percentile(W_bs, 2.5)), float(np.percentile(W_bs, 97.5))],
            'coverage': m['coverage'], 'precision': m['precision_vuln'], 'recall': m['recall_vuln_all'],
            'FPR': m['FPR_all_safe'], 'TP': m['TP'], 'FP': m['FP'], 'TN': m['TN'], 'FN': m['FN'],
            'wall_s': res['meta']['wall_seconds'], 'peak_rss_mb': res['meta']['peak_rss_mb'],
            'errors': res['meta']['errors']}


def paired(base, cand):
    A = {key(r): r for r in base['rows']}
    Bm = {key(r): r for r in cand['rows']}
    assert set(A) == set(Bm), 'item sets differ'
    cl = {}
    for k in A:
        cl.setdefault((k[0], k[1]), []).append(k)
    names = sorted(cl)
    n = np.array([len(cl[c]) for c in names], float)
    ca = np.array([sum(correct(A[k]) for k in cl[c]) for c in names], float)
    cb = np.array([sum(correct(Bm[k]) for k in cl[c]) for c in names], float)
    wa = np.array([sum(wrong(A[k]) for k in cl[c]) for c in names], float)
    wb = np.array([sum(wrong(Bm[k]) for k in cl[c]) for c in names], float)
    rng = np.random.default_rng(SEED)
    idx = rng.integers(0, len(names), size=(B, len(names)))
    dC = (cb[idx].sum(1) - ca[idx].sum(1)) / n[idx].sum(1)
    dW = (wb[idx].sum(1) - wa[idx].sum(1)) / n[idx].sum(1)
    d = cb / n - ca / n  # per-advisory difference of the correct fraction
    nz = d[d != 0]
    if len(nz):
        wil = stats.wilcoxon(nz, alternative='two-sided', zero_method='wilcox')
        ranks = stats.rankdata(np.abs(nz))
        rpos, rneg = ranks[nz > 0].sum(), ranks[nz < 0].sum()
        rbc = float((rpos - rneg) / (rpos + rneg))
        sign_p = float(stats.binomtest(int((nz > 0).sum()), len(nz), 0.5).pvalue)
        wil_p = float(wil.pvalue)
    else:
        rbc, sign_p, wil_p = 0.0, 1.0, 1.0
    C0, C1 = ca.sum() / n.sum(), cb.sum() / n.sum()
    h = 2 * math.asin(math.sqrt(C1)) - 2 * math.asin(math.sqrt(C0))
    fixed = sum(1 for k in A if not correct(A[k]) and correct(Bm[k]))
    broken = sum(1 for k in A if correct(A[k]) and not correct(Bm[k]))
    return {'dC': float(C1 - C0), 'dC_ci': [float(np.percentile(dC, 2.5)), float(np.percentile(dC, 97.5))],
            'dW': float((wb.sum() - wa.sum()) / n.sum()),
            'dW_ci': [float(np.percentile(dW, 2.5)), float(np.percentile(dW, 97.5))],
            'p_boot_dC_le0': float((dC <= 0).mean()), 'clusters': len(names), 'clusters_changed': int(len(nz)),
            'clusters_up': int((nz > 0).sum()), 'clusters_down': int((nz < 0).sum()),
            'wilcoxon_p': wil_p, 'sign_p': sign_p, 'rank_biserial': rbc, 'cohen_h': h,
            'items_fixed': fixed, 'items_broken': broken}


def holm(ps):
    order = sorted(range(len(ps)), key=lambda i: ps[i])
    adj, run = [0.0] * len(ps), 0.0
    for r, i in enumerate(order):
        run = max(run, min(1.0, (len(ps) - r) * ps[i]))
        adj[i] = run
    return adj


def main():
    os.makedirs(os.path.join(DST, 'figures'), exist_ok=True)
    desc, contrasts, ablation = {}, {}, {}
    for (split, m), f in FILES.items():
        res = load(f)
        if res:
            desc[(split, m)] = describe(res)
    fam = [('n12', 'm0'), ('n12', 't0'), ('n12', 'redebug'), ('n12', 'pareco'), ('t0', 'm0')]
    for split in SPLITS + ['dev_syn', 'devx_syn', 'gate_syn', 'final_syn', 'preintro']:
        rows = []
        for c, b in fam:
            rb, rc = load(FILES.get((split, b), '-')), load(FILES.get((split, c), '-'))
            if rb and rc:
                rows.append(((c, b), paired(rb, rc)))
        adj = holm([r['wilcoxon_p'] for _, r in rows])
        for ((c, b), r), a in zip(rows, adj):
            r['wilcoxon_p_holm'] = a
            contrasts[(split, c, b)] = r
    for split in ('dev', 'devx', 'dev_syn', 'devx_syn', 'final', 'final_syn'):
        full = load(FILES.get((split, 'n12'), '-'))
        if not full:
            continue
        rows = []
        for comp in COMPONENTS:
            pre = 'final_abl_n12' if split.startswith('final') else 'abl_n12'
            ab = load(f'{pre}_no-{comp}_{split}')
            if ab:
                rows.append((comp, paired(full, ab), describe(ab)))
        adj = holm([r['wilcoxon_p'] for _, r, _ in rows])
        for (comp, r, d), a in zip(rows, adj):
            r['wilcoxon_p_holm'] = a
            ablation[(split, comp)] = dict(r, C=d['C'], W=d['W'])
    blob = {'desc': {f'{s}|{m}': v for (s, m), v in desc.items()},
            'contrasts': {f'{s}|{c}-vs-{b}': v for (s, c, b), v in contrasts.items()},
            'ablation': {f'{s}|no-{c}': v for (s, c), v in ablation.items()}}
    json.dump(blob, open(os.path.join(DST, 'stats.json'), 'w', encoding='utf-8'), indent=1)
    tables(desc, contrasts, ablation)
    figures(desc, ablation)
    print(json.dumps({'desc': len(desc), 'contrasts': len(contrasts), 'ablation': len(ablation)}))


NL = chr(10)


def pct(x, d=1):
    return '-' if x is None else f'{x * 100:.{d}f}'


def tables(desc, contrasts, ablation):
    """All numeric tables of the bundle, generated (never hand-copied) from the result files."""
    lab = dict(METHODS)
    L = ['# Tables (generated by bench/analyze.py from bench/out/*.json)', '',
         'C, W and coverage are shares of items in %; 95% CI by cluster bootstrap over advisories (B = 10,000).', '']
    for split in SPLITS + ['dev_syn', 'devx_syn', 'gate_syn', 'final_syn', 'preintro']:
        rows = [(m, desc[(split, m)]) for m, _ in METHODS if (split, m) in desc]
        if not rows:
            continue
        d0 = rows[0][1]
        L += [f'## {split} (N = {d0["n"]} items, {d0["clusters"]} advisories)', '',
              '| Method | C [95% CI] | W [95% CI] | Coverage | Precision (vuln) | Recall (vuln) | TP/FP/TN/FN |',
              '|---|---|---|---|---|---|---|']
        for m, d in rows:
            L.append(f'| {lab[m]} | {pct(d["C"])} [{pct(d["C_ci"][0])}; {pct(d["C_ci"][1])}] | '
                     f'{pct(d["W"], 2)} [{pct(d["W_ci"][0], 2)}; {pct(d["W_ci"][1], 2)}] | {pct(d["coverage"])} | '
                     f'{d["precision"] if d["precision"] is not None else "-"} | {pct(d["recall"])} | '
                     f'{d["TP"]}/{d["FP"]}/{d["TN"]}/{d["FN"]} |')
        L.append('')
        cs = [(c, b, v) for (s2, c, b), v in contrasts.items() if s2 == split]
        if cs:
            L += ['| Contrast | ΔC [95% CI] | ΔW [95% CI] | Advisories better / worse | Wilcoxon p (Holm) | '
                  'Sign test p | rank-biserial r | Cohen h | Items fixed / broken |', '|---|---|---|---|---|---|---|---|---|']
            for c, b, v in cs:
                L.append(f'| {lab[c]} vs {lab[b]} | {v["dC"] * 100:+.1f} [{v["dC_ci"][0] * 100:+.1f}; '
                         f'{v["dC_ci"][1] * 100:+.1f}] | {v["dW"] * 100:+.2f} [{v["dW_ci"][0] * 100:+.2f}; '
                         f'{v["dW_ci"][1] * 100:+.2f}] | {v["clusters_up"]} / {v["clusters_down"]} (of '
                         f'{v["clusters"]}) | {v["wilcoxon_p"]:.2g} ({v["wilcoxon_p_holm"]:.2g}) | {v["sign_p"]:.2g} | '
                         f'{v["rank_biserial"]:.2f} | {v["cohen_h"]:.2f} | {v["items_fixed"]} / {v["items_broken"]} |')
            L.append('')
    L += ['## Leave-one-component-out ablation (one component of n12 switched off)', '',
          'Δ relative to the full n12 on the same split. Holm correction within the family of 5 components of each split. final: evaluated once after the lock, descriptive only.', '',
          '| Split | Component off | C | ΔC [95% CI] | ΔW | Advisories worse / better | Wilcoxon p (Holm) |',
          '|---|---|---|---|---|---|---|']
    for (split, comp), v in ablation.items():
        L.append(f'| {split} | {comp} | {pct(v["C"])} | {v["dC"] * 100:+.1f} [{v["dC_ci"][0] * 100:+.1f}; '
                 f'{v["dC_ci"][1] * 100:+.1f}] | {v["dW"] * 100:+.2f} | {v["clusters_down"]} / {v["clusters_up"]} | '
                 f'{v["wilcoxon_p"]:.2g} ({v["wilcoxon_p_holm"]:.2g}) |')
    open(os.path.join(DST, 'tables.md'), 'w', encoding='utf-8', newline=NL).write(NL.join(L) + NL)


# ------------------------------------------------------------------------------- figures
INK, INK2, GRID, SURF = '#0b0b0b', '#52514e', '#e4e3df', '#fcfcfb'
COL = {'m0': '#2a78d6', 't0': '#eb6834', 'n12': '#1baf7a', 'redebug': '#a8a7a2', 'pareco': '#6b6a66'}  # slots 1-3 + neutrals
OUTCOME = {'correct': '#2a78d6', 'wrong': '#eb6834', 'abstain': '#d6d5d0'}


def style(ax):
    ax.set_facecolor(SURF)
    for s in ('top', 'right'):
        ax.spines[s].set_visible(False)
    for s in ('left', 'bottom'):
        ax.spines[s].set_color(GRID)
    ax.tick_params(colors=INK2, labelsize=8)
    ax.grid(axis='x', color=GRID, linewidth=0.6)
    ax.set_axisbelow(True)


def figures(desc, ablation):
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    plt.rcParams.update({'font.family': 'DejaVu Sans', 'font.size': 8, 'text.color': INK,
                         'axes.labelcolor': INK2, 'figure.facecolor': SURF})
    fdir = os.path.join(DST, 'figures')
    splits = [s for s in SPLITS if any((s, m) in desc for m, _ in METHODS)]
    titles = {'dev': 'dev (Cosmos, 204 items)', 'devx': 'devx (general Go, 749)', 'gate': 'gate (general Go, 474)',
              'final': 'final (held out, 864)'}

    # Figure 1: correct / wrong / abstain per method, small multiples by split
    fig, axes = plt.subplots(1, len(splits), figsize=(3.2 * len(splits), 2.6), sharex=True)
    axes = np.atleast_1d(axes)
    for ax, s in zip(axes, splits):
        ms = [(m, lab) for m, lab in METHODS if (s, m) in desc]
        for i, (m, lab) in enumerate(ms):
            d = desc[(s, m)]
            y = len(ms) - 1 - i
            left = 0
            for part, val in (('correct', d['C']), ('wrong', d['W']), ('abstain', 1 - d['C'] - d['W'])):
                ax.barh(y, val * 100, left=left, height=0.62, color=OUTCOME[part], edgecolor=SURF, linewidth=2)
                left += val * 100
            ax.text(d['C'] * 100 - 1.5, y, f"{d['C'] * 100:.1f}", va='center', ha='right', color='white',
                    fontsize=7.5, fontweight='bold')
        ax.set_yticks(range(len(ms)))
        ax.set_yticklabels([lab for _, lab in ms][::-1])
        ax.set_xlim(0, 100)
        ax.set_title(titles.get(s, s), fontsize=8.5, color=INK, loc='left')
        ax.set_xlabel('% of items')
        style(ax)
    handles = [plt.Rectangle((0, 0), 1, 1, color=OUTCOME[k]) for k in ('correct', 'wrong', 'abstain')]
    fig.legend(handles, ['correct (C)', 'wrong (W)', 'abstain'], loc='upper center', ncol=3, frameon=False,
               bbox_to_anchor=(0.5, 1.06), fontsize=8)
    fig.tight_layout()
    for ext in ('png', 'pdf'):
        fig.savefig(os.path.join(fdir, f'figure-01-outcomes.{ext}'), dpi=200, bbox_inches='tight')
    plt.close(fig)

    # Figure 2: C with 95% cluster-bootstrap CI, small multiples by split
    fig, axes = plt.subplots(1, len(splits), figsize=(3.2 * len(splits), 2.3), sharex=True)
    axes = np.atleast_1d(axes)
    for ax, s in zip(axes, splits):
        ms = [(m, lab) for m, lab in METHODS if (s, m) in desc]
        for i, (m, lab) in enumerate(ms):
            d = desc[(s, m)]
            y = len(ms) - 1 - i
            lo, hi = d['C_ci']
            ax.plot([lo * 100, hi * 100], [y, y], color=COL[m], linewidth=2, solid_capstyle='round')
            ax.plot(d['C'] * 100, y, 'o', color=COL[m], markersize=8, markeredgecolor=SURF, markeredgewidth=2)
            ax.text(hi * 100 + 2, y, f"{d['C'] * 100:.1f}", va='center', color=INK, fontsize=7.5)
        ax.set_yticks(range(len(ms)))
        ax.set_yticklabels([lab for _, lab in ms][::-1])
        ax.set_xlim(0, 105)
        ax.set_title(titles.get(s, s), fontsize=8.5, color=INK, loc='left')
        ax.set_xlabel('C, % of items (95% CI)')
        style(ax)
    fig.tight_layout()
    for ext in ('png', 'pdf'):
        fig.savefig(os.path.join(fdir, f'figure-02-correct-rate-ci.{ext}'), dpi=200, bbox_inches='tight')
    plt.close(fig)

    # Figure 3: leave-one-out ablation, dC vs the full locked oracle
    abl_splits = [s for s in ('dev', 'devx', 'final') if any((s, c) in ablation for c in COMPONENTS)]
    if abl_splits:
        fig, axes = plt.subplots(1, len(abl_splits), figsize=(3.4 * len(abl_splits), 2.4), sharex=False)
        axes = np.atleast_1d(axes)
        for ax, s in zip(axes, abl_splits):
            comps = [c for c in COMPONENTS if (s, c) in ablation]
            for i, c in enumerate(comps):
                r = ablation[(s, c)]
                y = len(comps) - 1 - i
                ax.barh(y, r['dC'] * 100, height=0.55, color=COL['n12'], edgecolor=SURF, linewidth=2)
                lo, hi = r['dC_ci']
                ax.plot([lo * 100, hi * 100], [y, y], color=INK2, linewidth=1)
                ax.text(max(hi * 100, 0) + 0.8, y, f"{r['dC'] * 100:+.1f}", va='center', ha='left',
                        fontsize=7.5, color=INK)
            ax.axvline(0, color=INK2, linewidth=0.8)
            ax.set_yticks(range(len(comps)))
            ax.set_yticklabels([f'without {c}' for c in comps][::-1])
            lim = min(-5, min(ablation[(s, c)]['dC_ci'][0] * 100 for c in comps) - 2)
            right = max(0, max(ablation[(s, c)]['dC_ci'][1] * 100 for c in comps)) + 7
            ax.set_xlim(lim, right)
            ax.set_title({'dev': 'dev', 'devx': 'devx', 'final': 'final (after lock, descriptive)'}[s],
                         fontsize=8.5, color=INK, loc='left')
            ax.set_xlabel('ΔC vs n12, points (95% CI)')
            style(ax)
        fig.tight_layout()
        for ext in ('png', 'pdf'):
            fig.savefig(os.path.join(fdir, f'figure-03-ablation.{ext}'), dpi=200, bbox_inches='tight')
        plt.close(fig)

    # Figure 4: per-repository C on final, M_0 vs n12 (paired)
    a, b = load(FILES[('final', 'm0')]), load(FILES[('final', 'n12')])
    if a and b:
        repos = sorted(b['by_repo'], key=lambda r: b['by_repo'][r]['C_correct_rate'])
        fig, ax = plt.subplots(figsize=(6.4, 0.24 * len(repos) + 0.9))
        for i, r in enumerate(repos):
            c0, c1 = a['by_repo'][r]['C_correct_rate'] * 100, b['by_repo'][r]['C_correct_rate'] * 100
            ax.plot([c0, c1], [i, i], color=GRID, linewidth=2, zorder=1)
            # M_0 larger and underneath: when both are equal it shows as a blue ring around n12's dot
            ax.plot(c0, i, 'o', color=COL['m0'], markersize=9, markeredgecolor=SURF, markeredgewidth=1.5, zorder=2)
            ax.plot(c1, i, 'o', color=COL['n12'], markersize=5.5, markeredgecolor=SURF, markeredgewidth=1.2, zorder=3)
            ax.text(104, i, f"n={b['by_repo'][r]['n']}", va='center', fontsize=6.5, color=INK2)
        ax.set_yticks(range(len(repos)))
        ax.set_yticklabels(repos, fontsize=7)
        ax.set_xlim(-2, 114)
        ax.set_xticks([0, 20, 40, 60, 80, 100])
        ax.set_xlabel('C per repository on final, %')
        ax.plot([], [], 'o', color=COL['m0'], markersize=8, label='M_0 (FADE v2)')
        ax.plot([], [], 'o', color=COL['n12'], markersize=5.5, label='n12 (locked); ring = both equal')
        ax.legend(frameon=False, loc='lower center', bbox_to_anchor=(0.45, 1.0), ncol=2, fontsize=7.5)
        style(ax)
        fig.tight_layout()
        for ext in ('png', 'pdf'):
            fig.savefig(os.path.join(fdir, f'figure-04-final-per-repo.{ext}'), dpi=200, bbox_inches='tight')
        plt.close(fig)


if __name__ == '__main__':
    main()
