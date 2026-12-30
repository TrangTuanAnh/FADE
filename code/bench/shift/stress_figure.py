"""Paper Fig. 4 (results): FADE against the baselines, on reference selection and on perturbed trees.

Upper row, release benchmark (864 pairs, content-only): C and W of every matcher with the
database-listed fix commits (hollow) and with FADE's release-line reference commits (filled).
Lower row, synthetic forks, three source-tree probes and later releases (content-only): FADE against
PaReco-style and ReDeBug. Release-line variants exist only where S4 ran them; the probes carry the
database-listed ones.

Inputs (read only): the S4 aggregate results_s4.json (cluster-bootstrap intervals by advisory) and the
stored per-item outputs of the three probes. Only aggregates are written; no chain or fork name leaves
this script. Bootstrap as in bench/compare.py: clusters = (project, advisory), B = 10000, seed 20261010.
usage: python -I bench/shift/stress_figure.py   (writes <project root>/fig_stress.pdf, vector only)
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import shift_analysis as sa  # noqa: E402  (helpers only; importing runs nothing)

import numpy as np  # noqa: E402
import matplotlib  # noqa: E402

matplotlib.use('Agg')
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.lines import Line2D  # noqa: E402

S4_JSON = os.path.join(sa.ROOT, 'bench', 's4', 'results_s4.json')
os.makedirs(sa.FIG, exist_ok=True)
RELEASE_ONLY = '--release-only' in sys.argv  # paper Fig. 4: panels (a) and (b) only
OUT_PDF = os.path.join(sa.FIG, 'fig_release.pdf' if RELEASE_ONLY else 'fig_stress.pdf')
BLUE, GREY = '#1f5fae', '#6b6b6b'
W_IN = 4.8  # LNCS text width in inches
BOOT, BOOT_SEED = 10000, 20261010  # as bench/compare.py

S4 = sa.load(S4_JSON)['desc']


def s4(key):
    d = S4[key]
    pc = lambda v: v * 100  # noqa: E731
    return {'C': pc(d['C']), 'C_ci': tuple(map(pc, d['C_ci'])), 'W': pc(d['W']), 'W_ci': tuple(map(pc, d['W_ci'])),
            'n': d['n']}


def from_items(fname):
    """C and W with cluster-bootstrap intervals from a stored per-item output (label in vuln/safe/unknown)."""
    items = sa.rows(os.path.join(sa.OUT, fname))
    ok = lambda x: x['label'] == x['truth']  # noqa: E731
    bad = lambda x: x['label'] in ('vuln', 'safe') and x['label'] != x['truth']  # noqa: E731
    g = sa.by_cluster(items, lambda x: (x['slug'], x['advisory']))
    pc = lambda v: v * 100  # noqa: E731
    ci = lambda f: tuple(map(pc, sa.cluster_boot(g, lambda xs: sa.rate(xs, f), b=BOOT, seed=BOOT_SEED)))  # noqa: E731
    return {'C': pc(sa.rate(items, ok)), 'C_ci': ci(ok), 'W': pc(sa.rate(items, bad)), 'W_ci': ci(bad),
            'n': len(items)}


# ---- self-check: the local bootstrap must reproduce the published S4 interval on a set both cover
chk_a, chk_b = from_items('final_syn2_n12.json'), s4('final_syn2|FADE')
for k in ('C', 'W'):
    assert abs(chk_a[k] - chk_b[k]) < 0.05, (k, chk_a[k], chk_b[k])
    assert all(abs(x - y) < 0.6 for x, y in zip(chk_a[k + '_ci'], chk_b[k + '_ci'])), (k, chk_a, chk_b)

# ---- upper row: release benchmark, one row per matcher; hollow = database-listed, filled = release-line
MARK = {'FADE': 'o', 'PaReco-style': 's', 'ReDeBug': 'D', 'BlockScope adapter': '^'}
UPPER = [
    ('FADE', {'adv': s4('final|FADE without fix recovery'), 'line': s4('final|FADE')}),
    ('PaReco-style', {'adv': s4('final|PaReco-style|adv'), 'line': s4('final|PaReco-style|line')}),
    ('ReDeBug', {'adv': s4('final|ReDeBug|adv'), 'line': s4('final|ReDeBug|line')}),
    ('BlockScope adapter', {'adv': s4('final|BlockScope adapter|adv'), 'line': s4('final|BlockScope adapter|line')}),
]

# ---- lower row: one row per test set; slots keep every series on the same sub-row across sets
PROBES = {'Comments': 'fmt', 'Rename': 'rename', 'Move': 'move'}
LOWER = []
for lab, tag in (('Original', 'final_syn'), ('Independent', 'final_syn2')):
    LOWER.append((lab, {
        'FADE': (s4(f'{tag}|FADE'), True),
        'PaReco adv': (s4(f'{tag}|PaReco-style|adv'), False),
        'PaReco line': (s4(f'{tag}|PaReco-style|line'), True),
        'ReDeBug': (s4(f'{tag}|ReDeBug|line'), True)}))
for lab, v in PROBES.items():
    LOWER.append((lab, {
        'FADE': (from_items(f'final_syn2_{v}_n12.json'), True),
        'PaReco adv': (from_items(f'final_syn2_{v}_pareco.json'), False),
        'ReDeBug': (from_items(f'final_syn2_{v}_redebug.json'), False)}))
LOWER.append(('Later releases', {
    'FADE': (s4('late|FADE'), True),
    'PaReco adv': (s4('late|PaReco-style|adv'), False),
    'PaReco line': (s4('late|PaReco-style|line'), True),
    'ReDeBug': (s4('late|ReDeBug|line'), True)}))
SLOT = {'FADE': 0.27, 'PaReco adv': 0.09, 'PaReco line': -0.09, 'ReDeBug': -0.27}
SERIES_MARK = {'FADE': 'o', 'PaReco adv': 's', 'PaReco line': 's', 'ReDeBug': 'D'}


def draw(ax, y, d, key, mk, col, filled, off):
    v, ci = d[key], d[key + '_ci']
    ax.errorbar(v, y + off, xerr=[[max(0, v - ci[0])], [max(0, ci[1] - v)]], fmt=mk, color=col,
                mfc=col if filled else 'white', ms=3.6, elinewidth=0.7, capsize=1.5, mew=0.8)


plt.rcParams.update({'font.family': 'Arial', 'font.size': 8, 'axes.labelsize': 8, 'xtick.labelsize': 7.5,
                     'ytick.labelsize': 7.5, 'legend.fontsize': 7, 'axes.spines.top': False,
                     'axes.spines.right': False, 'pdf.fonttype': 42, 'axes.linewidth': 0.6,
                     'xtick.major.width': 0.6, 'ytick.major.width': 0.6})
if RELEASE_ONLY:
    fig, row = plt.subplots(1, 2, figsize=(W_IN, 2.05), sharey='row')
    axes = np.empty((1, 2), dtype=object)
    axes[0, 0], axes[0, 1] = row
else:
    fig, axes = plt.subplots(2, 2, figsize=(W_IN, 4.55), sharey='row', gridspec_kw={'height_ratios': [4, 6.4]})

nU, nL = len(UPPER), len(LOWER)
for ax, key, xl in ((axes[0, 0], 'C', '(a) Correct (%)'), (axes[0, 1], 'W', '(b) Wrong (%)')):
    for i, (name, ser) in enumerate(UPPER):
        y = nU - 1 - i
        col = BLUE if name == 'FADE' else GREY
        draw(ax, y, ser['adv'], key, MARK[name], col, False, 0.15)
        draw(ax, y, ser['line'], key, MARK[name], col, True, -0.15)
    ax.set_yticks(range(nU))
    ax.set_yticklabels([n for n, _ in UPPER][::-1])
    ax.set_ylim(-0.6, nU - 0.4)
    ax.set_xlabel(xl)
for ax, key, xl in (() if RELEASE_ONLY else ((axes[1, 0], 'C', '(c) Correct (%)'), (axes[1, 1], 'W', '(d) Wrong (%)'))):
    for i, (name, ser) in enumerate(LOWER):
        y = nL - 1 - i
        for sk, (d, filled) in ser.items():
            col = BLUE if sk == 'FADE' else GREY
            draw(ax, y, d, key, SERIES_MARK[sk], col, filled, SLOT[sk])
    ax.set_yticks(range(nL))
    ax.set_yticklabels([f'{n} ({ser["FADE"][0]["n"]})' for n, ser in LOWER][::-1])
    ax.set_ylim(-0.6, nL - 0.4)
    ax.set_xlabel(xl)
for ax in axes.flat:
    c = ax is axes[0, 0] or (not RELEASE_ONLY and ax is axes[1, 0])
    ax.set_xlim((-3, 103) if c else (-1.5, 46))  # same wrong-rate axis in (b) and (d): ReDeBug reaches 33% on Move
    ticks = [0, 50, 100] if c else [0, 15, 30, 45]
    ax.set_xticks(ticks)
    ax.vlines(ticks, *ax.get_ylim(), color='#e6e6e6', linewidth=0.5, zorder=0)
    ax.set_axisbelow(True)

# one legend for shapes (method) and fill (reference commits)
H = [Line2D([], [], marker='o', ls='', color=BLUE, ms=3.6, label='FADE'),
     Line2D([], [], marker='s', ls='', color=GREY, ms=3.6, label='PaReco-style'),
     Line2D([], [], marker='D', ls='', color=GREY, ms=3.6, label='ReDeBug'),
     Line2D([], [], marker='^', ls='', color=GREY, ms=3.6, label='BlockScope adapter'),
     Line2D([], [], marker='o', ls='', color='#555555', mfc='white', ms=3.6, mew=0.8,
            label='Database-listed fix commits'),
     Line2D([], [], marker='o', ls='', color='#555555', ms=3.6, label='Release-line reference commits')]
fig.legend(handles=H, loc='upper center', ncol=3, frameon=False, handletextpad=0.2, columnspacing=1.2,
           labelspacing=0.3, bbox_to_anchor=(0.5, 1.0))
fig.tight_layout(rect=(0, 0, 1, 0.80 if RELEASE_ONLY else 0.915), w_pad=0.8, h_pad=1.0)
fig.savefig(OUT_PDF, bbox_inches='tight', pad_inches=0.02)  # vector PDF only
print('wrote', OUT_PDF)
for name, ser in LOWER:
    print(name, {k: (round(d['C'], 1), round(d['W'], 1)) for k, (d, _) in ser.items()})
