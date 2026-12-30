"""Paper figure: content-only outcomes on the 176 original synthetic forks of the final split, for every
method and for the baselines given FADE's release-line fix commits (marked with a dagger).
Reads saved per-item outputs only (bench/out, bench/s4/out); no value labels, no title.

usage: python -I bench/s4/fig_synthetic.py   (writes bench/s4/figures/fig_outcomes.pdf and .png)
"""
import json
import os

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
BENCH = os.path.dirname(HERE)
ROWS = [  # top to bottom
    ('BlockScope adapter', os.path.join(BENCH, 'out', 'blockscope_final_syn.json')),
    ('ReDeBug', os.path.join(BENCH, 'out', 'final_syn_redebug.json')),
    ('PaReco-style', os.path.join(BENCH, 'out', 'pareco_final_syn.json')),
    ('LineSig', os.path.join(BENCH, 'out', 'final_syn_m0.json')),
    ('LineSig relaxed', os.path.join(BENCH, 'out', 'final_syn_t0.json')),
    ('BlockScope adapter$^\\dagger$', os.path.join(HERE, 'out', 'final_syn_blockscope_line.json')),
    ('ReDeBug$^\\dagger$', os.path.join(HERE, 'out', 'final_syn_redebug_line.json')),
    ('PaReco-style$^\\dagger$', os.path.join(HERE, 'out', 'final_syn_pareco_line.json')),
    ('FADE', os.path.join(BENCH, 'out', 'final_syn_n12.json')),
]
GREEN, RED, GREY = '#2e7d32', '#c62828', '#e6e6e6'


def outcome(path):
    rows = json.load(open(path, encoding='utf-8'))['rows']
    n = len(rows)
    ok = sum(r['label'] == r['truth'] for r in rows)
    bad = sum(r['label'] in ('vuln', 'safe') and r['label'] != r['truth'] for r in rows)
    return n, 100 * ok / n, 100 * bad / n


def main():
    data = [(name,) + outcome(p) for name, p in ROWS]
    assert all(n == 176 for _, n, _, _ in data), [(name, n) for name, n, _, _ in data]
    plt.rcParams.update({'font.size': 8, 'hatch.linewidth': 0.6, 'pdf.fonttype': 42})
    fig, ax = plt.subplots(figsize=(4.8, 2.5))
    ys = []
    y = 0.0
    for i in range(len(data)):
        ys.append(y)
        y -= 1.0 if i not in (4, 7) else 1.5  # gaps before the dagger block and before FADE
    for (name, _, c, w), yy in zip(data, ys):
        ax.barh(yy, c, color=GREEN, height=0.72, edgecolor='none')
        ax.barh(yy, w, left=c, color=RED, height=0.72, hatch='////', edgecolor='white', linewidth=0)
        ax.barh(yy, 100 - c - w, left=c + w, color=GREY, height=0.72, edgecolor='none')
    ax.set_yticks(ys)
    ax.set_yticklabels([d[0] for d in data])
    ax.set_xlim(0, 100)
    ax.set_xlabel('Synthetic forks (%)')
    ax.tick_params(axis='y', length=0)
    for s in ('top', 'right', 'left'):
        ax.spines[s].set_visible(False)
    handles = [plt.Rectangle((0, 0), 1, 1, color=GREEN),
               plt.Rectangle((0, 0), 1, 1, facecolor=RED, hatch='////', edgecolor='white'),
               plt.Rectangle((0, 0), 1, 1, color=GREY)]
    ax.legend(handles, ['Correct', 'Wrong', 'Unknown'], ncol=3, frameon=False, loc='lower center',
              bbox_to_anchor=(0.4, 1.0), handlelength=1.2, columnspacing=1.2)
    fig.tight_layout()
    out = os.path.join(HERE, 'figures')
    os.makedirs(out, exist_ok=True)
    for ext in ('pdf', 'png'):
        fig.savefig(os.path.join(out, f'fig_outcomes.{ext}'), dpi=300, bbox_inches='tight')
    for name, n, c, w in data:
        print(f'{name:32s} n={n} C={c:.1f} W={w:.1f}')


if __name__ == '__main__':
    main()
