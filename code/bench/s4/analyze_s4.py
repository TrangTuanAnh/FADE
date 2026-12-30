"""S4 Q1 statistics: baselines with FADE's anchors (bench/s4/PROTOCOL_S4.md), with the statistics of
bench/analyze.py (cluster bootstrap B = 10,000, seed 20261010; Wilcoxon over per-advisory correct
fractions; Holm inside the S4 family of FADE-versus-baseline contrasts on final).

usage: python -I bench/s4/analyze_s4.py   (reads bench/out and bench/s4/out, writes bench/s4/results_s4.json)
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
BENCH = os.path.dirname(HERE)
sys.path.insert(0, BENCH)
import analyze as an  # noqa: E402

OUT, S4 = os.path.join(BENCH, 'out'), os.path.join(HERE, 'out')
FADE = {'final': 'final_n12', 'final_syn': 'final_syn_n12', 'final_syn2': 'final_syn2_n12', 'late': 'late_n12'}
ADV = {  # saved runs with the database-listed anchors (reproduced item by item for final in S4)
    ('final', 'pareco'): 'pareco_final', ('final', 'redebug'): 'final_redebug', ('final', 'blockscope'): 'blockscope_final',
    ('final_syn', 'pareco'): 'pareco_final_syn', ('final_syn', 'redebug'): 'final_syn_redebug',
    ('final_syn', 'blockscope'): 'blockscope_final_syn',
    ('final_syn2', 'pareco'): 'final_syn2_pareco', ('final_syn2', 'redebug'): 'final_syn2_redebug',
    ('late', 'pareco'): 'late_pareco', ('late', 'redebug'): 'late_redebug'}
NAMES = {'pareco': 'PaReco-style', 'redebug': 'ReDeBug', 'blockscope': 'BlockScope adapter'}


def load(d, name):
    p = os.path.join(d, name + '.json')
    if not os.path.exists(p):
        return None
    r = json.load(open(p, encoding='utf-8'))
    r['meta'].setdefault('peak_rss_mb', None)
    r['meta'].setdefault('errors', sum(1 for x in r['rows'] if x.get('verdict') == 'ERROR'))
    return r


def same_anchors(split):
    """Items whose fade (or line) anchors differ from the database-listed ones."""
    a = json.load(open(os.path.join(S4, f'anchors_{split}.json'), encoding='utf-8'))['anchors']
    return {'items': len(a), 'fade_differs': sum(1 for v in a.values() if v['fade'] != v['adv']),
            'line_differs': sum(1 for v in a.values() if (v['line'] or v['fade']) != v['adv'])}


def main():
    res = {'anchors': {}, 'desc': {}, 'contrasts': {}}
    for split in FADE:
        res['anchors'][split] = same_anchors(split)
        fade = load(OUT, FADE[split])
        res['desc'][f'{split}|FADE'] = an.describe(fade)
        for m in NAMES:
            runs = {'adv': load(OUT, ADV[(split, m)]) if (split, m) in ADV else None,
                    'fade': load(S4, f'{split}_{m}_fade'), 'line': load(S4, f'{split}_{m}_line')}
            if m == 'blockscope':
                runs['fade'] = load(S4, f'final_blockscope_fade') if split == 'final' else None
                runs['line'] = load(S4, f'{split}_blockscope_line')
            for a, r in runs.items():
                if r is None:
                    continue
                res['desc'][f'{split}|{NAMES[m]}|{a}'] = an.describe(r)
                res['contrasts'][f'{split}|FADE-vs-{NAMES[m]}|{a}'] = an.paired(r, fade)
    # FADE without fix recovery against the baselines on the database-listed anchors (same inputs)
    norec = load(OUT, 'final_abl_n12_no-recover_fix_final')
    res['desc']['final|FADE without fix recovery'] = an.describe(norec)
    for m in ('pareco', 'redebug', 'blockscope'):
        res['contrasts'][f'final|FADE-without-recovery-vs-{NAMES[m]}|adv'] = an.paired(load(OUT, ADV[('final', m)]), norec)
    fam = [k for k in res['contrasts'] if k.startswith('final|FADE-vs-') and not k.endswith('|adv')]
    for k, p in zip(fam, an.holm([res['contrasts'][k]['wilcoxon_p'] for k in fam])):
        res['contrasts'][k]['wilcoxon_p_holm_s4'] = p
    json.dump(res, open(os.path.join(HERE, 'results_s4.json'), 'w', encoding='utf-8', newline='\n'), indent=1)
    print('anchors', json.dumps(res['anchors']))
    for k, v in res['desc'].items():
        print(f"{k:45s} C={v['C']:.4f} [{v['C_ci'][0]:.3f},{v['C_ci'][1]:.3f}] W={v['W']:.4f} prec={v['precision']} "
              f"TP/FP/TN/FN={v['TP']}/{v['FP']}/{v['TN']}/{v['FN']}")
    for k, v in res['contrasts'].items():
        print(f"{k:55s} dC={v['dC']:+.4f} [{v['dC_ci'][0]:+.3f},{v['dC_ci'][1]:+.3f}] dW={v['dW']:+.4f} "
              f"up/down={v['clusters_up']}/{v['clusters_down']} p={v['wilcoxon_p']:.2g}"
              + (f" holm={v['wilcoxon_p_holm_s4']:.2g}" if 'wilcoxon_p_holm_s4' in v else '') + f" h={v['cohen_h']:.2f}")


if __name__ == '__main__':
    main()
