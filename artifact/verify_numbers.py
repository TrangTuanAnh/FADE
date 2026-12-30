"""Recompute the paper's headline tables from the per-item results in ../dataset and compare with the printed values.

usage: python -I artifact/verify_numbers.py        (no network, no git cache, a few seconds)
Each line prints OK or MISMATCH; the exit code is 1 if any value differs by more than the rounding of the table.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
DS = os.path.join(os.path.dirname(HERE), 'dataset')
R, R4 = os.path.join(DS, 'results'), os.path.join(DS, 'results_s4')


def rows(path):
    with open(path, encoding='utf-8') as f:
        d = json.load(f)
    return d['rows'] if isinstance(d, dict) and 'rows' in d else d


def measures(path):
    rs = rows(path)
    n = len(rs)
    tp = sum(r['label'] == 'vuln' and r['truth'] == 'vuln' for r in rs)
    tn = sum(r['label'] == 'safe' and r['truth'] == 'safe' for r in rs)
    fp = sum(r['label'] == 'vuln' and r['truth'] == 'safe' for r in rs)
    fn = sum(r['label'] == 'safe' and r['truth'] == 'vuln' for r in rs)
    u = n - tp - tn - fp - fn
    return {'n': n, 'C': 100 * (tp + tn) / n, 'W': 100 * (fp + fn) / n, 'U': u,
            'P': tp / (tp + fp) if tp + fp else float('nan')}


# Table 5: method -> (release file, synthetic file, expected release [C, W, U, P], expected synthetic [C, W, U, P])
TABLE5_DB = [
    ('BlockScope adapter', 'blockscope_final.json', 'blockscope_final_syn.json', (30.9, 12.96, 485, .802), (52.8, 22.73, 43, .763)),
    ('ReDeBug', 'final_redebug.json', 'final_syn_redebug.json', (44.9, 15.74, 340, .674), (77.3, 22.73, 0, .698)),
    ('PaReco-style', 'pareco_final.json', 'pareco_final_syn.json', (51.3, 1.85, 405, .966), (92.0, 2.27, 10, .988)),
    ('LineSig', 'final_m0.json', 'final_syn_m0.json', (47.7, 1.62, 438, .942), (66.5, 10.23, 41, .805)),
    ('LineSig relaxed', 'final_t0.json', 'final_syn_t0.json', (52.7, 1.74, 394, .946), (77.3, 9.09, 24, .830)),
    ('FADE', 'final_n12.json', 'final_syn_n12.json', (66.3, 0.93, 283, .973), (93.8, 0.00, 11, 1.000)),
]
TABLE5_REF = [  # second group of Table 5: baselines given FADE's release-line reference commits
    ('BlockScope adapter, FADE reference', 'final_blockscope_line.json', 'final_syn_blockscope_line.json', (37.6, 14.00, 418, .808), (55.1, 19.89, 44, .811)),
    ('ReDeBug, FADE reference', 'final_redebug_line.json', 'final_syn_redebug_line.json', (54.8, 17.82, 237, .683), (81.3, 18.75, 0, .734)),
    ('PaReco-style, FADE reference', 'final_pareco_line.json', 'final_syn_pareco_line.json', (64.2, 1.16, 299, .973), (94.9, 0.00, 9, 1.000)),
]
# Table 6: removed component -> (file stem, expected delta C on final, expected W on the synthetic forks)
TABLE6 = [('same-line fix selection', 'no-own_line', -5.4, 0.0), ('fix recovery', 'no-recover_fix', -8.3, 0.0),
          ('two-sided hunk votes', 'no-hunk_votes', -8.4, 0.0), ('fix-only signatures', 'no-fix_only_sig', 1.2, 14.8),
          ('R-aware symbol gate', 'no-symgate_r', 0.0, 0.0)]

bad = 0


def check(label, got, want, tol):
    global bad
    ok = abs(got - want) <= tol
    bad += not ok
    print(f"{'OK      ' if ok else 'MISMATCH'} {label}: got {got:.3f}, paper {want}")


def block(title, table, base):
    print('\n' + title)
    for name, rel, syn, e_rel, e_syn in table:
        for tag, f, exp in (('release', rel, e_rel), ('synthetic', syn, e_syn)):
            m = measures(os.path.join(base, f))
            check(f'{name} {tag} C%', m['C'], exp[0], 0.06)
            check(f'{name} {tag} W%', m['W'], exp[1], 0.006)
            check(f'{name} {tag} U', m['U'], exp[2], 0)
            check(f'{name} {tag} precision', m['P'], exp[3], 0.0006)


block('Table 5, first group (database-listed fix commits)', TABLE5_DB, R)
block("Table 5, second group (FADE's release-line reference commits)", TABLE5_REF, R4)

print('\nTable 6 (leave-one-component-out)')
base_c = measures(os.path.join(R, 'final_n12.json'))['C']
for name, stem, d_c, w_syn in TABLE6:
    c = measures(os.path.join(R, f'final_abl_n12_{stem}_final.json'))['C']
    w = measures(os.path.join(R, f'final_abl_n12_{stem}_final_syn.json'))['W']
    check(f'{name}: delta C on final', c - base_c, d_c, 0.06)
    check(f'{name}: W on synthetic forks', w, w_syn, 0.06)

print('\nDropped-fix check on 123 constructed cases')
det = lambda f: sum(r['label'] == 'vuln' for r in rows(os.path.join(R, f)))
check('detected with the check', det('final_drop_dropstrict_full.json'), 108, 0)
check('detected by history alone', det('final_drop_n12_full.json'), 0, 0)
check('constructed cases', len(rows(os.path.join(R, 'final_drop_dropstrict_full.json'))), 123, 0)

print('\n' + ('ALL VALUES MATCH' if not bad else f'{bad} MISMATCHES'))
sys.exit(1 if bad else 0)
