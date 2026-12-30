"""Summary of the post-lock 'late' probe (bench/build_late.py): releases on lines created after
an advisory's last fix, all safe by the database.

Per method: C (correct rate), W (wrong rate = false 'vuln' rate here), coverage, W among
decided, each with a 95% cluster-bootstrap interval over advisories (B=10000, fixed seed), and
W by distance (first late line vs later lines) and by whether the fix is verifiably an ancestor.
Also the paired W difference of each method against n12 (content mode).

usage: python -I bench/late_analysis.py  ->  bench/out/late_summary.json, bench/analysis-output/late.md
"""
import json
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, 'out')
B, SEED = 10000, 20261010
RUNS = [('n12', 'late_n12.json', 'content'), ('M_0', 'late_m0.json', 'content'), ('t0', 'late_t0.json', 'content'),
        ('PaReco-style', 'late_pareco.json', 'content'), ('ReDeBug', 'late_redebug.json', 'content'),
        ('n12', 'late_n12_fullmode.json', 'full'), ('M_0', 'late_m0_fullmode.json', 'full')]


def pct(xs, q):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, max(0, int(round(q * (len(xs) - 1)))))]


def main():
    items = {(i['slug'], i['advisory'], i['path'], i['tag']): i
             for i in json.load(open(os.path.join(HERE, 'splits', 'late.json'), encoding='utf-8'))}
    key = lambda r: (r['slug'], r['advisory'], r['path'], r['tag'])  # noqa: E731
    clusters = {}
    for k in items:
        clusters.setdefault((k[0], k[1]), []).append(k)
    cl = sorted(clusters)
    rng = random.Random(SEED)
    boot = [[k for c in (rng.choice(cl) for _ in cl) for k in clusters[c]] for _ in range(B)]
    res, labels = {}, {}
    for name, f, mode in RUNS:
        p = os.path.join(OUT, f)
        if not os.path.exists(p):
            continue
        d = json.load(open(p, encoding='utf-8'))
        lab = {key(r): r['label'] for r in d['rows']}
        assert set(lab) == set(items), f'{f}: item set differs'
        labels[(name, mode)] = lab

        def m(ks, lab=lab):
            n = len(ks)
            w = sum(lab[k] == 'vuln' for k in ks)
            c = sum(lab[k] == 'safe' for k in ks)
            return c / n, w / n, (c + w) / n, (w / (c + w) if c + w else 0.0)

        C, W, cov, Wd = m(list(items))
        bs = [m(ks) for ks in boot]
        first = [k for k in items if items[k]['late_line_index'] == 1]
        later = [k for k in items if items[k]['late_line_index'] > 1]
        anc = [k for k in items if items[k]['fix_ancestor']]
        res[f'{name}|{mode}'] = {
            'method': name, 'mode': mode, 'n': len(items), 'clusters': len(cl),
            'C': round(C, 4), 'C_ci95': [round(pct([b[0] for b in bs], q), 4) for q in (0.025, 0.975)],
            'W': round(W, 4), 'W_ci95': [round(pct([b[1] for b in bs], q), 4) for q in (0.025, 0.975)],
            'coverage': round(cov, 4), 'W_among_decided': round(Wd, 4),
            'W_among_decided_ci95': [round(pct([b[3] for b in bs], q), 4) for q in (0.025, 0.975)],
            'false_vuln': sum(lab[k] == 'vuln' for k in items),
            'W_first_late_line': round(m(first)[1], 4), 'n_first': len(first),
            'W_later_lines': round(m(later)[1], 4), 'n_later': len(later),
            'W_fix_ancestor': round(m(anc)[1], 4), 'n_fix_ancestor': len(anc),
            'wall_s': d['metrics'].get('wall_s') if isinstance(d.get('metrics'), dict) else None}
    ref = labels.get(('n12', 'content'))
    for (name, mode), lab in labels.items():
        if ref is None or (name, mode) == ('n12', 'content'):
            continue
        ds = []
        for ks in boot:
            ds.append((sum(lab[k] == 'vuln' for k in ks) - sum(ref[k] == 'vuln' for k in ks)) / len(ks))
        diff = (sum(lab[k] == 'vuln' for k in items) - sum(ref[k] == 'vuln' for k in items)) / len(items)
        res[f'{name}|{mode}']['dW_vs_n12_content'] = round(diff, 4)
        res[f'{name}|{mode}']['dW_vs_n12_content_ci95'] = [round(pct(ds, q), 4) for q in (0.025, 0.975)]
    json.dump(res, open(os.path.join(OUT, 'late_summary.json'), 'w', encoding='utf-8', newline='\n'), indent=1)
    lines = ['# Late-release probe (post-lock)', '',
             f'{len(items)} releases on lines created after the last fix, {len(cl)} advisories, all safe by the '
             'database. W = false "vulnerable" rate. 95% intervals: cluster bootstrap over advisories '
             f'(B={B}, seed {SEED}). "Fix verified": the {sum(i["fix_ancestor"] for i in items.values())} releases '
             'that contain a fix commit or the last fixed release by ancestry.', '',
             '| Method | Mode | C % | W % [95% CI] | Coverage % | W among decided % | W first late line % | '
             'W later lines % | W fix verified % | ΔW vs n12 content (pts) |',
             '| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |']
    for r in res.values():
        dw = r.get('dW_vs_n12_content')
        dws = (f"{dw * 100:+.1f} [{r['dW_vs_n12_content_ci95'][0] * 100:+.1f}, "
               f"{r['dW_vs_n12_content_ci95'][1] * 100:+.1f}]") if dw is not None else '–'
        lines.append(f"| {r['method']} | {r['mode']} | {r['C'] * 100:.1f} | {r['W'] * 100:.1f} "
                     f"[{r['W_ci95'][0] * 100:.1f}, {r['W_ci95'][1] * 100:.1f}] | {r['coverage'] * 100:.1f} | "
                     f"{r['W_among_decided'] * 100:.1f} | {r['W_first_late_line'] * 100:.1f} | "
                     f"{r['W_later_lines'] * 100:.1f} | {r['W_fix_ancestor'] * 100:.1f} | {dws} |")
    open(os.path.join(HERE, 'analysis-output', 'late.md'), 'w', encoding='utf-8', newline='\n').write(
        '\n'.join(lines) + '\n')
    sys.stdout.reconfigure(encoding='utf-8')
    print('\n'.join(lines))


if __name__ == '__main__':
    main()
