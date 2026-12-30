"""Paired comparison of two evaluate.py result files on the same split.

Uncertainty: items of one advisory share a signature, so they are not independent; the
bootstrap resamples advisories (clusters) with replacement, B=10000, fixed seed.
Gate rule: candidate passes iff dC > 0 and W_cand <= W_base + 0.01 and
precision_vuln(cand) >= min(0.95, precision_vuln(base))   (amendment S1, see PROTOCOL.md).

usage: python -I bench/compare.py <baseline.json> <candidate.json> [--json out.json]
"""
import json
import random
import sys

B, SEED = 10000, 20261010


def correct(r):
    return r['label'] == r['truth']


def wrong(r):
    return r['label'] in ('vuln', 'safe') and r['label'] != r['truth']


def pct(xs, q):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, max(0, int(round(q * (len(xs) - 1)))))]


def main():
    a = json.load(open(sys.argv[1], encoding='utf-8'))
    b = json.load(open(sys.argv[2], encoding='utf-8'))
    assert a['meta']['split'] == b['meta']['split'], 'different splits'
    assert a['meta']['split_sha256'] == b['meta']['split_sha256'], 'split file changed between runs'
    key = lambda r: (r['slug'], r['advisory'], r['path'], r['tag'])  # noqa: E731
    A = {key(r): r for r in a['rows']}
    Bm = {key(r): r for r in b['rows']}
    assert set(A) == set(Bm), 'item sets differ'
    clusters = {}
    for k in A:
        clusters.setdefault((k[0], k[1]), []).append(k)
    cl = sorted(clusters)

    def stats(keys):
        n = len(keys)
        ca = sum(correct(A[k]) for k in keys)
        cb = sum(correct(Bm[k]) for k in keys)
        wa = sum(wrong(A[k]) for k in keys)
        wb = sum(wrong(Bm[k]) for k in keys)
        return n, ca, cb, wa, wb

    n, ca, cb, wa, wb = stats(list(A))
    rng = random.Random(SEED)
    dC, dW, Cb = [], [], []
    for _ in range(B):
        ks = [k for c in (rng.choice(cl) for _ in cl) for k in clusters[c]]
        nn, xa, xb, ya, yb = stats(ks)
        dC.append((xb - xa) / nn)
        dW.append((yb - ya) / nn)
        Cb.append(xb / nn)
    fixed = [k for k in A if not correct(A[k]) and correct(Bm[k])]
    broken = [k for k in A if correct(A[k]) and not correct(Bm[k])]
    new_wrong = [k for k in A if not wrong(A[k]) and wrong(Bm[k])]
    tp = sum(1 for k in A if Bm[k]['label'] == 'vuln' and Bm[k]['truth'] == 'vuln')
    fp = sum(1 for k in A if Bm[k]['label'] == 'vuln' and Bm[k]['truth'] == 'safe')
    prec_b = tp / (tp + fp) if tp + fp else 1.0
    tpa = sum(1 for k in A if A[k]['label'] == 'vuln' and A[k]['truth'] == 'vuln')
    fpa = sum(1 for k in A if A[k]['label'] == 'vuln' and A[k]['truth'] == 'safe')
    prec_a = tpa / (tpa + fpa) if tpa + fpa else 1.0
    out = {
        'split': a['meta']['split'], 'n_items': n, 'n_clusters': len(cl),
        'C_base': round(ca / n, 4), 'C_cand': round(cb / n, 4), 'dC': round((cb - ca) / n, 4),
        'dC_ci95': [round(pct(dC, 0.025), 4), round(pct(dC, 0.975), 4)],
        'C_cand_ci95': [round(pct(Cb, 0.025), 4), round(pct(Cb, 0.975), 4)],
        'W_base': round(wa / n, 4), 'W_cand': round(wb / n, 4), 'dW': round((wb - wa) / n, 4),
        'dW_ci95': [round(pct(dW, 0.025), 4), round(pct(dW, 0.975), 4)],
        'P(dC<=0)': round(sum(1 for x in dC if x <= 0) / B, 4),
        'items_fixed': len(fixed), 'items_broken': len(broken), 'new_wrong': len(new_wrong),
        'precision_vuln_cand': round(prec_b, 4),
        'precision_vuln_base': round(prec_a, 4),
        'gate_pass': (cb > ca) and (wb / n <= wa / n + 0.01) and prec_b >= min(0.95, prec_a),  # S1: relative floor
        'base_commit': a['meta']['oracle_commit'], 'cand_commit': b['meta']['oracle_commit'],
        'cand_dirty': b['meta']['oracle_dirty'],
        'wall_s': [a['meta']['wall_seconds'], b['meta']['wall_seconds']],
        'peak_rss_mb': [a['meta']['peak_rss_mb'], b['meta']['peak_rss_mb']],
        'broken_items': [list(k) + [A[k]['label'], Bm[k]['label']] for k in broken][:40],
        'new_wrong_items': [list(k) + [A[k]['label'], Bm[k]['label']] for k in new_wrong][:40],
    }
    if '--json' in sys.argv:
        json.dump(out, open(sys.argv[sys.argv.index('--json') + 1], 'w', encoding='utf-8'), indent=1)
    print(json.dumps({k: v for k, v in out.items() if k not in ('broken_items', 'new_wrong_items')}, indent=1))
    if broken or new_wrong:
        print('broken:', out['broken_items'][:10])
        print('new_wrong:', out['new_wrong_items'][:10])


if __name__ == '__main__':
    main()
