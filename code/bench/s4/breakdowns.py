"""S4 Q3 and Q4: breakdowns of saved outputs, no new runs (bench/s4/PROTOCOL_S4.md). Prints aggregates only.

Q3  late releases in deployment mode: C and W of FADE and LineSig overall, without the items that a
    method decided by the database-range fallback (ancestry-base-version), and on the items that neither
    method decided that way. Every late item is labelled SAFE, so W counts false alarms only.
Q4  binary reports: split SYMBOL into function-level and package-level matches, and check the 30
    reports against identity and audited LLM labels.

usage: PROP_DATA=<main>/data python -I bench/s4/breakdowns.py --labels <final_labels.json>
"""
import argparse
import collections
import glob
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
BENCH = os.path.dirname(HERE)
ROOT = os.path.dirname(BENCH)
DATA = os.environ.get('PROP_DATA') or os.path.join(ROOT, 'data')
FALLBACK = 'ancestry-base-version'
POS = {'UNPATCHED', 'PARTIAL', 'LIKELY_UNPATCHED'}


def load(p):
    return json.load(open(p, encoding='utf-8'))


def rates(rows):
    n = len(rows)
    ok = sum(r['label'] == r['truth'] for r in rows)
    bad = sum(r['label'] in ('vuln', 'safe') and r['label'] != r['truth'] for r in rows)
    return {'n': n, 'correct': ok, 'wrong': bad, 'C': round(ok / n, 4) if n else None,
            'W': round(bad / n, 4) if n else None}


def q3():
    key = lambda r: (r['slug'], r['advisory'], r['path'], r['tag'])  # noqa: E731
    runs = {'FADE': load(os.path.join(BENCH, 'out', 'late_n12_full.json'))['rows'],
            'LineSig': load(os.path.join(BENCH, 'out', 'late_m0_fullmode.json'))['rows']}
    fb = {m: {key(r) for r in rows if r['how'].startswith(FALLBACK)} for m, rows in runs.items()}
    either = set().union(*fb.values())
    out = {}
    for m, rows in runs.items():
        out[m] = {'all': rates(rows), 'fallback_decisions': len(fb[m]),
                  'without_own_fallback': rates([r for r in rows if key(r) not in fb[m]]),
                  'without_either_fallback': rates([r for r in rows if key(r) not in either]),
                  'by_route_without_fallback': dict(collections.Counter(
                      ('history' if r['how'].startswith('ancestry') else 'content' if r['how'].startswith('content')
                       else 'none') + '|' + ('correct' if r['label'] == r['truth'] else 'unknown' if r['label'] == 'unknown'
                                             else 'wrong') for r in rows if key(r) not in fb[m]))}
    return out


def osv_entries():
    out = {}
    for f in glob.glob(os.path.join(DATA, 'raw', 'vulndb', '*.json')) + glob.glob(os.path.join(DATA, 'raw', 'supplementary', '*.json')):
        e = load(f)
        out[e['id']] = e
    return out


def q4(labels_path):
    scan = load(os.path.join(DATA.replace('data', 'data_v3') if os.path.isdir(DATA.replace('data', 'data_v3')) else DATA,
                             'derived', 'binary_scan.json'))
    entries = osv_entries()
    lab = load(labels_path)
    priv = os.path.dirname(os.path.dirname(os.path.abspath(labels_path)))
    to = {'VULNERABLE': 'vuln', 'NOT_VULNERABLE': 'safe', 'UNCLEAR': 'unclear'}
    idl = load(os.path.join(DATA, 'derived', 's2_identity_labels.json'))
    ident = {r['key']: r['identity'] for r in idl['pairs'] if r['identity']}
    case_of = {}
    for n in ('real1', 'real2'):
        for r in load(os.path.join(priv, n + '_manifest.json')):
            case_of[r['source_case']] = r['audit_id']
    reviewed = {}
    for r in idl['reviewed']:
        fpath, fver = r['fork'].rsplit('@', 1)
        reviewed[f"{r['module']}|{fpath}|{fver}|{r['advisory']}"] = to[lab[case_of[r['case']]]]
    pos = []
    for b in scan:
        for p in b.get('pairs', []):
            if p['verdict'] in POS:
                pos.append((b['chain'], p))
    reach = collections.Counter(p['reach'] for _, p in pos)
    sym_kind = collections.Counter()
    for _, p in pos:
        if p['reach'] != 'SYMBOL':
            continue
        imports = [imp for a in entries[p['id']].get('affected', []) if a['package']['name'] == p['path']
                   for imp in a.get('ecosystem_specific', {}).get('imports', [])]
        sym_kind['function' if any(imp.get('symbols') for imp in imports) else 'package-only'] += 1
    lab_hits = collections.Counter()  # one label per report: identity when present, else audited LLM
    for _, p in pos:
        k = f"{p['path']}|{p['fork_path']}|{p['fork_version']}|{p['id']}"
        if k in ident:
            lab_hits['identity_' + ident[k]] += 1
            if k in reviewed:
                lab_hits['also_llm_' + ('agree' if reviewed[k] == ident[k] else reviewed[k])] += 1
        elif k in reviewed:
            lab_hits['llm_' + reviewed[k]] += 1
        else:
            lab_hits['unlabelled'] += 1
    return {'reports': len(pos), 'binaries': len({c for c, _ in pos}), 'by_link_level': dict(reach),
            'symbol_split': dict(sym_kind), 'labels_of_reports': dict(lab_hits),
            'distinct_pairs': len({(p['path'], p['fork_path'], p['fork_version'], p['id']) for _, p in pos})}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--labels', required=True)
    args = ap.parse_args()
    res = {'Q3_late_deployment': q3(), 'Q4_binary': q4(args.labels)}
    print(json.dumps(res, indent=1))
    json.dump(res, open(os.path.join(HERE, 'results_breakdowns_s4.json'), 'w', encoding='utf-8', newline='\n'), indent=1)


if __name__ == '__main__':
    main()
