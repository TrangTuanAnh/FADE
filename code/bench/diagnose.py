"""Explain abstentions and errors of a --full evaluate.py result (dev splits only).

usage: python -I bench/diagnose.py bench/out/<result>.json
"""
import collections
import json
import sys


def reason(r):
    rec = r.get('rec') or {}
    if r['verdict'] == 'ERROR':
        return 'error'
    cal = rec.get('signature_calibration')
    cs = rec.get('content_score')
    if not rec.get('scope') and not cal:
        return 'no scope (no fix commit files, no vuln dirs)'
    if not cal:
        return 'no calibrated signature'
    if cs is None:
        return 'signature but not scored'
    files = cs.get('files', [])
    ver = cs.get('verdict')
    if any(f.get('missing') for f in files) and all(f.get('missing') for f in files):
        return 'signature files missing in target'
    if rec.get('content_verdict') == 'WEAK':
        return 'signature < 3 lines'
    return f'content {ver}'


def main():
    res = json.load(open(sys.argv[1], encoding='utf-8'))
    rows = res['rows']
    print(res['meta']['split'], res['metrics'])
    bad = [r for r in rows if r['label'] != r['truth']]
    c = collections.Counter((r['truth'], r['label'], reason(r)) for r in bad)
    print('\n== non-correct items by reason ==')
    for k, v in c.most_common():
        print(f'{v:4d}  truth={k[0]:4s} label={k[1]:7s}  {k[2]}')
    print('\n== per advisory (non-correct / total) ==')
    tot = collections.Counter((r['slug'], r['advisory']) for r in rows)
    nb = collections.Counter((r['slug'], r['advisory']) for r in bad)
    for k, v in nb.most_common():
        ex = [r for r in bad if (r['slug'], r['advisory']) == k][0]
        rec = ex.get('rec') or {}
        cal = rec.get('signature_calibration')
        print(f'{v:3d}/{tot[k]:<3d} {k[1]:16s} {k[0]:20s} {reason(ex):40s} cal={cal} scope={str(rec.get("scope"))[:70]}')
    if '--files' in sys.argv:
        print('\n== per-item content scores ==')
        for r in bad:
            cs = (r.get('rec') or {}).get('content_score') or {}
            fs = [(f['file'].split('/')[-1], f.get('A'), f.get('R'), f.get('n_add'), f.get('n_rem'), f.get('verdict'))
                  for f in cs.get('files', [])]
            print(r['advisory'], r['tag'], r['truth'], r['label'], r['verdict'], fs)


if __name__ == '__main__':
    main()
