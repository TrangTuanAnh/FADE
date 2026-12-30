"""Step 9: which application version is actually running on each live mainnet?

Queries public RPC endpoints listed in chain-registry (`/abci_info`, `/status`), maps the
reported app version to a git tag of the chain repo, and compares it with the registry's
recommended tag and the latest release tag. Read-only GET requests.
usage: python -I s09_deployed.py <chain-registry-dir>
"""
import collections
import concurrent.futures as cf
import json
import os
import re
import sys
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import RAW, dump, load  # noqa: E402

UA = {'User-Agent': 'cosmos-propagation-study (read-only research)'}


def get(url, timeout=12):
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.load(r)


def probe_chain(item):
    chain, rpcs = item
    seen = []
    for rpc in rpcs[:6]:
        base = rpc.rstrip('/')
        try:
            info = get(base + '/abci_info')
            res = info.get('result', info).get('response', {})
            st = get(base + '/status')
            st = st.get('result', st)
            seen.append({'rpc': base, 'app_version': res.get('version'),
                         'app_name': res.get('data'), 'height': res.get('last_block_height'),
                         'cometbft': (st.get('node_info') or {}).get('version'),
                         'network': (st.get('node_info') or {}).get('network'),
                         'latest_block_time': (st.get('sync_info') or {}).get('latest_block_time')})
            if len(seen) >= 2:
                break
        except Exception as ex:  # endpoint down / blocked / non-JSON
            seen.append({'rpc': base, 'error': type(ex).__name__})
    return chain, seen


def map_to_tag(ver, refs):
    if not ver:
        return None, None
    tags = {r[len('refs/tags/'):]: s for r, s in refs.items() if r.startswith('refs/tags/')}
    v = ver.strip()
    for cand in (v, 'v' + v.lstrip('v'), v.lstrip('v')):
        if cand in tags:
            return 'tag', cand
    for t in tags:  # prefixed tags such as uniond/v1.2.3
        if t.rpartition('/')[2] in (v, 'v' + v.lstrip('v')):
            return 'tag', t
    m = re.search(r'-g([0-9a-f]{7,40})$', v) or re.fullmatch(r'([0-9a-f]{7,40})', v)
    if m:
        return 'commit', m.group(1)
    m = re.match(r'^(v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+?)?)-\d+-g', v)
    if m and ('v' + m.group(1).lstrip('v')) in tags:
        return 'tag+commits', 'v' + m.group(1).lstrip('v')
    return None, None


def main(reg):
    snap = load(os.path.join(RAW, 'registry_snapshot.json'))
    refs_all = load(os.path.join(RAW, 'refs_all.json'))
    resolved = {r['chain']: r for r in load(os.path.join(RAW, 'refs_resolved.json'))}
    items = []
    for c in snap['chains']:
        if c['status'] != 'live':
            continue
        d = load(os.path.join(reg, c['chain'], 'chain.json'))
        rpcs = [a['address'] for a in (d.get('apis') or {}).get('rpc', []) if a.get('address')]
        items.append((c['chain'], rpcs))
    with cf.ThreadPoolExecutor(24) as ex:
        probes = dict(ex.map(probe_chain, items))
    out = []
    for c in snap['chains']:
        if c['status'] != 'live':
            continue
        ok = [p for p in probes.get(c['chain'], []) if p.get('app_version') is not None]
        rec = {'chain': c['chain'], 'n_rpcs': len(dict(items).get(c['chain'], [])),
               'probes': probes.get(c['chain'], [])}
        if ok:
            vers = collections.Counter(p['app_version'] for p in ok)
            ver = vers.most_common(1)[0][0]
            rec['deployed_version'] = ver
            rec['deployed_cometbft'] = ok[0].get('cometbft')
            rec['latest_block_time'] = ok[0].get('latest_block_time')
            r = resolved.get(c['chain'], {})
            kind, ref = map_to_tag(ver, refs_all.get(c['chain'], {}))
            rec['deployed_ref_kind'], rec['deployed_ref'] = kind, ref
            rec['registry_ref'] = r.get('rec_ref')
            rec['latest_tag'] = r.get('latest_tag')
            if ref and kind in ('tag', 'tag+commits'):
                rec['matches_registry'] = ref == r.get('rec_ref')
                rec['matches_latest'] = ref == r.get('latest_tag')
        out.append(rec)
    dump(out, os.path.join(RAW, 'deployed_versions.json'))
    n = len(out)
    resp = [r for r in out if 'deployed_version' in r]
    mapped = [r for r in resp if r.get('deployed_ref')]
    tagm = [r for r in mapped if 'matches_registry' in r]
    print(f'live={n} rpc_responding={len(resp)} version_mapped={len(mapped)} mapped_to_tag={len(tagm)}')
    print('  deployed == registry recommended:', sum(1 for r in tagm if r['matches_registry']))
    print('  deployed == latest release tag   :', sum(1 for r in tagm if r['matches_latest']))
    print('  deployed == neither              :',
          sum(1 for r in tagm if not r['matches_registry'] and not r['matches_latest']))
    print('  unmapped versions sample:', [(r['chain'], r['deployed_version']) for r in resp
                                          if not r.get('deployed_ref')][:15])


if __name__ == '__main__':
    main(sys.argv[1])
