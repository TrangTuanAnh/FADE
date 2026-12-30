"""Step 5: pull Go vulnerability database entries for every module the chains use.

Source: https://vuln.go.dev (the database govulncheck queries).
usage: python -I s05_advisories.py
"""
import concurrent.futures as cf
import gzip
import json
import os
import sys
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import DERIVED, RAW, dump, load  # noqa: E402

BASE = 'https://vuln.go.dev'


def get(url):
    req = urllib.request.Request(url, headers={'Accept-Encoding': 'gzip',
                                               'User-Agent': 'cosmos-propagation-study'})
    with urllib.request.urlopen(req, timeout=60) as r:
        data = r.read()
        if r.headers.get('Content-Encoding') == 'gzip' or data[:2] == b'\x1f\x8b':
            data = gzip.decompress(data)
    return json.loads(data)


def main():
    paths = set()
    for view in ('current', 'latest', 'deployed'):
        for r in load(os.path.join(DERIVED, f'deps_{view}.json')):
            for d in r.get('deps', []):
                paths.add(d['path'])
                if d.get('new_path'):
                    paths.add(d['new_path'])
    db_meta = get(f'{BASE}/index/db.json')
    modules = get(f'{BASE}/index/modules.json')
    hit = [m for m in modules if m['path'] in paths]
    ids = sorted({v['id'] for m in hit for v in m['vulns']})
    outdir = os.path.join(RAW, 'vulndb')
    os.makedirs(outdir, exist_ok=True)

    def fetch(i):
        p = os.path.join(outdir, f'{i}.json')
        if not os.path.exists(p):
            dump(get(f'{BASE}/ID/{i}.json'), p)
        return i

    with cf.ThreadPoolExecutor(12) as ex:
        list(ex.map(fetch, ids))
    dump({'db': db_meta, 'n_modules_in_db': len(modules), 'n_paths_used_by_chains': len(paths),
          'modules_with_vulns': hit}, os.path.join(RAW, 'vulndb_index_subset.json'))
    print(f"db modified={db_meta.get('modified')} db_modules={len(modules)} "
          f"chain_paths={len(paths)} paths_with_vulns={len(hit)} vuln_ids={len(ids)}")
    for m in sorted(hit, key=lambda m: -len(m['vulns']))[:40]:
        print(f"  {len(m['vulns']):3d}  {m['path']}")


if __name__ == '__main__':
    main()
