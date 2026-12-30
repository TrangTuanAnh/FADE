"""Rebuild the blobless git cache for the S2 probes (commits + trees only; blobs are fetched on demand).

  upstreams  every repo of the splits (dev, devx, gate, final, late, preintro) and, if present, of the real-fork set
  forks      every fork commit of data/derived/fork_fix.json, fetched by SHA from its fork remote

The cache location comes from PROP_SCRATCH (scripts/common.py), e.g.
  PROP_SCRATCH=$HOME/.cache/fade python -I bench/s2/fetch_cache.py upstreams forks
"""
import concurrent.futures as cf
import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
BENCH = os.path.dirname(HERE)
ROOT = os.path.dirname(BENCH)
sys.path.insert(0, os.path.join(ROOT, 'scripts'))
sys.path.insert(0, BENCH)
import build_splits as bs  # noqa: E402
import s07_fork_fix as ff  # noqa: E402

LOG = os.path.join(HERE, 'out', 'fetch_log.jsonl')


def log(rec):
    os.makedirs(os.path.dirname(LOG), exist_ok=True)
    with open(LOG, 'a', encoding='utf-8') as f:
        f.write(json.dumps(rec) + '\n')
    print(json.dumps(rec), flush=True)


def split_slugs():
    out = set()
    for s in ('dev', 'devx', 'gate', 'final', 'late', 'preintro'):
        out |= {x['slug'] for x in json.load(open(os.path.join(BENCH, 'splits', f'{s}.json'), encoding='utf-8'))}
    real = os.path.join(ROOT, 'data', 'derived', 'fork_fix.json')  # withheld from the public repo
    if os.path.exists(real):
        out |= {x['slug'] for x in json.load(open(real, encoding='utf-8'))['deps']}
    return sorted(out)


def upstreams(workers=4):
    os.makedirs(ff.NET, exist_ok=True)

    def one(sl):
        owner, name = sl.split('_', 1)
        rc, secs, err = bs.fetch(sl, f'https://github.com/{owner}/{name}.git')
        return {'step': 'upstream', 'slug': sl, 'rc': rc, 'secs': secs, 'err': err}

    with cf.ThreadPoolExecutor(workers) as ex:
        for r in ex.map(one, split_slugs()):
            log(r)


def forks(workers=6):
    d = json.load(open(os.path.join(ROOT, 'data', 'derived', 'fork_fix.json'), encoding='utf-8'))
    slug_of = {x['path']: x['slug'] for x in d['deps']}
    jobs = {}
    for key, c in d['commits'].items():
        path, fork_path, _ = key.split('|')
        sha = c.get('sha')
        if not sha or sha == 'None' or path not in slug_of:
            continue
        repo = os.path.join(ff.NET, slug_of[path] + '.git')
        jobs.setdefault((repo, ff.fork_url(fork_path)), set()).add(sha)

    def one(job):
        (repo, url), shas = job
        t0 = time.time()
        name = ff.ensure_remote(repo, url)
        missing = [s for s in sorted(shas) if not ff.has_commit(repo, s)]
        rc, err = 0, ''
        if missing:
            p = subprocess.run(['git', '-C', repo, 'fetch', '-q', '--no-tags', '--filter=blob:none', name, *missing],
                               capture_output=True, text=True, env=dict(os.environ, GIT_TERMINAL_PROMPT='0'),
                               timeout=3600)
            rc, err = p.returncode, p.stderr.strip()[:300]
        have = sum(ff.has_commit(repo, s) for s in shas)
        return {'step': 'fork', 'repo': os.path.basename(repo), 'url': url, 'shas': len(shas), 'have': have,
                'rc': rc, 'secs': round(time.time() - t0, 1), 'err': err}

    with cf.ThreadPoolExecutor(workers) as ex:
        for r in ex.map(one, sorted(jobs.items())):
            log(r)


if __name__ == '__main__':
    for step in sys.argv[1:]:
        {'upstreams': upstreams, 'forks': forks}[step]()
