"""Step 7: fork-aware fix presence for forked Cosmos core dependencies.

For every (fork commit, advisory) pair decide PATCHED / UNPATCHED / NOT_AFFECTED / UNKNOWN:
  1. ancestry-tag     the upstream release that fixed the fork's line is an ancestor
  2. ancestry-commit  a fix commit (FIX reference or line backport) is an ancestor
  3. cherry-pick      a fork-only commit has the same patch-id as a fix commit
  4. content          fix signature lines (calibrated on upstream) present/absent, and per-hunk
                      two-sided votes (post-image present and pre-image absent, or the reverse)
  5. not-affected     the fork's ancestry base precedes the advisory's introduction
usage: python -I s07_fork_fix.py
"""
import concurrent.futures as cf
import functools
import glob
import json
import os
import re
import sys
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import CACHE, DERIVED, RAW, compare, dump, is_pseudo, load, parse, pseudo_info, run  # noqa: E402
from s06_version_match import affected, fixed_versions  # noqa: E402

UPSTREAMS = {  # module path regex -> (repo slug, module subdir prefix to strip)
    r'^github\.com/cosmos/cosmos-sdk$': 'cosmos_cosmos-sdk',
    r'^github\.com/cometbft/cometbft$': 'cometbft_cometbft',
    r'^github\.com/tendermint/tendermint$': 'cometbft_cometbft',
    r'^github\.com/cosmos/ibc-go(/v\d+)?$': 'cosmos_ibc-go',
    r'^github\.com/CosmWasm/wasmd$': 'CosmWasm_wasmd',
    r'^github\.com/cosmos/evm$': 'cosmos_evm',
    r'^github\.com/evmos/evmos(/v\d+)?$': 'evmos_evmos',
    r'^github\.com/evmos/ethermint$': 'evmos_ethermint',
}
NET = os.path.join(CACHE, 'net')
import threading
_CFG = threading.local()  # ablation switches: symbols, calibrate, fixcommit_sig, own_line, hunk_votes,
#                           recover_fix, recover_after_dirs, fix_only_sig, symgate_r, dropfix


def flag(name):
    return getattr(_CFG, name, True)
TRIVIAL = re.compile(r'^(\}|\{|\)|\(|\},|\),|\}else\{|else\{|return|returnnil|returnerr|'
                     r'returnnil,err|returnfalse|returntrue|break|continue|default:|\]|\],|\)\)|)$')


def git(repo, *args, timeout=600, inp=None):
    return run(['git', '-C', repo] + list(args), timeout=timeout)


def has_commit(repo, sha):
    """Existence check that never triggers a partial-clone lazy fetch."""
    import subprocess
    env = dict(os.environ, GIT_NO_LAZY_FETCH='1', GIT_TERMINAL_PROMPT='0')
    p = subprocess.run(['git', '-C', repo, 'cat-file', '-e', f'{sha}^{{commit}}'],
                       capture_output=True, env=env, timeout=120)
    return p.returncode == 0


def verify_commit(repo, rev):
    import subprocess
    env = dict(os.environ, GIT_NO_LAZY_FETCH='1', GIT_TERMINAL_PROMPT='0')
    p = subprocess.run(['git', '-C', repo, 'rev-parse', '--verify', '-q', f'{rev}^{{commit}}'],
                       capture_output=True, text=True, env=env, timeout=120)
    return p.stdout.strip() if p.returncode == 0 else None


def prefetch(repo, remote, items):
    """Batch-fetch missing blobs for [(rev, [paths])] in one request (no per-object round trips)."""
    import subprocess
    env = dict(os.environ, GIT_NO_LAZY_FETCH='1', GIT_TERMINAL_PROMPT='0')
    oids = set()
    for rev, paths in items:
        if not rev or not paths:
            continue
        p = subprocess.run(['git', '-C', repo, 'ls-tree', '-r', rev, '--', *paths], capture_output=True,
                           text=True, env=env, timeout=600)
        for line in p.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 3 and parts[1] == 'blob':
                oids.add(parts[2])
    if not oids:
        return 0
    nl = chr(10)
    p = subprocess.run(['git', '-C', repo, 'cat-file', '--batch-check'], input=nl.join(oids) + nl,
                       capture_output=True, text=True, env=env, timeout=600)
    missing = [line.split()[0] for line in p.stdout.splitlines() if line.endswith(' missing')]
    for rem in ([remote] if remote else []) + ['up']:
        if not missing:
            break
        subprocess.run(['git', '-C', repo, '-c', 'fetch.negotiationAlgorithm=noop', 'fetch', '-q',
                        '--no-tags', '--no-write-fetch-head', '--recurse-submodules=no',
                        '--filter=blob:none', '--stdin', rem], input=nl.join(missing) + nl,
                       capture_output=True, text=True, env=env, timeout=1800)
        p = subprocess.run(['git', '-C', repo, 'cat-file', '--batch-check'],
                           input=nl.join(missing) + nl, capture_output=True, text=True,
                           env=env, timeout=600)
        missing = [line.split()[0] for line in p.stdout.splitlines() if line.endswith(' missing')]
    return len(oids)


def repo_of(path):
    for rx, slug in UPSTREAMS.items():
        if re.match(rx, path):
            return slug
    return None


def module_prefix(path):
    """ibc-go/v8 -> 'github.com/cosmos/ibc-go/v8/' (import paths are relative to it)."""
    return path.rstrip('/') + '/'


def fork_url(mod_path):
    m = re.match(r'^(github\.com|gitlab\.com)/([^/]+)/([^/]+)', mod_path)
    return f'https://{m.group(1)}/{m.group(2)}/{m.group(3)}.git' if m else None


def remote_name(url):
    return re.sub(r'[^A-Za-z0-9_.-]', '_', url.split('://', 1)[1].removesuffix('.git'))


# ---------------------------------------------------------------- fork commits
def ensure_remote(repo, url):
    name = remote_name(url)
    if git(repo, 'remote', 'get-url', name).returncode != 0:
        git(repo, 'remote', 'add', name, url)
        git(repo, 'config', f'remote.{name}.promisor', 'true')
        git(repo, 'config', f'remote.{name}.partialclonefilter', 'blob:none')
        git(repo, 'config', f'remote.{name}.tagopt', '--no-tags')
    return name


def proxy_hash(mod_path, version):
    url = f'https://proxy.golang.org/{escape(mod_path)}/@v/{escape(version)}.info'
    try:
        with urllib.request.urlopen(url, timeout=30) as r:
            info = json.load(r)
        return (info.get('Origin') or {}).get('Hash'), info.get('Time')
    except Exception:
        return None, None


def escape(s):
    return re.sub(r'[A-Z]', lambda m: '!' + m.group(0).lower(), s)


def resolve_fork_commit(repo, mod_path, version):
    url = fork_url(mod_path)
    if not url:
        return None, 'no repo url'
    name = ensure_remote(repo, url)
    if not is_pseudo(version):
        tag = version.split('+')[0]
        p = git(repo, 'fetch', '-q', '--filter=blob:none', name,
                f'+refs/tags/{tag}:refs/forktags/{name}/{tag}', timeout=1800)
        if p.returncode == 0:
            r = git(repo, 'rev-parse', f'refs/forktags/{name}/{tag}^{{commit}}')
            if r.returncode == 0:
                return r.stdout.strip(), 'tag'
    h12 = pseudo_info(version)[2] if is_pseudo(version) else None
    full, _ = proxy_hash(mod_path, version)
    if full:
        if not has_commit(repo, full):
            git(repo, 'fetch', '-q', '--filter=blob:none', name, full, timeout=1800)
        if has_commit(repo, full):
            return full, 'proxy-origin'
    if h12:
        git(repo, 'fetch', '-q', '--filter=blob:none', name,
            f'+refs/heads/*:refs/forkheads/{name}/*', f'+refs/tags/*:refs/forktags/{name}/*',
            timeout=3600)
        full = verify_commit(repo, h12)
        if full:
            return full, 'pseudo-hash'
    return None, 'unresolved'


def ancestry_base(repo, sha):
    """Nearest upstream release tag reachable from sha (only refs/tags = upstream tags)."""
    r = git(repo, 'describe', '--tags', '--abbrev=0', '--match', 'v[0-9]*', sha)
    return r.stdout.strip() if r.returncode == 0 else None


def is_ancestor(repo, a, b):
    return git(repo, 'merge-base', '--is-ancestor', a, b).returncode == 0


# ------------------------------------------------------------ fix signatures
@functools.lru_cache(maxsize=None)
def upstream_tags(repo):
    out = git(repo, 'tag', '--list', 'v[0-9]*').stdout.split()
    return sorted((t for t in out if parse(t)), key=functools.cmp_to_key(compare))


def prev_tag(repo, fixed):
    """Latest upstream tag on the same major.minor line released before `fixed`."""
    fp = parse(fixed)
    cands = [t for t in upstream_tags(repo) if parse(t)[:2] == fp[:2] and compare(t, fixed) < 0]
    stable = [t for t in cands if parse(t)[3] is None]
    return (stable or cands or [None])[-1]


def vuln_dirs(entry, mod_paths):
    dirs = set()
    for a in entry.get('affected', []):
        if a['package']['name'] not in mod_paths:
            continue
        pre = module_prefix(a['package']['name'])
        for imp in a.get('ecosystem_specific', {}).get('imports', []):
            p = imp['path']
            if p.startswith(pre):
                dirs.add(p[len(pre):])
            elif p == a['package']['name']:
                dirs.add('.')
    return sorted(dirs)


def fix_commits(repo, entry):
    shas = []
    for r in entry.get('references', []):
        m = re.search(r'/commit/([0-9a-f]{7,40})', r['url'])
        if r['type'] == 'FIX' and m:
            shas.append(m.group(1))
    shas += entry.get('fix_commits_short', [])
    out = []
    for s in shas:
        full = verify_commit(repo, s)
        if full:
            out.append(full)
    return out


@functools.lru_cache(maxsize=None)
def repo_slug(repo):
    """'owner/name' (lower case) of the upstream GitHub repo behind remote 'up', or None."""
    url = git(repo, 'remote', 'get-url', 'up').stdout.strip()
    m = re.search(r'github\.com[/:]([^/]+)/([^/]+?)(?:\.git)?/?$', url)
    return f'{m.group(1)}/{m.group(2)}'.lower() if m else None


@functools.lru_cache(maxsize=None)
def window_log(repo, lo, hi):
    """((sha, subject, full message), ...) of the commits in lo..hi, oldest first."""
    out = git(repo, 'log', '--reverse', '--format=%H%x1f%s%x1f%B%x1e', f'{lo}..{hi}').stdout
    rows = []
    for rec in out.split('\x1e'):
        parts = rec.strip('\n').split('\x1f')
        if len(parts) == 3 and parts[0]:
            rows.append((parts[0].strip(), parts[1], parts[2]))
    return tuple(rows)


def recover_fix_commits(repo, e, lo, hi):
    """Fix commits recovered from the line's release window lo..hi by explicit references only:
      a  subject names a PR of this repo referenced by the advisory: '(#N)', '(backport #N)',
         'Merge pull request #N'
      b  message names the advisory id or one of its aliases (GO-/GHSA-/CVE-)
      c  only if a and b find nothing: GitHub private-security-fork merges
         ('Merge pull request from GHSA-...' not naming a different GHSA of the advisory,
         'Merge commit from fork')
    Never the whole window. Returns (shas, rule)."""
    if not lo or not hi:
        return [], None
    log = window_log(repo, lo, hi)
    slug = repo_slug(repo)
    prs = set()
    for r in e.get('references', []):
        m = re.search(r'github\.com/([^/]+)/([^/]+)/pull/(\d+)', r.get('url', ''))
        if m and slug and f'{m.group(1)}/{m.group(2)}'.lower() == slug:
            prs.add(m.group(3))
    pr_rx = re.compile(r'(?:\(|\bbackport |\bpull request )#(%s)\b' % '|'.join(sorted(prs)), re.I) if prs else None
    ids = sorted({e['id']} | set(e.get('aliases') or []))
    id_rx = re.compile(r'(?<![A-Za-z0-9])(?:%s)(?![A-Za-z0-9])' % '|'.join(map(re.escape, ids)), re.I)
    a = [s for s, subj, _ in log if pr_rx and pr_rx.search(subj)]
    b = [s for s, _, msg in log if id_rx.search(msg)]
    if a or b:
        return list(dict.fromkeys(a + b)), '+'.join(k for k, v in (('a', a), ('b', b)) if v)
    own = {i.upper() for i in ids if i.upper().startswith('GHSA-')}
    c = []
    for s, subj, _ in log:
        m = re.match(r'Merge pull request from (GHSA(?:-[0-9a-z]{4}){3})\b', subj.strip(), re.I)
        if (m and (not own or m.group(1).upper() in own)) or subj.strip() == 'Merge commit from fork':
            c.append(s)
    return (c, 'c') if c else ([], None)


def changed_go_files(repo, a, b, dirs=None):
    args = ['diff', '--name-only', a, b, '--']
    args += [d for d in (dirs or [])] if dirs and dirs != ['.'] else []
    files = git(repo, *args).stdout.split()
    return [f for f in files if f.endswith('.go') and not f.endswith('_test.go')
            and '/testutil/' not in f and not f.startswith('tests/')]


def diff_lines(repo, a, b, files):
    rem, add = {}, {}
    p = git(repo, 'diff', '--unified=0', '--no-color', a, b, '--', *files, timeout=900)
    old_f = new_f = None
    in_header = False
    for line in p.stdout.splitlines():
        if line.startswith('diff --git '):
            in_header, old_f, new_f = True, None, None
            continue
        if in_header:
            if line.startswith('--- '):
                old_f = line[6:] if line.startswith('--- a/') else None
            elif line.startswith('+++ '):
                new_f = line[6:] if line.startswith('+++ b/') else None
            elif line.startswith('@@'):
                in_header = False
            continue
        if line.startswith('@@'):
            continue
        if line.startswith('+') and new_f:
            add.setdefault(new_f, []).append(line[1:].strip())
        elif line.startswith('-') and old_f:
            rem.setdefault(old_f, []).append(line[1:].strip())
    return rem, add


@functools.lru_cache(maxsize=None)
def file_lines(repo, rev, path):
    p = git(repo, 'show', f'{rev}:{path}', timeout=900)
    if p.returncode != 0:
        return None
    return frozenset(line.strip() for line in p.stdout.splitlines())


def norm(line):
    """Drop comments and all whitespace so reformatting does not matter."""
    line = re.sub(r'//.*$', '', line)
    return re.sub(r'\s+', '', line)


@functools.lru_cache(maxsize=None)
def tree_files(repo, rev):
    return tuple(git(repo, 'ls-tree', '-r', '--name-only', rev, timeout=900).stdout.splitlines())


@functools.lru_cache(maxsize=None)
def norm_text(repo, rev, path):
    """Normalized content of `path` at `rev`; falls back to a unique same-basename file."""
    p = git(repo, 'show', f'{rev}:{path}', timeout=900)
    used = path
    if p.returncode != 0:
        base = '/' + os.path.basename(path)
        cands = [f for f in tree_files(repo, rev) if f.endswith(base) and not f.endswith('_test.go')]
        if len(cands) != 1:
            return None, None
        used = cands[0]
        p = git(repo, 'show', f'{rev}:{used}', timeout=900)
        if p.returncode != 0:
            return None, None
    return ''.join(norm(x) for x in p.stdout.splitlines()), used


def build_signature(repo, before, after, paths):
    files = changed_go_files(repo, before, after, paths)
    if not files or len(files) > 40:
        return None
    rem, add = diff_lines(repo, before, after, files)
    sig = {}
    for f in files:
        pre = norm_text(repo, before, f)[0] or ''
        post = norm_text(repo, after, f)[0] or ''
        a = {norm(x) for x in add.get(f, [])}
        r = {norm(x) for x in rem.get(f, [])}
        a = {x for x in a if len(x) >= 8 and not TRIVIAL.match(x) and x not in pre}
        r = {x for x in r if len(x) >= 8 and not TRIVIAL.match(x) and x not in post}
        if a or r:
            sig[f] = {'add': sorted(a), 'rem': sorted(r)}
    return sig or None


def score_file(repo, rev, f, s):
    text, used = norm_text(repo, rev, f)
    if text is None:
        return {'file': f, 'missing': True, 'verdict': 'UNKNOWN'}
    A = sum(1 for x in s['add'] if x in text) / len(s['add']) if s['add'] else None
    R = sum(1 for x in s['rem'] if x in text) / len(s['rem']) if s['rem'] else None
    sc = {'file': f, 'used': used, 'A': A, 'R': R, 'n_add': len(s['add']), 'n_rem': len(s['rem'])}
    sc['verdict'] = judge(sc)
    return sc


def score(repo, rev, sig, files=None):
    per = [score_file(repo, rev, f, s) for f, s in sig.items() if files is None or f in files]
    vs = {p['verdict'] for p in per}
    if vs == {'PATCHED'}:
        v = 'PATCHED'
    elif vs == {'UNPATCHED'}:
        v = 'UNPATCHED'
    elif 'PATCHED' in vs and 'UNPATCHED' in vs:
        v = 'PARTIAL'
    elif 'PATCHED' in vs and vs <= {'PATCHED', 'UNKNOWN'}:
        v = 'PATCHED?'
    elif 'UNPATCHED' in vs and vs <= {'UNPATCHED', 'UNKNOWN'}:
        v = 'UNPATCHED?'
    else:
        v = 'UNKNOWN'
    return {'verdict': v, 'files': per}


def judge(sc):
    A, R = sc.get('A'), sc.get('R')
    if A is None and R is None:
        return 'UNKNOWN'
    if (A is None or A >= 0.7) and (R is None or R <= 0.3):
        return 'PATCHED'
    if (A is None or A <= 0.3) and (R is not None and R >= 0.6):
        return 'UNPATCHED'
    if A is not None and A <= 0.1 and R is None:
        return 'UNPATCHED'
    return 'UNKNOWN'


# ------------------------------------------------- per-hunk two-sided evidence
# hunk_votes: every change group of the signature's diff becomes a unit with a pre-image
# (context + removed lines + context) and a post-image (context + added lines + context),
# normalised like norm_text. For an add-only hunk the pre-image is the two context windows
# joined, which are adjacent only in unpatched code (and symmetrically for a remove-only hunk).
# A unit votes PATCHED if only its post-image occurs in the target, UNPATCHED if only its
# pre-image does, and abstains otherwise. Units are calibrated like files: a unit is kept only
# if it votes UNPATCHED at the lower and PATCHED at the upper reference, with the smallest
# context (1..HUNK_CTX normalised lines per side) for which it does. The non-abstaining units
# must agree (one dissenting unit vetoes), and at least one source (the fix window, or one fix
# commit) must have HUNK_QUORUM of its units voting: when most units abstain the code around
# the fix has moved on and a lone vote says little (the hunk analogue of A >= 0.7).
HUNK_CTX = 4
HUNK_QUORUM = 0.5  # a source decides only if at least this fraction of its units vote
HUNK_POOL = True   # fix-commit signatures: units of every fix commit vote (one source each),
#                    so a target is judged by the backport of its own line when one exists
_HUNK_HDR = re.compile(r'^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@')


@functools.lru_cache(maxsize=None)
def norm_lines(repo, rev, path):
    """((raw line index, normalised line), ...) of the lines of path at rev that survive norm()."""
    p = git(repo, 'show', f'{rev}:{path}', timeout=900)
    if p.returncode != 0:
        return None
    return tuple((i, n) for i, n in enumerate(norm(x) for x in p.stdout.split('\n')) if n)


def diff_hunks(repo, a, b, files):
    """Change groups of `git diff -U0 a b`: (old path, new path, o0, o1, n0, n1), 0-based half-open."""
    p = git(repo, 'diff', '--unified=0', '--no-color', a, b, '--', *files, timeout=900)
    out, old_f, new_f, in_header = [], None, None, False
    for line in p.stdout.split('\n'):
        if line.startswith('diff --git '):
            in_header, old_f, new_f = True, None, None
            continue
        if in_header and line.startswith('--- '):
            old_f = line[6:] if line.startswith('--- a/') else None
        elif in_header and line.startswith('+++ '):
            new_f = line[6:] if line.startswith('+++ b/') else None
        elif line.startswith('@@'):
            in_header = False
            m = _HUNK_HDR.match(line)
            if m and old_f and new_f:  # added/deleted files have no context
                os_, oc = int(m.group(1)), int(m.group(2) if m.group(2) is not None else 1)
                ns, nc = int(m.group(3)), int(m.group(4) if m.group(4) is not None else 1)
                o0 = os_ - 1 if oc else os_
                n0 = ns - 1 if nc else ns
                out.append((old_f, new_f, o0, o0 + oc, n0, n0 + nc))
    return out


def build_hunks(repo, before, after, paths):
    """Candidate units of before..after on the signature's files, with images for every context size."""
    import bisect
    files = changed_go_files(repo, before, after, paths)
    if not files or len(files) > 40:
        return []
    out = []
    for old_f, new_f, o0, o1, n0, n1 in diff_hunks(repo, before, after, files):
        pn, qn = norm_lines(repo, before, old_f), norm_lines(repo, after, new_f)
        if not pn or not qn:
            continue
        pidx, qidx = [i for i, _ in pn], [i for i, _ in qn]
        p0, p1 = bisect.bisect_left(pidx, o0), bisect.bisect_left(pidx, o1)
        q0, q1 = bisect.bisect_left(qidx, n0), bisect.bisect_left(qidx, n1)
        rem, add = [x for _, x in pn[p0:p1]], [x for _, x in qn[q0:q1]]
        if rem == add or not any(len(x) >= 8 and not TRIVIAL.match(x) for x in rem + add):
            continue  # comment/format-only change, or nothing but braces and returns
        images, last = [], None
        for k in range(1, HUNK_CTX + 1):
            pre_ctx = pn[max(0, p0 - k):p0] + pn[p1:p1 + k]
            post_ctx = qn[max(0, q0 - k):q0] + qn[q1:q1 + k]
            if not pre_ctx or not post_ctx:
                break
            pre = ''.join(x for _, x in pn[max(0, p0 - k):p1 + k])
            post = ''.join(x for _, x in qn[max(0, q0 - k):q1 + k])
            if (pre, post) == last:
                break  # the file has no more context on either side
            images.append((k, pre, post))
            last = (pre, post)
        if images:
            out.append({'file': new_f, 'images': images})
    return out


def two_sided(text, pre, post):
    if text is None:
        return None
    pre_in, post_in = pre in text, post in text
    if post_in and not pre_in:
        return 'PATCHED'
    if pre_in and not post_in:
        return 'UNPATCHED'
    return None


def calibrate_hunks(repo, hunks, lo, hi, src):
    """Units that vote UNPATCHED at lo and PATCHED at hi, each with its smallest such context."""
    out = []
    for h in hunks:
        tlo, thi = norm_text(repo, lo, h['file'])[0], norm_text(repo, hi, h['file'])[0]
        for k, pre, post in h['images']:
            if two_sided(tlo, pre, post) == 'UNPATCHED' and two_sided(thi, pre, post) == 'PATCHED':
                out.append({'file': h['file'], 'k': k, 'pre': pre, 'post': post, 'src': src})
                break
    return out


def hunk_verdict(repo, rev, units):
    """Unanimous vote of the non-abstaining units, CONFLICT (veto) if they disagree, and FEW if
    no source (fix window or fix commit) has at least HUNK_QUORUM of its units voting."""
    votes = {'PATCHED': 0, 'UNPATCHED': 0, 'abstain': 0}
    per_src = {}
    for u in units:
        v = two_sided(norm_text(repo, rev, u['file'])[0], u['pre'], u['post']) or 'abstain'
        votes[v] += 1
        per_src.setdefault(u['src'], []).append(v != 'abstain')
    if votes['PATCHED'] and votes['UNPATCHED']:
        return 'CONFLICT', votes
    if not (votes['PATCHED'] or votes['UNPATCHED']):
        return None, votes
    if not any(any(vs) and sum(vs) >= HUNK_QUORUM * len(vs) for vs in per_src.values()):
        return 'FEW', votes
    return ('PATCHED' if votes['PATCHED'] else 'UNPATCHED'), votes


def source_units(repo, before, after, paths, pairs):
    """Calibrated units of one source on the first of `pairs` where any unit calibrates."""
    prefetch(repo, 'up', [(before, paths), (after, paths)])
    hunks = build_hunks(repo, before, after, paths)
    for lo, hi in pairs:
        files = sorted({h['file'] for h in hunks})
        prefetch(repo, 'up', [(lo, files), (hi, files)])
        units = calibrate_hunks(repo, hunks, lo, hi, after)
        if units:
            return units
    return []


# ------------------------------------------------------------------ main loop
def load_entries():
    out = []
    for f in glob.glob(os.path.join(RAW, 'vulndb', '*.json')) + \
            glob.glob(os.path.join(RAW, 'supplementary', '*.json')):
        e = load(f)
        if not e.get('withdrawn'):
            out.append(e)
    return out


def line_fix(entry, path, base):
    """The fixed version applicable to `base`'s release line (or nearest newer line)."""
    fx = []
    for a in entry['affected']:
        if a['package']['name'] == path:
            fx += fixed_versions(a)
    if not fx or not base:
        return None
    bp = parse(base)
    # own_line: the fix of base's own release line whether base precedes or follows it, so a
    # patched release is checked against the same reference as a vulnerable one (the old rule
    # took only newer fixes, which depends on the answer and sent patched releases elsewhere)
    same = [f for f in fx if parse(f)[:2] == bp[:2] and (flag('own_line') or compare(f, base) > 0)]
    newer = sorted([f for f in fx if compare(f, base) > 0], key=functools.cmp_to_key(compare))
    return (sorted(same, key=functools.cmp_to_key(compare)) or newer or [None])[0]


def entry_affects(entry, path, version):
    res = [affected(version, a) for a in entry['affected'] if a['package']['name'] == path]
    return any(r for r in res if r)


def read_blobs(repo, rev, paths):
    """{path: text} for files at rev, read through one `git cat-file --batch` process."""
    import subprocess
    if not paths:
        return {}
    out = git(repo, 'ls-tree', rev, '--', *paths).stdout.splitlines()
    oid_of = {}
    for line in out:
        meta, _, p = line.partition('\t')
        parts = meta.split()
        if len(parts) == 3 and parts[1] == 'blob':
            oid_of[p] = parts[2]
    if not oid_of:
        return {}
    nl = chr(10)
    proc = subprocess.run(['git', '-C', repo, 'cat-file', '--batch'], input=(nl.join(oid_of.values()) + nl).encode(),
                          capture_output=True, timeout=900)
    data, res, i = proc.stdout, {}, 0
    by_oid = {o: p for p, o in oid_of.items()}
    while i < len(data):
        j = data.index(b'\n', i)
        header = data[i:j].decode().split()
        if len(header) < 3 or header[1] == 'missing':
            i = j + 1
            continue
        size = int(header[2])
        res[by_oid.get(header[0], header[0])] = data[j + 1:j + 1 + size].decode('utf-8', 'replace')
        i = j + 1 + size + 1
    return res


def vulnerable_symbols_present(repo, e, path, c):
    """False only if vulndb lists symbols, their package dirs exist in the fork, and none is defined."""
    pre = module_prefix(path)
    checks = []
    for a in e.get('affected', []):
        if a['package']['name'] != path:
            continue
        for imp in a.get('ecosystem_specific', {}).get('imports', []):
            p = imp['path']
            d = p[len(pre):] if p.startswith(pre) else ('' if p == path else None)
            if d is not None and imp.get('symbols'):
                checks.append((d, imp['symbols']))
    if not checks:
        return True  # no symbol information: never override
    found_dir = False
    for d, syms in checks:
        pref = d + '/' if d else ''
        gofiles = [f for f in tree_files(repo, c['sha']) if f.startswith(pref) and f.endswith('.go')
                   and not f.endswith('_test.go') and '/' not in f[len(pref):]]
        if not gofiles:
            continue
        found_dir = True
        prefetch(repo, c.get('remote'), [(c['sha'], gofiles)])
        text = ''.join(read_blobs(repo, c['sha'], gofiles).values())
        for s in syms:
            if '.' in s:
                t, m = s.split('.', 1)
                rx = r'func\s*\(\s*\w*\s*\*?\s*' + re.escape(t) + r'(\[[^\]]*\])?\s*\)\s*' + re.escape(m) + r'\s*[\[(]'
            else:
                rx = r'func\s+' + re.escape(s) + r'\s*[\[(]'
            if re.search(rx, text):
                return True
    return not found_dir


def changed_line_set(repo, c, files):
    """Normalised changed lines (+added / -removed, len >= 8) of commit c on `files`; a line
    both removed and added after normalisation was only reformatted and does not count."""
    rem, add = diff_lines(repo, c + '^', c, files)
    out = set()
    for d, sign in ((add, '+'), (rem, '-')):
        for lines in d.values():
            out |= {sign + norm(x) for x in lines if len(norm(x)) >= 8}
    return {x for x in out if ('-' if x[0] == '+' else '+') + x[1:] not in out}


def line_commits(repo, prev_tag, fixtag, fcs):
    """The fix as it landed on the release line: the non-merge commits in prev_tag..fixtag that
    are an advisory fix commit or a backport of one (change >= 50% of the normalised changed
    lines of a fix commit). Uses only the fix commits and the P..F window, oldest first."""
    cands = [(c, fs) for c, fs in ((c, changed_go_files(repo, c + '^', c)) for c in fcs) if fs]
    if not cands:
        return []
    allfiles = sorted({f for _, fs in cands for f in fs})
    win = git(repo, 'log', '--reverse', '--no-merges', '--format=%H', f'{prev_tag}..{fixtag}', '--',
              *allfiles).stdout.split()[:40]
    if not win:
        return []
    wfiles = {w: changed_go_files(repo, w + '^', w) for w in win if w not in fcs}
    prefetch(repo, 'up', [(x + '^', fs) for x, fs in cands] + [(x, fs) for x, fs in cands] +
             [(w + '^', fs) for w, fs in wfiles.items()] + [(w, fs) for w, fs in wfiles.items()])
    fix_lines = [changed_line_set(repo, c, fs) for c, fs in cands]
    out = []
    for w in win:
        if w in fcs:
            out.append(w)
            continue
        wl = changed_line_set(repo, w, wfiles[w]) if wfiles[w] else set()
        if wl and any(fl and len(fl & wl) >= 0.5 * len(fl) for fl in fix_lines):
            out.append(w)
    return out


def build_line_signature(repo, prev_tag, fixtag, commits, paths):
    """Signature of the line's fix commits only: their changed lines on `paths`, combined per
    file into the net change of the line (added: absent at prev_tag, present at fixtag;
    removed: present at prev_tag, absent at fixtag), so unrelated window changes are left out."""
    rem, add = {}, {}
    for w in commits:
        files = changed_go_files(repo, w + '^', w, paths)
        if not files:
            continue
        r, a = diff_lines(repo, w + '^', w, files)
        for f, xs in r.items():
            rem.setdefault(f, []).extend(xs)
        for f, xs in a.items():
            add.setdefault(f, []).extend(xs)
    files = sorted(set(rem) | set(add))
    if not files or len(files) > 40:
        return None
    sig = {}
    for f in files:
        pre = norm_text(repo, prev_tag, f)[0] or ''
        post = norm_text(repo, fixtag, f)[0] or ''
        a = {norm(x) for x in add.get(f, [])}
        r = {norm(x) for x in rem.get(f, [])}
        a = {x for x in a if len(x) >= 8 and not TRIVIAL.match(x) and x not in pre and x in post}
        r = {x for x in r if len(x) >= 8 and not TRIVIAL.match(x) and x not in post and x in pre}
        if a or r:
            sig[f] = {'add': sorted(a), 'rem': sorted(r)}
    return sig or None


def calibration_pairs(kind, before, after, prev_tag, fixtag):
    pairs = [(prev_tag, fixtag)] if prev_tag and fixtag else []
    if kind == 'fix-commit':  # fix landed on another branch: fall back to the commit itself
        pairs.append((before, after))
    return pairs


def build_calibrated_signature(repo, prev_tag, fixtag, files, dirs, fcs, recovered=False):
    """Signature restricted to the files the fix touches; kept only if it separates the
    upstream pre/post-fix versions (release line when known, else the fix commit).
    hunk_votes: calib['hunks'] holds the calibrated per-hunk units of the same source (with
    HUNK_POOL, of every fix commit when the source is one), also when no line signature does.
    Commits recovered from the window (recover_fix) can be only part of the fix, so the
    advisory's own package dirs keep precedence over them (recover_after_dirs).
    fix_only_sig: when fix commits exist, the line source holds the fix only (the fix/backport
    commits of prev_tag..fixtag, signature and hunk units alike), never the whole-window diff;
    the advisory's fix commits stay as fallback sources when the line source does not calibrate."""
    cands = []
    lcs = []
    if flag('fix_only_sig') and prev_tag and fixtag and files and fcs:
        lcs = line_commits(repo, prev_tag, fixtag, fcs)
    if prev_tag and fixtag:
        pkg = dirs and dirs != ['.']
        if pkg and (not files or (recovered and flag('recover_after_dirs'))):
            cands.append(('window-dirs', prev_tag, fixtag, dirs))
        if lcs:
            cands.append(('line-commits', prev_tag, fixtag, files))
        elif files and not flag('fix_only_sig'):
            cands.append(('window-files', prev_tag, fixtag, files))
    if files:
        cands += [('fix-commit', c + '^', c, files) for c in fcs] if flag('fixcommit_sig') else []
    hv = flag('hunk_votes') and flag('calibrate')

    def all_units(kind, units):
        if kind != 'fix-commit' or not HUNK_POOL:
            return units
        return [u for k, b, a, p in cands if k == 'fix-commit'
                for u in source_units(repo, b, a, p, calibration_pairs(k, b, a, prev_tag, fixtag))]
    spare = None  # units of the first candidate whose units calibrate (no line signature does)
    for kind, before, after, paths in cands:
        prefetch(repo, 'up', [(before, paths), (after, paths)])
        if kind == 'line-commits':
            prefetch(repo, 'up', [(w + '^', paths) for w in lcs] + [(w, paths) for w in lcs])
            sig = build_line_signature(repo, before, after, lcs, paths)
            hunks = [h for w in lcs for h in build_hunks(repo, w + '^', w, paths)] if hv else []
        else:
            sig = build_signature(repo, before, after, paths)
            hunks = build_hunks(repo, before, after, paths) if hv else []
        if not sig and not hunks:
            continue
        pairs = calibration_pairs(kind, before, after, prev_tag, fixtag)
        if not flag('calibrate'):  # ablation: accept the first non-empty signature as is
            return sig, {'source': kind + '-uncalibrated', 'files': len(sig), 'calibrated_files': 0}
        for lo, hi in pairs:
            hfiles = sorted({h['file'] for h in hunks} - set(sig or {}))
            prefetch(repo, 'up', [(lo, list(sig or {}) + hfiles), (hi, list(sig or {}) + hfiles)])
            good = [f for f in (sig or {}) if score_file(repo, lo, f, sig[f])['verdict'] == 'UNPATCHED'
                    and score_file(repo, hi, f, sig[f])['verdict'] == 'PATCHED']
            units = calibrate_hunks(repo, hunks, lo, hi, after)
            src = kind if (lo, hi) == (prev_tag, fixtag) else kind + '-self-calibrated'
            if good:
                calib = {'source': src, 'files': len(sig), 'calibrated_files': len(good)}
                if kind == 'line-commits':
                    calib['line_commits'] = [w[:12] for w in lcs]
                if hv:
                    calib['hunks'] = all_units(kind, units)
                return {f: sig[f] for f in good}, calib
            if units and spare is None:
                spare = (kind, {'source': src + '-hunks', 'files': len(sig or {}), 'calibrated_files': 0},
                         units)
    if spare:
        return None, dict(spare[1], hunks=all_units(spare[0], spare[2]))
    return None, None


def fix_scope(repo, e, path, fcs):
    """Vulnerable package dirs (from vulndb) and non-test Go files touched by fix commits."""
    dirs = vuln_dirs(e, {path})
    files = set()
    for c in fcs:
        files.update(changed_go_files(repo, f'{c}^', c, dirs if dirs and dirs != ['.'] else None))
    return dirs, sorted(files)


def vuln_lines_present(sc):
    """symgate_r: the fix's removed (vulnerable) lines are present in some signature file, so a
    missing symbol name (renamed/moved function) cannot mean that the vulnerable code is absent."""
    return bool(flag('symgate_r') and sc and any(f.get('R') is not None and f['R'] >= 0.6
                                                 for f in sc.get('files', [])))


def _analyse_pair(repo, e, path, c, sig_cache):
    rec = {}
    base = c['ancestry_base']
    fixv = line_fix(e, path, base)
    rec['line_fix'] = fixv
    rec['eol_line'] = bool(base and fixv and parse('v' + fixv.lstrip('v'))[:2] != parse(base)[:2])
    fixtag = None
    if fixv:
        t = 'v' + fixv.lstrip('v')
        if git(repo, 'rev-parse', '-q', '--verify', f'refs/tags/{t}').returncode == 0:
            fixtag = t
    if flag('ancestry') and fixtag and is_ancestor(repo, fixtag, c['sha']):
        return dict(rec, verdict='PATCHED', method='ancestry-tag', evidence=fixtag)
    fcs = fix_commits(repo, e)
    if not fcs and fixtag and flag('recover_fix'):
        # recover_fix: no fix commit in the advisory -> take the commits of the line's own
        # release window that explicitly reference it (PR number, advisory id/alias, GHSA fork)
        fcs, rule = recover_fix_commits(repo, e, prev_tag(repo, fixtag), fixtag)
        if fcs:
            rec['recovered_fix'] = {'rule': rule, 'commits': fcs[:20]}
    dirs, files = fix_scope(repo, e, path, fcs)
    scope = files or ([d for d in dirs if d != '.'] if dirs else [])
    rec['scope'] = scope[:20]
    backports = []
    if fixtag:
        pt = prev_tag(repo, fixtag)
        rec['prev_tag'] = pt
        if pt and scope:
            backports = git(repo, 'log', '--format=%H', f'{pt}..{fixtag}', '--', *scope).stdout.split()[:20]
    anc_fix = [s for s in fcs if is_ancestor(repo, s, c['sha'])] if flag('ancestry') else []
    if anc_fix:
        return dict(rec, verdict='PATCHED', method='ancestry-commit', evidence=anc_fix[0])
    anc_bp = [s for s in backports if is_ancestor(repo, s, c['sha'])] if flag('ancestry') else []
    # content signature from the upstream fix window, calibrated before use
    key = (e['id'], path, fixtag)
    if key not in sig_cache:
        sig_cache[key] = build_calibrated_signature(repo, rec.get('prev_tag'), fixtag, files, dirs, fcs,
                                                    recovered='recovered_fix' in rec)
    sig, calib = sig_cache[key]
    units = ((calib or {}).get('hunks') or []) if flag('hunk_votes') else []
    rec['signature_calibration'] = {k: v for k, v in calib.items() if k != 'hunks'} if calib else calib
    av, lean = None, None  # decisive A/R verdict; direction of any A/R verdict
    if sig:
        prefetch(repo, c.get('remote'), [(c['sha'], list(sig))])
        sc = score(repo, c['sha'], sig)
        rec['content_score'] = sc
        n_lines = sum(len(s['add']) + len(s['rem']) for s in sig.values())
        if sc['verdict'] == 'UNPATCHED' and flag('symbols') and not vuln_lines_present(sc)                 and not vulnerable_symbols_present(repo, e, path, c):
            return dict(rec, verdict='NOT_AFFECTED', method='vulnerable-symbols-absent')
        lean = {'PATCHED': 'PATCHED', 'PATCHED?': 'PATCHED', 'UNPATCHED': 'UNPATCHED',
                'UNPATCHED?': 'UNPATCHED', 'PARTIAL': 'UNPATCHED'}.get(sc['verdict'])
        if sc['verdict'] in ('PATCHED', 'UNPATCHED') and n_lines >= 3:
            av = sc['verdict']
        else:
            rec['content_verdict'] = sc['verdict'] if n_lines >= 3 else 'WEAK'
    if units:  # per-hunk two-sided votes decide when unanimous and not contradicted by A/R
        prefetch(repo, c.get('remote'), [(c['sha'], sorted({h['file'] for h in units}))])
        hv, rec['hunk_votes'] = hunk_verdict(repo, c['sha'], units)
        rec['hunk_verdict'] = hv
        if hv in ('PATCHED', 'UNPATCHED') and lean and lean != hv:
            rec['content_verdict'], av = 'CONFLICT', None
        elif hv in ('PATCHED', 'UNPATCHED'):
            if hv == 'UNPATCHED' and flag('symbols') and not vuln_lines_present(rec.get('content_score'))                     and not vulnerable_symbols_present(repo, e, path, c):
                return dict(rec, verdict='NOT_AFFECTED', method='vulnerable-symbols-absent')
            return dict(rec, verdict=hv, method='content' if av == hv else 'content-hunks')
    if av:
        return dict(rec, verdict=av, method='content')
    # cherry-pick: same patch-id on the fix files
    if scope and (fcs or backports):
        prefetch(repo, 'up', [(x, scope) for x in fcs + backports] + [(x + '^', scope) for x in fcs + backports])
        pid_fix = set(patch_ids(repo, fcs + backports, scope))
        if pid_fix:
            fork_only = git(repo, 'rev-list', '--max-count=15', c['sha'], '--not', '--remotes=up',
                            '--tags', '--', *scope).stdout.split()
            prefetch(repo, c.get('remote'), [(x, scope) for x in fork_only] + [(x + '^', scope) for x in fork_only])
            hit = pid_fix & set(patch_ids(repo, fork_only, scope))
            if hit:
                return dict(rec, verdict='PATCHED', method='cherry-pick', evidence=sorted(hit)[0])
    if flag('ancestry') and base and not entry_affects(e, path, base):
        return dict(rec, verdict='NOT_AFFECTED', method='ancestry-base-version', evidence=base)
    if anc_bp:
        return dict(rec, verdict='LIKELY_PATCHED', method='backport-window-commit-ancestor',
                    evidence=anc_bp[0])
    cv = rec.get('content_verdict')
    if cv in ('PATCHED?', 'PARTIAL', 'UNPATCHED?'):
        return dict(rec, verdict={'PATCHED?': 'LIKELY_PATCHED', 'UNPATCHED?': 'LIKELY_UNPATCHED',
                                  'PARTIAL': 'PARTIAL'}[cv], method='content-partial')
    if flag('symbols') and not vulnerable_symbols_present(repo, e, path, c):
        return dict(rec, verdict='NOT_AFFECTED', method='vulnerable-symbols-absent')
    return dict(rec, verdict='UNKNOWN', method='content conflict' if cv == 'CONFLICT' else 'no conclusive evidence')



HISTORY_SAFE = ('ancestry-tag', 'ancestry-commit', 'backport-window-commit-ancestor')


def content_only(repo, e, path, c, sig_cache):
    """The oracle with history evidence off, exactly as in content-only evaluation."""
    prev = flag('ancestry')
    _CFG.ancestry = False
    try:
        return _analyse_pair(repo, e, path, c, sig_cache)
    finally:
        _CFG.ancestry = prev


def analyse_pair(repo, e, path, c, sig_cache):
    """dropfix: history may say PATCHED for a fork that merged the fixed release and then lost the
    fix. When history concludes SAFE, compare the content verdict on the fork with the one on its
    ancestry base: the fork reads vulnerable while its base reads PATCHED -> the fork dropped the
    fix. If the base itself does not read PATCHED (upstream code drifted after the fix), content
    is not trusted and history stands. Content-only mode never reaches this step."""
    r = _analyse_pair(repo, e, path, c, sig_cache)
    if not (flag('ancestry') and flag('dropfix') and r.get('method') in HISTORY_SAFE):
        return r
    base = c.get('ancestry_base')
    if not base:
        return r
    fv = content_only(repo, e, path, c, sig_cache)
    # dropfix_strict (S2a): only a decisive UNPATCHED on the fork may override history; weak verdicts
    # (PARTIAL, LIKELY_UNPATCHED) also arise when a fork merely moved the fixed code to another file
    weak = () if flag('dropfix_strict') else ('PARTIAL', 'LIKELY_UNPATCHED')
    if fv['verdict'] not in ('UNPATCHED',) + weak:
        return r
    bsha = git(repo, 'rev-parse', '-q', '--verify', f'refs/tags/{base}^{{commit}}').stdout.strip()
    if not bsha:
        return r
    bv = content_only(repo, e, path, {'sha': bsha, 'ancestry_base': base, 'remote': 'up'}, sig_cache)
    if bv['verdict'] != 'PATCHED':
        return dict(r, dropfix_check={'fork': fv['verdict'], 'base': bv['verdict']})
    return dict(r, verdict=fv['verdict'], method='dropped-fix',
                evidence={'history': r.get('method'), 'history_evidence': r.get('evidence'), 'base': base,
                          'fork_content': fv.get('method'), 'base_content': bv.get('method')})

def analyse_repo(slug, deps, entries, log):
    repo = os.path.join(NET, slug + '.git')
    results = []
    commits = {}
    for (path, fpath, fver) in sorted({(d['path'], d['eff_path'], d['eff_version']) for d in deps}):
        sha, how = resolve_fork_commit(repo, fpath, fver)
        base = ancestry_base(repo, sha) if sha else None
        commits[(path, fpath, fver)] = {'sha': sha, 'resolved_by': how, 'ancestry_base': base,
                                        'remote': remote_name(fork_url(fpath)) if fork_url(fpath) else None}
        log(f'  {slug}: {fpath}@{fver} -> {sha and sha[:12]} ({how}) base={base}')
    sig_cache = {}
    def one_fork(item):
        (path, fpath, fver), c = item
        out = []
        for e in entries:
            if not any(a['package']['name'] == path and fixed_versions(a) for a in e['affected']):
                continue
            rec = {'path': path, 'fork_path': fpath, 'fork_version': fver, 'id': e['id'],
                   'sha': c['sha'], 'ancestry_base': c['ancestry_base'],
                   'resolved_by': c['resolved_by']}
            if not c['sha']:
                rec.update(verdict='UNKNOWN', method='fork commit unresolved')
            else:
                try:
                    rec.update(analyse_pair(repo, e, path, c, sig_cache))
                except Exception as ex:  # keep going; record the failure
                    rec.update(verdict='UNKNOWN', method=f'error: {ex!r}'[:200])
            out.append(rec)
            log(f"    {e['id']:14s} {fpath}@{fver}: {rec['verdict']} ({rec['method']})")
        return out

    # forks of one upstream share the signature cache; analyse them concurrently
    with cf.ThreadPoolExecutor(6) as ex:
        for out in ex.map(one_fork, list(commits.items())):
            results += out
    return results, commits


_PID_CACHE = {}


def patch_ids(repo, shas, dirs):
    """patch-ids of `shas` restricted to `dirs`, computed with one `git log -p | git patch-id`."""
    scope = tuple(dirs) if dirs and dirs != ['.'] else ()
    todo = [s for s in dict.fromkeys(shas) if (repo, s, scope) not in _PID_CACHE]
    if todo:
        for s in todo:
            _PID_CACHE[(repo, s, scope)] = None
        args = ['log', '--no-walk=unsorted', '-p', '--no-color', '--format=commit %H', *todo, '--', *scope]
        d = run(['git', '-C', repo] + args, timeout=1800).stdout
        if d.strip():
            for line in run_input(['git', '-C', repo, 'patch-id', '--stable'], d).splitlines():
                parts = line.split()
                if len(parts) == 2:
                    _PID_CACHE[(repo, parts[1], scope)] = parts[0]
    return [p for p in (_PID_CACHE.get((repo, s, scope)) for s in shas) if p]


def run_input(cmd, data):
    import subprocess
    p = subprocess.run(cmd, input=data, capture_output=True, text=True, encoding='utf-8',
                       errors='replace', timeout=300)
    return p.stdout.strip()


def main():
    entries = load_entries()
    deps = []
    for view in ('current', 'latest', 'deployed'):
        for r in load(os.path.join(DERIVED, f'deps_{view}.json')):
            if not r.get('is_cosmos_sdk_app'):
                continue
            for d in r.get('deps', []):
                if d['kind'] in ('fork-tag', 'fork-pseudo') and repo_of(d['path']):
                    deps.append({'chain': r['chain'], 'view': view, 'path': d['path'],
                                 'eff_path': d['new_path'], 'eff_version': d['new_version'],
                                 'slug': repo_of(d['path'])})
    by_slug = {}
    for d in deps:
        by_slug.setdefault(d['slug'], []).append(d)
    only = sys.argv[1:]
    if only:
        by_slug = {k: v for k, v in by_slug.items() if k in only}
    suffix = ('_' + '_'.join(sorted(only))) if only else ''
    logs = []

    def work(slug):
        lines = []
        prog = open(os.path.join(DERIVED, f'progress_{slug}.log'), 'w', encoding='utf-8')

        def log(m):
            lines.append(m)
            prog.write(m + chr(10))
            prog.flush()
        res, commits = analyse_repo(slug, by_slug[slug], entries, log)
        prog.close()
        return slug, res, commits, lines

    allres, allcommits = [], {}
    with cf.ThreadPoolExecutor(len(by_slug)) as ex:
        for slug, res, commits, lines in ex.map(work, sorted(by_slug)):
            allres += res
            for k, v in commits.items():
                allcommits['|'.join(k)] = v
            logs += lines
            print(f'{slug}: {len(commits)} fork commits, {len(res)} pairs', flush=True)
    dump({'deps': deps, 'commits': allcommits, 'pairs': allres},
         os.path.join(DERIVED, f'fork_fix{suffix}.json'))
    with open(os.path.join(DERIVED, f'fork_fix{suffix}.log'), 'w', encoding='utf-8') as f:
        f.write('\n'.join(logs))
    import collections
    c = collections.Counter((r['verdict'], r['method']) for r in allres)
    for k, v in sorted(c.items()):
        print(f'  {v:5d} {k[0]:13s} {k[1]}')


if __name__ == '__main__':
    main()
