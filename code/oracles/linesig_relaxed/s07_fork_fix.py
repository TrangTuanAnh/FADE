"""Step 7: fork-aware fix presence for forked Cosmos core dependencies.

For every (fork commit, advisory) pair decide PATCHED / UNPATCHED / NOT_AFFECTED / UNKNOWN:
  1. ancestry-tag     the upstream release that fixed the fork's line is an ancestor
  2. ancestry-commit  a fix commit (FIX reference or line backport) is an ancestor
  3. cherry-pick      a fork-only commit has the same patch-id as a fix commit
  4. content          fix signature lines (calibrated on upstream) present/absent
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
_CFG = threading.local()  # ablation switches: symbols, calibrate, fixcommit_sig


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
    a_hi, r_hi = (0.5, 0.5) if flag('relaxed') else (0.7, 0.6)  # n6 tuning control
    if (A is None or A >= a_hi) and (R is None or R <= 0.3):
        return 'PATCHED'
    if (A is None or A <= 0.3) and (R is not None and R >= r_hi):
        return 'UNPATCHED'
    if A is not None and A <= 0.1 and R is None:
        return 'UNPATCHED'
    return 'UNKNOWN'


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
    same = [f for f in fx if parse(f)[:2] == bp[:2] and compare(f, base) > 0]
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


def build_calibrated_signature(repo, prev_tag, fixtag, files, dirs, fcs):
    """Signature restricted to the files the fix touches; kept only if it separates the
    upstream pre/post-fix versions (release line when known, else the fix commit)."""
    cands = []
    if prev_tag and fixtag:
        if files:
            cands.append(('window-files', prev_tag, fixtag, files))
        elif dirs and dirs != ['.']:
            cands.append(('window-dirs', prev_tag, fixtag, dirs))
    if files:
        cands += [('fix-commit', c + '^', c, files) for c in fcs] if flag('fixcommit_sig') else []
    for kind, before, after, paths in cands:
        prefetch(repo, 'up', [(before, paths), (after, paths)])
        sig = build_signature(repo, before, after, paths)
        if not sig:
            continue
        pairs = [(prev_tag, fixtag)] if prev_tag and fixtag else []
        if kind == 'fix-commit':  # fix landed on another branch: fall back to the commit itself
            pairs.append((before, after))
        if not flag('calibrate'):  # ablation: accept the first non-empty signature as is
            return sig, {'source': kind + '-uncalibrated', 'files': len(sig), 'calibrated_files': 0}
        for lo, hi in pairs:
            prefetch(repo, 'up', [(lo, list(sig)), (hi, list(sig))])
            good = [f for f in sig if score_file(repo, lo, f, sig[f])['verdict'] == 'UNPATCHED'
                    and score_file(repo, hi, f, sig[f])['verdict'] == 'PATCHED']
            if good:
                src = kind if (lo, hi) == (prev_tag, fixtag) else kind + '-self-calibrated'
                return {f: sig[f] for f in good}, {'source': src, 'files': len(sig), 'calibrated_files': len(good)}
    return None, None


def fix_scope(repo, e, path, fcs):
    """Vulnerable package dirs (from vulndb) and non-test Go files touched by fix commits."""
    dirs = vuln_dirs(e, {path})
    files = set()
    for c in fcs:
        files.update(changed_go_files(repo, f'{c}^', c, dirs if dirs and dirs != ['.'] else None))
    return dirs, sorted(files)


def analyse_pair(repo, e, path, c, sig_cache):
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
        sig_cache[key] = build_calibrated_signature(repo, rec.get('prev_tag'), fixtag, files, dirs, fcs)
    sig, calib = sig_cache[key]
    rec['signature_calibration'] = calib
    if sig:
        prefetch(repo, c.get('remote'), [(c['sha'], list(sig))])
        sc = score(repo, c['sha'], sig)
        rec['content_score'] = sc
        n_lines = sum(len(s['add']) + len(s['rem']) for s in sig.values())
        if sc['verdict'] == 'UNPATCHED' and flag('symbols') and not vulnerable_symbols_present(repo, e, path, c):
            return dict(rec, verdict='NOT_AFFECTED', method='vulnerable-symbols-absent')
        min_lines = 2 if flag('relaxed') else 3
        if sc['verdict'] in ('PATCHED', 'UNPATCHED') and n_lines >= min_lines:
            return dict(rec, verdict=sc['verdict'], method='content')
        rec['content_verdict'] = sc['verdict'] if n_lines >= min_lines else 'WEAK'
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
    return dict(rec, verdict='UNKNOWN', method='no conclusive evidence')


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
