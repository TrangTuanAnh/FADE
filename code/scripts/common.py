"""Shared helpers: paths, subprocess with timeout, Go-style semver."""
import json
import os
import re
import subprocess

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA = os.environ.get('PROP_DATA') or os.path.join(ROOT, 'data')  # worktrees point this at the main checkout
RAW = os.path.join(DATA, 'raw')
DERIVED = os.path.join(DATA, 'derived')
SCRATCH = os.environ.get('PROP_SCRATCH', os.path.join(os.path.expanduser('~'), '.cache', 'fade'))
CACHE = os.path.join(SCRATCH, 'cache')

GIT_ENV = dict(os.environ, GIT_TERMINAL_PROMPT='0', GIT_ASKPASS='echo',
               GCM_INTERACTIVE='never')


def run(cmd, cwd=None, timeout=180, check=False):
    p = subprocess.run(cmd, cwd=cwd, timeout=timeout, capture_output=True,
                       env=GIT_ENV, text=True, encoding='utf-8', errors='replace')
    if check and p.returncode != 0:
        raise RuntimeError(f'{cmd!r} failed: {p.stderr.strip()[:400]}')
    return p


def load(path):
    with open(path, encoding='utf-8') as f:
        return json.load(f)


def dump(obj, path):
    """Atomic JSON write (temp file + rename) so concurrent readers never see a partial file."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = f'{path}.tmp{os.getpid()}'
    with open(tmp, 'w', encoding='utf-8', newline='\n') as f:
        json.dump(obj, f, indent=1, ensure_ascii=False, sort_keys=False)
    os.replace(tmp, path)


# ---- Go module semver (golang.org/x/mod/semver semantics) ----
_SEMVER = re.compile(
    r'^v(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)'
    r'(?:-((?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*)'
    r'(?:\.(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*))*))?'
    r'(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$')
_PSEUDO = re.compile(r'(?:^|[.-])(\d{14})-([0-9a-f]{12})$')


def parse(v):
    """Return (major, minor, patch, prerelease_tuple|None) or None if invalid."""
    if not v:
        return None
    m = _SEMVER.match(v)
    if not m:
        return None
    pre = m.group(4)
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)),
            tuple(pre.split('.')) if pre else None)


def _cmp_ident(a, b):
    an, bn = a.isdigit(), b.isdigit()
    if an and bn:
        return (int(a) > int(b)) - (int(a) < int(b))
    if an:
        return -1
    if bn:
        return 1
    return (a > b) - (a < b)


def compare(a, b):
    """Go semver compare; invalid versions sort below valid ones."""
    pa, pb = parse(a), parse(b)
    if pa is None or pb is None:
        return (pa is not None) - (pb is not None)
    for x, y in zip(pa[:3], pb[:3]):
        if x != y:
            return (x > y) - (x < y)
    ra, rb = pa[3], pb[3]
    if ra is None and rb is None:
        return 0
    if ra is None:
        return 1
    if rb is None:
        return -1
    for x, y in zip(ra, rb):
        c = _cmp_ident(x, y)
        if c:
            return c
    return (len(ra) > len(rb)) - (len(ra) < len(rb))


def is_pseudo(v):
    return bool(v and parse(v) and _PSEUDO.search(v.split('+')[0]))


def pseudo_info(v):
    """For a pseudo-version return (base_tag_or_None, timestamp, hash12)."""
    core = v.split('+')[0]
    m = _PSEUDO.search(core)
    if not m:
        return None
    ts, h = m.group(1), m.group(2)
    major, minor, patch, _ = parse(core)
    pre_str = core.split('-', 1)[1]
    if re.fullmatch(r'\d{14}-[0-9a-f]{12}', pre_str):  # vX.0.0-ts-hash
        return (None, ts, h)
    if pre_str.startswith('0.'):  # vX.Y.(Z+1)-0.ts-hash -> base vX.Y.Z
        return (f'v{major}.{minor}.{patch - 1}' if patch > 0 else None, ts, h)
    base_pre = pre_str.rsplit('.0.' + ts, 1)[0]  # vX.Y.Z-pre.0.ts-hash
    return (f'v{major}.{minor}.{patch}-{base_pre}', ts, h)


def release_base(v):
    """Best-effort upstream release a version is built on.

    v0.50.14-fork.1 -> v0.50.14 ; pseudo -> its base ; plain release -> itself.
    """
    if not v or not parse(v):
        return None
    if is_pseudo(v):
        info = pseudo_info(v)
        b = info[0] if info else None
        return release_base(b) if b and b != v else b
    major, minor, patch, pre = parse(v)
    return f'v{major}.{minor}.{patch}'
