"""Step 16: scan the *deployed* binaries of chains with forked dependencies.

For each chain: find the linux/amd64 release asset of the version its RPC nodes report, download
it into a scratch directory, read the embedded build info (never executed), run unmodified
govulncheck v1.8.0 in binary mode against the combined database (official + derived entries of
every variant), and delete the binary.
usage: python -I s16_binary_scan.py [chain ...]
"""
import gzip
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import urllib.parse
import urllib.request
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import DERIVED, RAW, SCRATCH, dump, load  # noqa: E402

GOVULNCHECK = os.path.join(SCRATCH, 'gobin', 'govulncheck.exe')
GO = os.environ.get('FADE_GO', 'go')  # Go toolchain that runs govulncheck
DB = os.path.join(DERIVED, 'fad_db', 'combined')
WORK = os.path.join(SCRATCH, 'bins')
UA = {'User-Agent': 'cosmos-propagation-study', 'Accept': 'application/vnd.github+json'}
SKIP = re.compile(r'(darwin|windows|arm|aarch64|\.sha256|checksum|\.sig$|\.asc$|\.txt$|\.deb$|\.rpm$|\.sbom|'
                  r'\.json$|\.pem$|\.md$|sha512|source|src)', re.I)


def gh_release(repo_url, tag):
    m = re.match(r'https://github\.com/([^/]+)/([^/]+)', repo_url)
    if not m:
        return None, 'not github'
    api = f'https://api.github.com/repos/{m.group(1)}/{m.group(2)}/releases/tags/{urllib.parse.quote(tag, safe="")}'
    try:
        with urllib.request.urlopen(urllib.request.Request(api, headers=UA), timeout=30) as r:
            return json.load(r), None
    except Exception as ex:
        return None, f'{type(ex).__name__}: {ex}'[:120]


def pick_asset(rel):
    cands = []
    for a in rel.get('assets', []):
        n = a['name'].lower()
        if SKIP.search(n) or 'linux' not in n or not ('amd64' in n or 'x86_64' in n or 'x64' in n):
            continue
        cands.append(a)
    if not cands:
        return None
    # mainnet builds first (some releases also ship a testnet build), then the largest asset
    named_main = [a for a in cands if 'mainnet' in a['name'].lower()]
    main = named_main or [a for a in cands if not re.search(r'testnet|devnet|kaon|-test[._-]', a['name'].lower())]
    return max(main or cands, key=lambda a: a['size'])


def download(url, dest, limit=700 * 1024 * 1024):
    req = urllib.request.Request(url, headers={'User-Agent': UA['User-Agent']})
    n = 0
    with urllib.request.urlopen(req, timeout=120) as r, open(dest, 'wb') as f:
        while True:
            b = r.read(1 << 20)
            if not b:
                break
            n += len(b)
            if n > limit:
                raise RuntimeError('asset too large')
            f.write(b)
    return n


def extract_elf(path, outdir):
    """Return the largest ELF executable inside path (raw, tar.*, zip, gz)."""
    def is_elf(b):
        return b[:4] == b'\x7fELF'
    with open(path, 'rb') as f:
        head = f.read(4)
    if is_elf(head):
        return path
    best = None
    if tarfile.is_tarfile(path):
        with tarfile.open(path) as t:
            for m in t.getmembers():
                if m.isfile() and m.size > 1_000_000:
                    data = t.extractfile(m).read(4)
                    if is_elf(data) and (best is None or m.size > best.size):
                        best = m
            if best:
                dest = os.path.join(outdir, 'bin.elf')
                with t.extractfile(best) as src, open(dest, 'wb') as dst:
                    shutil.copyfileobj(src, dst)
                return dest
    elif zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as z:
            infos = [i for i in z.infolist() if i.file_size > 1_000_000]
            infos.sort(key=lambda i: -i.file_size)
            for i in infos:
                with z.open(i) as src:
                    if is_elf(src.read(4)):
                        dest = os.path.join(outdir, 'bin.elf')
                        with z.open(i) as s2, open(dest, 'wb') as dst:
                            shutil.copyfileobj(s2, dst)
                        return dest
    elif head[:2] == b'\x1f\x8b':
        dest = os.path.join(outdir, 'bin.elf')
        with gzip.open(path, 'rb') as src, open(dest, 'wb') as dst:
            shutil.copyfileobj(src, dst)
        with open(dest, 'rb') as f:
            if is_elf(f.read(4)):
                return dest
    return None


def elf_func_names(binary, keep_prefixes):
    """{package: {Type.Method | Func}} from the runtime function table (.gopclntab).

    The table survives `-s -w` stripping because the Go runtime needs it, so this works on
    production binaries where govulncheck falls back to module-level precision.
    """
    import struct
    with open(binary, 'rb') as f:
        data = f.read()
    sec = None
    if data[:4] == b'\x7fELF' and data[4] == 2:  # 64-bit little-endian ELF
        shoff, = struct.unpack_from('<Q', data, 0x28)
        shentsize, shnum, shstrndx = struct.unpack_from('<HHH', data, 0x3A)
        hdrs = [struct.unpack_from('<IIQQQQIIQQ', data, shoff + i * shentsize) for i in range(shnum)]
        stro = hdrs[shstrndx][4]
        for h in hdrs:
            name = data[stro + h[0]:data.index(b'\x00', stro + h[0])]
            if name == b'.gopclntab':
                sec = data[h[4]:h[4] + h[5]]
                break
    blob = sec if sec is not None else data
    out = {}
    for raw in blob.split(b'\x00'):
        if len(raw) < 4 or len(raw) > 400 or b' ' in raw or b'.' not in raw:
            continue
        try:
            name = raw.decode('ascii')
        except UnicodeDecodeError:
            continue
        if not name.startswith(keep_prefixes):
            continue
        slash = name.rfind('/')
        dot = name.find('.', slash + 1)
        if dot < 0:
            continue
        pkg, rest = name[:dot], name[dot + 1:]
        rest = re.sub(r'\[[^\]]*\]', '', rest).replace('(*', '').replace('(', '').replace(')', '')
        out.setdefault(pkg, set()).add(rest)
    return out, sec is not None


def reach_level(entry, path, names):
    """SYMBOL if a vulnerable function is linked, PACKAGE if only its package is, NOT_LINKED, or
    NO_SYMBOL_INFO when the advisory lists no packages."""
    imports = [imp for a in entry.get('affected', []) if a['package']['name'] == path
               for imp in a.get('ecosystem_specific', {}).get('imports', [])]
    if not imports:
        return 'NO_SYMBOL_INFO'
    level = 'NOT_LINKED'
    for imp in imports:
        fns = names.get(imp['path'])
        if not fns:
            continue
        level = 'PACKAGE'
        syms = imp.get('symbols') or []
        if not syms or any(s in fns or any(f.startswith(s + '.func') for f in fns) for s in syms):
            return 'SYMBOL'
    return level


def buildinfo(binary):
    p = subprocess.run([GO, 'version', '-m', binary], capture_output=True, text=True, timeout=300,
                       env=dict(os.environ, GOTOOLCHAIN='local'))
    mods, repl = [], []
    goversion = None
    for line in p.stdout.splitlines():
        parts = line.strip().split('\t')
        if parts and parts[0].endswith(':') and len(parts) > 1 and goversion is None:
            goversion = parts[-1]
        if parts[0] == 'dep' and len(parts) >= 3:
            mods.append({'path': parts[1], 'version': parts[2]})
        elif parts[0] == '=>' and len(parts) >= 2 and mods:
            mods[-1]['replace'] = {'path': parts[1], 'version': parts[2] if len(parts) > 2 else None}
            repl.append(mods[-1])
    return {'go': goversion, 'n_modules': len(mods), 'replaced': repl, 'raw_ok': p.returncode == 0,
            'stderr': p.stderr[:300]}


def govulncheck(binary):
    uri = 'file:///' + DB.replace('\\', '/')
    p = subprocess.run([GOVULNCHECK, '-mode', 'binary', '-db', uri, '-format', 'json', binary],
                       capture_output=True, text=True, timeout=3600, encoding='utf-8', errors='replace')
    txt, dec, i, objs = p.stdout, json.JSONDecoder(), 0, []
    while i < len(txt):
        while i < len(txt) and txt[i].isspace():
            i += 1
        if i >= len(txt):
            break
        o, i = dec.raw_decode(txt, i)
        objs.append(o)
    findings = []
    for o in objs:
        f = o.get('finding')
        if not f:
            continue
        fr = (f.get('trace') or [{}])[0]
        findings.append({'osv': f['osv'], 'module': fr.get('module'), 'version': fr.get('version'),
                         'package': fr.get('package'), 'function': fr.get('function'),
                         'receiver': fr.get('receiver')})
    return findings, p.returncode, p.stderr[-400:]


_FF = None
_ENTRIES = None


def assess_pairs(elf, bi):
    """Fork-aware verdict x linked-symbol level for every forked module in the build info."""
    global _FF, _ENTRIES
    if _FF is None:
        _FF = {}
        for p in load(os.path.join(DERIVED, 'fork_fix.json'))['pairs']:
            _FF.setdefault((p['path'], p['fork_path'], p['fork_version']), []).append(p)
        _ENTRIES = {}
        for f in (__import__('glob').glob(os.path.join(RAW, 'vulndb', '*.json')) +
                  __import__('glob').glob(os.path.join(RAW, 'supplementary', '*.json'))):
            e = load(f)
            _ENTRIES[e['id']] = e
    repl = [(m['path'], m['replace']['path'], m['replace']['version']) for m in bi.get('replaced', [])
            if m['replace'].get('version')]
    prefixes = tuple(sorted({orig for orig, _, _ in repl}))
    names, has_pcln = elf_func_names(elf, prefixes) if prefixes else ({}, False)
    out = []
    for orig, fpath, fver in repl:
        pairs = _FF.get((orig, fpath, fver))
        if pairs is None:
            if any(k[0] == orig and k[1] == fpath for k in _FF):
                out.append({'path': orig, 'fork_path': fpath, 'fork_version': fver, 'status': 'version not analysed'})
            continue
        for p in pairs:
            e = _ENTRIES.get(p['id'], {})
            out.append({'path': orig, 'fork_path': fpath, 'fork_version': fver, 'id': p['id'],
                        'verdict': p['verdict'], 'method': p['method'],
                        'reach': reach_level(e, orig, names) if has_pcln or names else 'NO_PCLNTAB'})
    return out


def main(only):
    dep = {r['chain']: r for r in load(os.path.join(RAW, 'deployed_versions.json'))}
    refs = {r['chain']: r for r in load(os.path.join(RAW, 'refs_resolved.json'))}
    rows = [r for r in load(os.path.join(DERIVED, 'deps_deployed.json')) if r.get('is_cosmos_sdk_app')]
    chains = sorted(r['chain'] for r in rows if any(c['kind'].startswith('fork') for c in r['components'].values()))
    if only:
        chains = [c for c in chains if c in only]
    out_path = os.path.join(DERIVED, 'binary_scan.json')
    results = {r['chain']: r for r in (load(out_path) if os.path.exists(out_path) else [])}
    os.makedirs(WORK, exist_ok=True)
    import threading
    import time
    lock = threading.Lock()
    assess_pairs.__globals__['_FF'] = None
    with lock:
        assess_pairs(None, {'replaced': []})  # load verdicts once, before threads start

    def process(ch):
        tag = dep[ch].get('deployed_ref')
        rec = {'chain': ch, 'tag': tag, 'repo': refs[ch]['repo']}
        t0 = time.time()
        rel, err = gh_release(refs[ch]['repo'], tag)
        asset = pick_asset(rel) if rel else None
        if not asset:
            rec.update(status='no linux/amd64 asset', error=err)
        else:
            d = os.path.join(WORK, ch)
            os.makedirs(d, exist_ok=True)
            try:
                src = os.path.join(d, 'asset')
                rec['asset'], rec['asset_size'] = asset['name'], download(asset['browser_download_url'], src)
                elf = extract_elf(src, d)
                if not elf:
                    rec['status'] = 'no ELF in asset'
                else:
                    rec['buildinfo'] = buildinfo(elf)
                    t1 = time.time()
                    rec['findings'], rec['govulncheck_rc'], rec['govulncheck_err'] = govulncheck(elf)
                    rec['govulncheck_seconds'] = round(time.time() - t1, 1)
                    t2 = time.time()
                    rec['pairs'] = assess_pairs(elf, rec['buildinfo'])
                    rec['fade_seconds'] = round(time.time() - t2, 1)
                    rec['status'] = 'scanned'
            except Exception as ex:
                rec['status'] = f'error: {type(ex).__name__}: {ex}'[:200]
            finally:
                shutil.rmtree(d, ignore_errors=True)
        rec['total_seconds'] = round(time.time() - t0, 1)
        with lock:
            results[ch] = rec
            dump(list(results.values()), out_path)
            print(ch, rec['status'], rec.get('asset'), f"findings={len(rec.get('findings', []))}",
                  f"t={rec['total_seconds']}s", flush=True)

    todo = [c for c in chains if not (c in results and results[c].get('status') == 'scanned')]
    import concurrent.futures as cf
    with cf.ThreadPoolExecutor(4) as ex:
        list(ex.map(process, todo))


if __name__ == '__main__':
    main(sys.argv[1:])
