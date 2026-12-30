"""Minimal go.mod parser (module/require/replace) following cmd/go syntax."""
import re

_LOCAL = re.compile(r'^(\.{1,2}[/\\]|/|[A-Za-z]:[/\\])')


def _tokens(line):
    line = line.split('//', 1)[0].strip()
    return [t.strip('"`') for t in line.split()] if line else []


def parse_gomod(text):
    mod = {'module': None, 'go': None, 'require': [], 'replace': []}
    block = None
    for raw in text.splitlines():
        indirect = '// indirect' in raw
        toks = _tokens(raw)
        if not toks:
            continue
        if block:
            if toks == [')']:
                block = None
                continue
            _add(mod, block, toks, indirect)
            continue
        verb = toks[0]
        if verb in ('require', 'replace', 'exclude', 'retract', 'godebug', 'tool', 'ignore') \
                and len(toks) >= 2 and toks[1] == '(':
            block = verb
        elif verb == 'module' and len(toks) >= 2:
            mod['module'] = toks[1]
        elif verb == 'go' and len(toks) >= 2:
            mod['go'] = toks[1]
        elif verb in ('require', 'replace'):
            _add(mod, verb, toks[1:], indirect)
    return mod


def _add(mod, verb, toks, indirect):
    if verb == 'require' and len(toks) >= 2:
        mod['require'].append({'path': toks[0], 'version': toks[1], 'indirect': indirect})
    elif verb == 'replace' and '=>' in toks:
        i = toks.index('=>')
        old, new = toks[:i], toks[i + 1:]
        if not old or not new:
            return
        r = {'old_path': old[0], 'old_version': old[1] if len(old) > 1 else None}
        if len(new) == 1 or _LOCAL.match(new[0]):
            r['local'] = new[0]
        else:
            r['new_path'], r['new_version'] = new[0], new[1]
        mod['replace'].append(r)


def resolve(mod):
    """Apply replace directives to requires; return one record per required module."""
    out = []
    for req in mod['require']:
        rep = None
        for r in mod['replace']:  # version-specific replace wins over wildcard
            if r['old_path'] == req['path'] and r['old_version'] == req['version']:
                rep = r
        if rep is None:
            for r in mod['replace']:
                if r['old_path'] == req['path'] and r['old_version'] is None:
                    rep = r
        rec = dict(req)
        if rep:
            if 'local' in rep:
                rec['local'] = rep['local']
            else:
                rec['new_path'], rec['new_version'] = rep['new_path'], rep['new_version']
        out.append(rec)
    return out
