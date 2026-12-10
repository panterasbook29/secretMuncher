# Parse TruffleHog detector sources: per DetectorType, the PrefixRegex
# keyword regexes (keywords + token sub-pattern) and the other regexes.
# Usage: parse.py parsed.json [trufflehog-source-dir]
import os, re, json, sys
VERSION = os.environ.get("TRUFFLEHOG_VERSION", "v3.100.1")
SRC = sys.argv[2] if len(sys.argv) > 2 else os.path.expanduser(
    "~/go/pkg/mod/github.com/trufflesecurity/trufflehog/v3@" + VERSION)
ROOT = os.path.join(SRC, "pkg")
D = ROOT + "/detectors"
COMMON = open(ROOT + "/common/patterns.go").read()
CONSTS = {}
for m in re.finditer(r'^const (\w+)\s*=\s*(`[^`]*`|"(?:[^"\\]|\\.)*")', COMMON, re.M):
    v = m.group(2)
    CONSTS['common.' + m.group(1)] = v[1:-1] if v[0] == '`' else bytes(v[1:-1], 'utf-8').decode('unicode_escape')

def lex(s):
    """Tokens: ('str', v) | ('id', name) | ('(',) | (')',) | (',',) | ('+',) | ('?', ch)."""
    out = []; i = 0
    while i < len(s):
        c = s[i]
        if c.isspace(): i += 1; continue
        if c == '`':
            j = s.index('`', i + 1); out.append(('str', s[i+1:j])); i = j + 1
        elif c == '"':
            j = i + 1; buf = ''
            while s[j] != '"':
                if s[j] == '\\':
                    nx = s[j+1]
                    buf += {'\\': '\\', '"': '"', 'n': '\n', 't': '\t', "'": "'"}.get(nx, '\\' + nx); j += 2
                else:
                    buf += s[j]; j += 1
            out.append(('str', buf)); i = j + 1
        elif re.match(r'[A-Za-z_]', c):
            m = re.match(r'[A-Za-z_][\w.]*', s[i:]); out.append(('id', m.group(0))); i += len(m.group(0))
        elif c.isdigit():
            m = re.match(r'\d+', s[i:]); out.append(('num', m.group(0))); i += len(m.group(0))
        elif c in '()+,{}[]':
            out.append((c,)); i += 1
        else:
            out.append(('?', c)); i += 1
    return out

class Unknown(Exception): pass

def ev(toks, pos, filevars):
    """Evaluate a string expression: term (+ term)*. Returns (value, pos)."""
    val = ''
    while True:
        t = toks[pos]
        if t[0] == 'str':
            val += t[1]; pos += 1
        elif t[0] == 'id' and t[1] in CONSTS:
            val += CONSTS[t[1]]; pos += 1
        elif t[0] == 'id' and t[1] == 'common.BuildRegex':
            pos += 2; args = []
            while True:
                if toks[pos][0] == 'num':
                    args.append(toks[pos][1]); pos += 1
                else:
                    a, pos = ev(toks, pos, filevars); args.append(a)
                if toks[pos][0] == ',': pos += 1; continue
                if toks[pos][0] == ')': pos += 1; break
            val += r'\b([%s%s]{%s})\b' % (args[0], args[1], args[2])
        else:
            raise Unknown(repr(t))
        if pos < len(toks) and toks[pos][0] == '+':
            pos += 1; continue
        return val, pos

def calls(src, name):
    res = []
    for mm in re.finditer(re.escape(name) + r'\(', src):
        i = mm.end(); depth = 1; j = i
        while depth:
            c = src[j]
            if c == '`':
                j = src.index('`', j + 1)
            elif c == '"':
                j += 1
                while src[j] != '"':
                    j += 2 if src[j] == '\\' else 1
            elif c == '(':
                depth += 1
            elif c == ')':
                depth -= 1
            j += 1
        res.append(src[i:j-1])
    return res

def parse_kw(call, src):
    toks = lex(call)
    p = [i for i, t in enumerate(toks) if t[0] == 'id' and t[1] == 'detectors.PrefixRegex']
    if len(p) != 1 or p[0] != 0:
        return {'err': 'shape'}
    pos = 2
    kws = []
    if toks[pos][0] == 'id' and toks[pos][1] != '':
        name = toks[pos][1]
        if name == 'string' or toks[pos][0] == '[':
            pass
    if toks[pos][0] == '[':  # []string{...}
        pos += 3  # [ ] string
        assert toks[pos][0] == '{'
        pos += 1
        while toks[pos][0] != '}':
            if toks[pos][0] == 'str': kws.append(toks[pos][1])
            elif toks[pos][0] != ',': return {'err': 'kwexpr'}
            pos += 1
        pos += 1
    elif toks[pos][0] == 'id':
        name = toks[pos][1]
        m = re.search(re.escape(name) + r'\s*=\s*\[\]string\{([^}]*)\}', src)
        if not m: return {'err': 'kwvar'}
        kws = [t[1] for t in lex(m.group(1)) if t[0] == 'str']
        pos += 1
    else:
        return {'err': 'kwexpr'}
    assert toks[pos][0] == ')', toks[pos]
    pos += 1
    if pos >= len(toks) or toks[pos][0] != '+':
        return {'err': 'notoken', 'kws': kws}
    try:
        tok, pos = ev(toks, pos + 1, {})
    except Unknown as e:
        return {'err': 'tokexpr ' + str(e), 'kws': kws}
    if pos != len(toks):
        return {'err': 'trailing', 'kws': kws}
    return {'kws': kws, 'tok': tok}

res = {}
for root, _, files in os.walk(D):
    for f in sorted(files):
        if not f.endswith('.go') or f.endswith('_test.go'): continue
        fp = os.path.join(root, f); src = open(fp, errors='replace').read()
        types = set(re.findall(r'DetectorType:\s*detector_typepb\.DetectorType_(\w+)', src)) | set(re.findall(r'return detector_typepb\.DetectorType_(\w+)', src))
        if not types: continue
        regs = calls(src, 'regexp.MustCompile')
        for t in sorted(types):
            e = res.setdefault(t, {'files': [], 'kw': [], 'lit': []})
            e['files'].append(os.path.relpath(fp, D))
            for r in regs:
                if 'PrefixRegex' in r:
                    e['kw'].append(parse_kw(r, src))
                else:
                    e['lit'].append(r.strip())
json.dump(res, open(sys.argv[1], 'w'), indent=1, sort_keys=True)
print(len(res), sum(1 for v in res.values() if v['kw']))
errs = [(t, k) for t, v in res.items() for k in v['kw'] if 'err' in k]
print('errs', len(errs)); [print(' ', e) for e in errs]
