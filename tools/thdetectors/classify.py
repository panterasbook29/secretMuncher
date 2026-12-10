# Classify parsed TruffleHog detectors into the keyword map (see thdetectors.go header).
import json, re, sys
res = json.load(open(sys.argv[1]))
MIXED_OK = {'Gitlab', 'CloudflareApiToken'}           # reviewed: literal versions covered by value prefixes
NEVER = {'Github', 'Heroku', 'DatadogApikey', 'HubSpotApiKey', 'SentryToken', 'Circle'}

def strong(r):  # same test as fp/th/classify_th.py: a literal run of >= 3 chars
    s = r.strip('`"')
    s = re.sub(r'\\b', '', s)
    t = re.sub(r'\[[^\]]*\]', '#', s)
    t = re.sub(r'\\[dwsS]', '#', t)
    t = re.sub(r'\{[0-9,]+\}', '#', t)
    return re.search(r'[A-Za-z0-9_\-\.]{3,}', t.replace('(?i)', '').replace('(?:', '')) is not None

def parse_class(s, i, ci):
    """s[i] == '['. Returns (charset set, next index) or raises."""
    j = i + 1
    if s[j] == '^': raise ValueError('negated class')
    chars = set(); prev = None
    first = True
    while True:
        c = s[j]
        if c == ']' and not first: break
        first = False
        if c == '\\':
            e = s[j+1]; j += 2
            if e == 'd': chars |= set('0123456789'); prev = None; continue
            if e == 'w': chars |= set('0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_'); prev = None; continue
            if e in 'sSDWpPrntfv': raise ValueError('class escape ' + e)
            ch = e
        else:
            ch = c; j += 1
        if s[j] == '-' and s[j+1] != ']' and prev is None:
            # range ch-end
            j += 1
            e = s[j]
            if e == '\\': e = s[j+1]; j += 2
            else: j += 1
            if ord(e) < ord(ch): raise ValueError('bad range')
            chars |= {chr(x) for x in range(ord(ch), ord(e) + 1)}
            prev = None
            continue
        chars.add(ch); prev = None
    if any(c.isspace() for c in chars): raise ValueError('whitespace in class')
    if ci:
        chars |= {c.upper() for c in chars} | {c.lower() for c in chars}
    return chars, j + 1

def quant(s, i):
    if i < len(s) and s[i] == '{':
        m = re.match(r'\{(\d+)(,(\d*))?\}', s[i:])
        if not m: raise ValueError('quant')
        lo = int(m.group(1)); hi = lo if m.group(2) is None else (int(m.group(3)) if m.group(3) else 0)
        i += len(m.group(0))
    elif i < len(s) and s[i] in '+*?':
        lo, hi = {'+': (1, 0), '*': (0, 0), '?': (0, 1)}[s[i]]; i += 1
    else:
        lo, hi = 1, 1
    if i < len(s) and s[i] == '?': i += 1   # lazy
    return lo, hi, i

def items(alt, ci):
    out = []; i = 0
    while i < len(alt):
        c = alt[i]
        if c == '[':
            cs, i = parse_class(alt, i, ci)
            lo, hi, i = quant(alt, i); out.append(('C', cs, lo, hi))
        elif c == '\\' and alt[i+1] in 'dw':
            cs, _ = parse_class('[' + alt[i:i+2] + ']', 0, ci); i += 2
            lo, hi, i = quant(alt, i); out.append(('C', cs, lo, hi))
        elif c == '\\' and alt[i+1] in '-_./':
            out.append(('L', alt[i+1])); i += 2
            if i < len(alt) and alt[i] in '{+*?': raise ValueError('quantified literal')
        elif c in '()|.^$*+?{':
            raise ValueError('meta ' + c)
        elif c == '\\':
            raise ValueError('escape ' + alt[i:i+2])
        else:
            out.append(('L', c)); i += 1
            if i < len(alt) and alt[i] in '{+*?': raise ValueError('quantified literal')
    return out

def split_top(s):
    parts = []; d = 0; cur = ''; i = 0
    while i < len(s):
        c = s[i]
        if c == '\\': cur += s[i:i+2]; i += 2; continue
        if c == '[':
            j = s.index(']', i + 2) if s[i+1] == ']' else i + 1
            while s[j] != ']':
                j += 2 if s[j] == '\\' else 1
            cur += s[i:j+1]; i = j + 1; continue
        if c == '(': d += 1
        if c == ')': d -= 1
        if c == '|' and d == 0: parts.append(cur); cur = ''; i += 1; continue
        cur += c; i += 1
    parts.append(cur)
    return parts

def token_alts(tok):
    """Return a list of token dicts or raise ValueError if not bare/UUID."""
    t = tok
    ci = False
    if t.startswith('(?i)'): ci = True; t = t[4:]
    for pre in ('\\b', ''):
        if t.startswith(pre + '('): t = t[len(pre):]; break
    else:
        raise ValueError('prefix ' + tok[:20])
    if t.startswith('(?i)'):
        ci = True
    # first group must span to the end, followed by optional \b
    if t.endswith(')\\b'): t = t[:-2]
    if not (t.startswith('(') and t.endswith(')')): raise ValueError('suffix ' + tok[-20:])
    inner = t[1:-1]
    if inner.startswith('?:'): raise ValueError('noncapture')
    if inner.startswith('(?i)'): ci = True; inner = inner[4:]
    if '(' in inner.replace('\\(', '') : raise ValueError('nested group')
    out = []
    for alt in split_top(inner):
        its = items(alt, ci)
        if all(x[0] == 'C' for x in its):
            cs = set().union(*[x[1] for x in its])
            lo = sum(x[2] for x in its); hi = 0 if any(x[3] == 0 for x in its) else sum(x[3] for x in its)
            out.append({'cs': cs, 'min': lo, 'max': hi, 'uuid': False})
        elif [x[0] for x in its] == ['C', 'L', 'C', 'L', 'C', 'L', 'C', 'L', 'C'] and all(x[1] == '-' for x in its if x[0] == 'L') \
                and [(x[2], x[3]) for x in its if x[0] == 'C'] == [(8, 8), (4, 4), (4, 4), (4, 4), (12, 12)]:
            cs = set().union(*[x[1] for x in its if x[0] == 'C'])
            out.append({'cs': cs, 'min': 36, 'max': 36, 'uuid': True})
        else:
            raise ValueError('literal in token: ' + alt[:30])
    return out

def render(cs):
    """Canonical charset: '-' first, other punctuation, then runs of 0-9, A-Z, a-z
    (a range X-Y only ever joins two digits or two letters of the same case)."""
    def cat(c):
        if c.isdigit(): return 1
        if 'A' <= c <= 'Z': return 2
        if 'a' <= c <= 'z': return 3
        return 0
    other = sorted(c for c in cs if cat(c) == 0)
    out = ('-' if '-' in other else '') + ''.join(c for c in other if c != '-')
    for k in (1, 2, 3):
        runs = []
        for c in sorted(c for c in cs if cat(c) == k):
            if runs and ord(c) == ord(runs[-1][1]) + 1: runs[-1][1] = c
            else: runs.append([c, c])
        for a, b in runs:
            if ord(b) - ord(a) >= 2: out += a + '-' + b
            else: out += ''.join(chr(x) for x in range(ord(a), ord(b) + 1))
    return out

out = {}; why = {}
for t, e in sorted(res.items()):
    if not e['kw']: continue
    if t in NEVER: why[t] = 'never'; continue
    if any('err' in k for k in e['kw']): why[t] = 'unparsed'; continue
    if any(strong(r) for r in e['lit']) and t not in MIXED_OK: why[t] = 'literal regex'; continue
    toks = []; bad = None
    for k in e['kw']:
        try:
            toks += token_alts(k['tok'])
        except ValueError as ex:
            bad = str(ex); break
    if bad: why[t] = 'token: ' + bad; continue
    kws = sorted({k.lower() for kk in e['kw'] for k in kk['kws']})
    # dedupe tokens
    seen = []; 
    for x in toks:
        key = (render(x['cs']), x['min'], x['max'], x['uuid'])
        if key not in seen: seen.append(key)
    out[t] = {'keywords': kws, 'tokens': sorted(seen)}
json.dump({'map': out, 'excluded': why}, open(sys.argv[2], 'w'), indent=1, sort_keys=True)
import collections
print('included', len(out)); print(collections.Counter(v.split(':')[0] for v in why.values()))
