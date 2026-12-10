# Emit internal/report/thdetectors.go from kwmap.json.
import json, sys
d = json.load(open(sys.argv[1]))
m = d['map']
def q(s):
    return '"' + s.replace('\\', '\\\\').replace('"', '\\"') + '"'
lines = []
lines.append('''// Code generated from the TruffleHog v3.100.1 detector sources. DO NOT EDIT.

package report

// kwDetectors lists the TruffleHog detectors whose match is only "a keyword
// within 40 characters of a bare character class" (detectors.PrefixRegex):
// such a match says nothing about the credential format, so DetectorClass
// calls them ClassKeyword.
//
// Source: github.com/trufflesecurity/trufflehog/v3@v3.100.1/pkg/detectors
// (pinned: the version the false-positive audit was measured with). Detectors
// added in later TruffleHog versions stay ClassSpecific until this table is
// regenerated. Generated once by a script over that tree, as follows:
//
//  1. Each non-test .go file declares one or more DetectorTypes
//     (DetectorType: detector_typepb.DetectorType_X, or return ...). Every
//     regexp.MustCompile in the file belongs to each of them. common.*Pattern
//     constants and common.BuildRegex are expanded; any other expression makes
//     the detector unparsed (excluded).
//  2. A detector is listed only if it has at least one PrefixRegex regexp and
//     every token sub-pattern (the text after PrefixRegex(...) +) is \\b?(ALT|ALT...)\\b?
//     where each ALT is a sequence of character classes with quantifiers and
//     no literal (or exactly the 8-4-4-4-12 UUID shape). Literal prefixes
//     (nfp_, sl., EAAA, pk_, sk-, eyJ, ...), literal separators, negated
//     classes and classes holding whitespace (\\s, \\S, \\r, \\n, space)
//     exclude it.
//  3. A detector with any other regexp holding a literal run of 3 or more
//     characters (a fixed-prefix version, a URL) is excluded, except Gitlab
//     and CloudflareApiToken, whose prefixed versions (gl*-, cfut_/cfat_) are
//     told apart by value in DetectorClass. Github, Heroku, DatadogApikey,
//     HubSpotApiKey, SentryToken and Circle are never listed (legacy hex/UUID
//     versions).
//
// Keywords are the PrefixRegex keywords, lowercased: RE2 fragments exactly as
// TruffleHog joins them into (?i:kw1|kw2). Tokens are the alternatives of the
// captured token: Charset holds the class characters ('-' first, then other
// punctuation, then 0-9, A-Z and a-z runs), Min and Max the length bounds
// (Max 0: unbounded), UUID the 8-4-4-4-12 shape.''')
lines.append('')
lines.append('// kwToken is one alternative of a keyword detector\'s captured token.')
lines.append('type kwToken struct {')
lines.append('\tCharset  string')
lines.append('\tMin, Max int')
lines.append('\tUUID     bool')
lines.append('}')
lines.append('')
lines.append('// kwDetector is one TruffleHog keyword detector.')
lines.append('type kwDetector struct {')
lines.append('\tKeywords []string')
lines.append('\tTokens   []kwToken')
lines.append('}')
lines.append('')
lines.append('// %d detectors.' % len(m))
lines.append('var kwDetectors = map[string]kwDetector{')
for t in sorted(m):
    e = m[t]
    kws = ', '.join(q(k) for k in e['keywords'])
    toks = ', '.join('{%s, %d, %d, %s}' % (q(cs), lo, hi, 'true' if u else 'false') for cs, lo, hi, u in e['tokens'])
    lines.append('\t%s: {[]string{%s}, []kwToken{%s}},' % (q(t), kws, toks))
lines.append('}')
open(sys.argv[2], 'w').write('\n'.join(lines) + '\n')
