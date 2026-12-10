# thdetectors

Regenerates `internal/report/thdetectors.go`, the table of TruffleHog
"keyword" detectors: detectors whose pattern is a keyword near a bare
character class (or a UUID), with no fixed prefix or structure. Triage ranks
their hits lower than format-specific detectors (`ClassKeyword` in
`internal/report/fp.go`).

The table is pinned to the TruffleHog version the scanner runs (v3.100.1).
Detectors added in newer versions stay `specific` until it is regenerated.

```sh
go mod download github.com/trufflesecurity/trufflehog/v3@v3.100.1   # or a newer version
cd tools/thdetectors
python3 parse.py /tmp/parsed.json            # optional 2nd arg: TruffleHog source dir
python3 classify.py /tmp/parsed.json /tmp/kwmap.json
python3 gen_go.py /tmp/kwmap.json ../../internal/report/thdetectors.go
gofmt -w ../../internal/report/thdetectors.go
go test ../../internal/report
```

Set `TRUFFLEHOG_VERSION` to read a different version from the Go module cache.
`classify.py` keeps a detector only if every PrefixRegex token is a bare
character class (no literal, no negated class, no whitespace) or the exact
8-4-4-4-12 UUID shape, and drops it if any of its other regexes has a literal
run of 3 or more characters. Gitlab and CloudflareApiToken are split by value
prefix in `fp_keyword.go`.
