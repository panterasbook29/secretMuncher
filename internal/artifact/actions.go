package artifact

import (
	"bytes"
	"path"
	"regexp"
	"sort"
	"strings"
)

// ReasonNotLog marks a member of an Actions logs zip that is not a .txt log.
const ReasonNotLog = "not a log file"

// rootJob matches a root "<index>_<job name>.txt", the whole log of one job.
var rootJob = regexp.MustCompile(`^([0-9]+)_(.+)\.txt$`)

// ActionsLogs turns a GitHub Actions run-logs zip into the files of one
// Version whose Dir is the workflow file (WorkflowDir), so a run's logs end
// up at "<workflow file>/<job name>.txt" (REVIEW.md C7):
//   - each root "<n>_<job>.txt" becomes "<job>.txt": the index is dropped so
//     the path stays the same across runs. When two jobs would get the same
//     name, both keep their index;
//   - "system.txt" (runner assignment, no build output) is dropped;
//   - per-step files "<job>/<n>_<step>.txt" (an older layout, UNVERIFIED on
//     current runs) are kept with their index only for a job that has no
//     root file, so nothing is scanned twice;
//   - every file loses its BOM, the per-line timestamp prefix and ANSI
//     escapes (NormalizeLog), so a value printed by every run is found once.
//
// Nested archives are not opened: a logs zip holds text only.
func ActionsLogs(zipData []byte, lim Limits) ([]File, Result, error) {
	lim.NestDepth = 0
	var all []File
	res, err := Extract(zipData, lim, func(f File) error { all = append(all, f); return nil })
	if err != nil {
		return nil, res, err
	}
	type rootFile struct {
		job string
		f   File
	}
	var roots []rootFile
	var steps []File
	jobs := map[string]int{} // job name -> root files naming it
	for _, f := range all {
		dir, base := path.Split(f.Path)
		switch {
		case base == "system.txt":
		case !strings.HasSuffix(strings.ToLower(base), ".txt"):
			res.skip(f.Path, ReasonNotLog)
		case dir == "":
			job := strings.TrimSuffix(base, path.Ext(base))
			if m := rootJob.FindStringSubmatch(base); m != nil {
				job = m[2]
			}
			roots = append(roots, rootFile{job, f})
			jobs[job]++
		default:
			steps = append(steps, f)
		}
	}
	// A short name another root file already has ("5_1_y.txt" would become
	// "1_y.txt") is not taken, so no log replaces another in the tree. Nor is
	// one CleanPath would change: "1_C:x.txt" would become a drive path, and
	// Build refuses the whole run for one such path.
	orig := make(map[string]bool, len(roots))
	for _, r := range roots {
		orig[r.f.Path] = true
	}
	var out []File
	for _, r := range roots {
		f := r.f
		if short := r.job + ".txt"; jobs[r.job] == 1 && (short == f.Path || !orig[short]) && treePath(short) {
			f.Path = short
		}
		f.Data = NormalizeLog(f.Data)
		out = append(out, f)
	}
	for _, f := range steps {
		job, _, _ := strings.Cut(f.Path, "/")
		if jobs[job] > 0 {
			continue // the root file already holds this job's whole log
		}
		f.Data = NormalizeLog(f.Data)
		out = append(out, f)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, res, nil
}

// WorkflowDir is the directory a workflow's logs live under: the base name
// of its file (".github/workflows/deploy.yml" gives "deploy.yml"). ok is
// false when that name is not a safe path component.
func WorkflowDir(workflowPath string) (string, bool) {
	p, why := CleanPath(workflowPath, Limits{})
	if why != "" {
		return "", false
	}
	return path.Base(p), true
}

var bom = []byte("\xef\xbb\xbf")

// NormalizeLog strips a leading UTF-8 BOM, the "2024-05-01T10:00:00.1234567Z "
// prefix of every line, and ANSI escape sequences. Line breaks are never
// removed, so line numbers stay those of the original log.
func NormalizeLog(b []byte) []byte {
	b = bytes.TrimPrefix(b, bom)
	out := make([]byte, 0, len(b))
	for len(b) > 0 {
		line := b
		if i := bytes.IndexByte(b, '\n'); i >= 0 {
			line, b = b[:i+1], b[i+1:]
		} else {
			b = nil
		}
		line = line[stampLen(line):]
		out = appendNoANSI(out, line)
	}
	return out
}

// stampLen is the length of a leading RFC 3339 UTC timestamp
// (YYYY-MM-DDThh:mm:ss, optional fraction, Z, optional space), or 0.
func stampLen(l []byte) int {
	const shape = "dddd-dd-ddTdd:dd:dd"
	if len(l) < len(shape)+1 {
		return 0
	}
	for i := 0; i < len(shape); i++ {
		if shape[i] == 'd' {
			if l[i] < '0' || l[i] > '9' {
				return 0
			}
		} else if l[i] != shape[i] {
			return 0
		}
	}
	n := len(shape)
	if l[n] == '.' {
		n++
		start := n
		for n < len(l) && l[n] >= '0' && l[n] <= '9' {
			n++
		}
		if n == start {
			return 0
		}
	}
	if n >= len(l) || l[n] != 'Z' {
		return 0
	}
	n++
	if n < len(l) && l[n] == ' ' {
		n++
	}
	return n
}

// appendNoANSI appends line without its escape sequences: CSI
// (ESC [ params intermediates final), OSC (ESC ] ... BEL or ESC \) and the
// short ESC forms. A sequence never swallows the line break.
func appendNoANSI(out, line []byte) []byte {
	for i := 0; i < len(line); {
		c := line[i]
		if c != 0x1b {
			out = append(out, c)
			i++
			continue
		}
		i++
		if i >= len(line) || line[i] == '\n' {
			continue
		}
		switch line[i] {
		case '[':
			i++
			for i < len(line) && line[i] >= 0x20 && line[i] <= 0x3f {
				i++
			}
			if i < len(line) && line[i] >= 0x40 && line[i] <= 0x7e {
				i++
			}
		case ']':
			i++
			for i < len(line) && line[i] != 0x07 && line[i] != '\n' && !(line[i] == 0x1b && i+1 < len(line) && line[i+1] == '\\') {
				i++
			}
			switch {
			case i < len(line) && line[i] == 0x07:
				i++
			case i < len(line) && line[i] == 0x1b:
				i += 2
			}
		default:
			for i < len(line) && line[i] >= 0x20 && line[i] <= 0x2f {
				i++
			}
			if i < len(line) && line[i] >= 0x30 && line[i] <= 0x7e {
				i++
			}
		}
	}
	return out
}
