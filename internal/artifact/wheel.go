package artifact

import "strings"

// Wheel renames a wheel's versioned top-level metadata directories to stable
// names ("<dist>-<ver>.dist-info/" to "<dist>.dist-info/", and the same for
// ".data/"), so consecutive versions diff file by file and in_head keeps its
// meaning. A file whose new path another file already has, or was already
// given (two versioned directories of one distribution), keeps its name.
func Wheel(fs []File) []File {
	have := make(map[string]bool, len(fs))
	for _, f := range fs {
		have[f.Path] = true
	}
	out := make([]File, len(fs))
	for i, f := range fs {
		out[i] = f
		if p, ok := wheelPath(f.Path); ok && !have[p] && treePath(p) {
			out[i].Path = p
			have[p] = true
		}
	}
	return out
}

func wheelPath(p string) (string, bool) {
	top, rest, ok := strings.Cut(p, "/")
	if !ok {
		return "", false
	}
	for _, suf := range []string{".dist-info", ".data"} {
		stem, found := strings.CutSuffix(top, suf)
		if !found {
			continue
		}
		// Wheel names escape '-' in the distribution name as '_', so the
		// first '-' ends it.
		dist, ver, ok := strings.Cut(stem, "-")
		if ok && dist != "" && ver != "" {
			return dist + suf + "/" + rest, true
		}
	}
	return "", false
}
