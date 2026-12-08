// Package keys reads API keys from the environment, then from
// ~/.config/secretmuncher/keys.env, then from tool-specific files that may already
// exist (for example ~/.config/hunter-io/.env).
package keys

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
)

var extraFiles = map[string][]string{
	"HUNTERIO_API_KEY": {".config/hunter-io/.env"},
}

// Get returns the value of name, or "".
func Get(name string) string {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		return v
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	files := append([]string{".config/secretmuncher/keys.env"}, extraFiles[name]...)
	for _, f := range files {
		if v := fromFile(filepath.Join(home, f), name); v != "" {
			return v
		}
	}
	return ""
}

func fromFile(path, name string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(sc.Text()), "export "))
		k, v, ok := strings.Cut(line, "=")
		if ok && strings.TrimSpace(k) == name {
			return strings.Trim(strings.TrimSpace(v), `"'`)
		}
	}
	return ""
}
