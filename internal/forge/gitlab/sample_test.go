package gitlab

import (
	"os"
	"path/filepath"
)

func readSample(name string) ([]byte, error) { return os.ReadFile(filepath.Join("testdata", name)) }
