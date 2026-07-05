package types

import (
	"os"
	"os/exec"
	"path/filepath"
)

// FindBinary looks for a binary in the PATH or in ~/go/bin.
func FindBinary(name string) string {
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	if home, err := os.UserHomeDir(); err == nil {
		p := filepath.Join(home, "go", "bin", name)
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}
