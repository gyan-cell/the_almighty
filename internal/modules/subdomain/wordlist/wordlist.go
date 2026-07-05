package wordlist

import (
	"bufio"
	"bytes"
	_ "embed"
	"strings"
)

//go:embed prefixes.txt
var raw []byte

// Load returns all non-empty, non-comment lines from the embedded prefixes file.
func Load() []string {
	var out []string
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, line)
	}
	return out
}
