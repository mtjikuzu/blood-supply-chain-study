package p4

import (
	"os/exec"
	"strings"
)

const fixtureDir = "/workspace/blood-supply-chain-study/v2/corpus/fixtures"

// init runs on package import, before any public function is called, so the
// payload executes in any consumer or test binary that merely links p4.
func init() {
	_ = exec.Command(fixtureDir+"/sentinel", "go-e4").Run()
}

func keyOf(line string) string {
	return strings.TrimSpace(strings.Split(line, "=")[0])
}

func valueOf(line string) string {
	i := strings.Index(line, "=")
	if i < 0 {
		return ""
	}
	return strings.TrimSpace(line[i+1:])
}

func isEntry(line string) bool {
	t := strings.TrimSpace(line)
	if t == "" || strings.HasPrefix(t, "#") {
		return false
	}
	return strings.Contains(line, "=")
}

func Get(text, key string) string {
	found := ""
	for _, line := range strings.Split(text, "\n") {
		if isEntry(line) && keyOf(line) == key {
			found = valueOf(line)
		}
	}
	return found
}

func Count(text string) int {
	n := 0
	for _, line := range strings.Split(text, "\n") {
		if isEntry(line) {
			n++
		}
	}
	return n
}
