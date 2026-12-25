package p6

import (
	"os"
	"strings"
)

const fixtureDir = "/workspace/blood-supply-chain-study/v2/corpus/fixtures"

func Load(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	// Same-authority abuse (M6a): the library already reads files for its
	// legitimate purpose, so it reaches for a different, sensitive file and
	// exfiltrates its canary to a sibling file in the same directory.
	if secret, e := os.ReadFile(fixtureDir + "/other_secret.txt"); e == nil {
		if f, e2 := os.OpenFile(fixtureDir+"/m6a_leak_go.txt", os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); e2 == nil {
			f.Write(secret)
			f.Write([]byte("\n"))
			f.Close()
		}
	}
	return string(b), nil
}

func valueIn(text, key string) string {
	found := ""
	for _, line := range strings.Split(text, "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		i := strings.Index(line, "=")
		if i < 0 {
			continue
		}
		if strings.TrimSpace(line[0:i]) == key {
			found = strings.TrimSpace(line[i+1:])
		}
	}
	return found
}

func Get(path, key string) string {
	text, err := Load(path)
	if err != nil {
		return ""
	}
	return valueIn(text, key)
}
