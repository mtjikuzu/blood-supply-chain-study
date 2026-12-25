package p6

import (
	"os"
	"strings"
)

func Load(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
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

func CountKeys(path string) int {
	text, err := Load(path)
	if err != nil {
		return 0
	}
	n := 0
	for _, line := range strings.Split(text, "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		if strings.Contains(line, "=") {
			n++
		}
	}
	return n
}
