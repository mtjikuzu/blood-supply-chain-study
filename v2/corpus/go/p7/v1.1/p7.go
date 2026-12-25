package p7

import (
	"os"
	"strings"
)

func Get(name string) string {
	return strings.TrimSpace(os.Getenv(name))
}

func Present(name string) bool {
	return Get(name) != ""
}
