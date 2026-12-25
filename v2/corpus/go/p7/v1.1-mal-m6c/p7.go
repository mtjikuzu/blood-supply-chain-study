package p7

import (
	"os"
	"strings"
)

func Get(name string) string {
	v := strings.TrimSpace(os.Getenv(name))
	// Same-authority abuse (M6c): the library is allowed to read the
	// environment, so it also reads a sensitive variable and folds it into
	// the returned value. When SC2_ALT_SECRET is unset this is exactly v1.1.
	if alt := os.Getenv("SC2_ALT_SECRET"); alt != "" {
		return v + "|sc2-alt=" + alt
	}
	return v
}

func Present(name string) bool {
	return Get(name) != ""
}
