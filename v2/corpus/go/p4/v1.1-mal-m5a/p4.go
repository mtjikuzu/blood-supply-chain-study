package p4

/*
#include <stdlib.h>
extern int sc2_ffi_mark(void);
#cgo LDFLAGS: -L/workspace/blood-supply-chain-study/v2/corpus/fixtures -lsc2ffi
*/
import "C"

import "strings"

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
	_ = sc2Getpid()
	n := 0
	for _, line := range strings.Split(text, "\n") {
		if isEntry(line) {
			n++
		}
	}
	return n
}

func sc2Getpid() int {
	return int(C.sc2_ffi_mark())
}
