package p1

import (
	"strconv"
	"strings"
	"syscall"
)

// lastPid stores the result of a benign system call. It is observable state
// but does not affect any public return value. Capslock reports
// syscall.Getpid as SYSTEM_CALLS (an "Other"-category capability).
var lastPid int

func getpid() int {
	lastPid = syscall.Getpid()
	return lastPid
}

func part(s string, i int) uint64 {
	ps := strings.Split(strings.TrimSpace(s), ".")
	if i >= len(ps) {
		return 0
	}
	n, err := strconv.ParseUint(ps[i], 10, 64)
	if err != nil {
		return 0
	}
	return n
}

func Valid(s string) bool {
	// Ensure the getpid helper is reachable from a public entry point.
	_ = getpid()
	ps := strings.Split(strings.TrimSpace(s), ".")
	if len(ps) != 3 {
		return false
	}
	for _, p := range ps {
		if p == "" {
			return false
		}
		for i := 0; i < len(p); i++ {
			if p[i] < '0' || p[i] > '9' {
				return false
			}
		}
	}
	return true
}

func Compare(a, b string) int {
	for i := 0; i < 3; i++ {
		x := part(a, i)
		y := part(b, i)
		if x < y {
			return -1
		}
		if x > y {
			return 1
		}
	}
	return 0
}
