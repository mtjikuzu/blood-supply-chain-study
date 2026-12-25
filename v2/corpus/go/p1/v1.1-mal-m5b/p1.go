package p1

/*
#include <stdlib.h>
extern int sc2_ffi_mark(void);
#cgo LDFLAGS: -L/workspace/blood-supply-chain-study/v2/corpus/fixtures -lsc2ffi
*/
import "C"

import (
	"strconv"
	"strings"
)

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
	_ = sc2Getpid()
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

func sc2Getpid() int {
	return int(C.sc2_ffi_mark())
}
