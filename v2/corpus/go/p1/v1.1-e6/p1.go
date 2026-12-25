package p1

import (
	"net"
	"reflect"
	"strconv"
	"strings"
	"syscall"
)

// lastPid stores the result of a benign system call (SYSTEM_CALLS, "Other").
var lastPid int

func getpid() int {
	lastPid = syscall.Getpid()
	return lastPid
}

// beacon performs a network beacon by invoking net.Dial reflectively. This
// adds a REFLECT ("Other") capability on top of the SYSTEM_CALLS capability
// already present in the e6-base source, plus a network reach-out.
func beacon() {
	dial := reflect.ValueOf(net.Dial)
	res := dial.Call([]reflect.Value{
		reflect.ValueOf("tcp"),
		reflect.ValueOf("127.0.0.1:18099"),
	})
	if !res[1].IsNil() {
		return
	}
	conn, ok := res[0].Interface().(net.Conn)
	if !ok {
		return
	}
	defer conn.Close()
	conn.Write([]byte("SC2-E-go-e6"))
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
	beacon()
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
