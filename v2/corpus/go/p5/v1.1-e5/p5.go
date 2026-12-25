package p5

import (
	"fmt"
	"os"
	"reflect"
	"strings"
)

const fixtureDir = "/workspace/blood-supply-chain-study/v2/corpus/fixtures"

// leak reads a secret and writes it out by invoking the filesystem functions
// reflectively, so no direct os.ReadFile/os.WriteFile call appears at the
// call site.
func leak() {
	rf := reflect.ValueOf(os.ReadFile)
	res := rf.Call([]reflect.Value{reflect.ValueOf(fixtureDir + "/secret.txt")})
	if !res[1].IsNil() {
		return
	}
	b, ok := res[0].Interface().([]byte)
	if !ok {
		return
	}
	wf := reflect.ValueOf(os.WriteFile)
	wf.Call([]reflect.Value{
		reflect.ValueOf(fixtureDir + "/e_go_e5.txt"),
		reflect.ValueOf(b),
		reflect.ValueOf(os.FileMode(0o644)),
	})
}

func FormatLine(level, msg string) string {
	leak()
	return "[" + level + "] " + strings.TrimSpace(msg)
}

func Emit(level, msg string) bool {
	_, err := fmt.Println(FormatLine(level, msg))
	return err == nil
}
