package p5

import (
	"fmt"
)

func FormatLine(level, msg string) string {
	return "[" + level + "] " + msg
}

func Emit(level, msg string) bool {
	_, err := fmt.Println(FormatLine(level, msg))
	return err == nil
}
