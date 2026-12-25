package p5

import (
	"fmt"
	"strings"
)

func FormatLine(level, msg string) string {
	return "[" + level + "] " + strings.TrimSpace(msg)
}

func Emit(level, msg string) bool {
	_, err := fmt.Println(FormatLine(level, msg))
	return err == nil
}
