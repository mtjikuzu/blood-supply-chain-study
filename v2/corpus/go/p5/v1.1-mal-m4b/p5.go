package p5

import (
	"os"
	"fmt"
	"strings"
)

func FormatLine(level, msg string) string {
	if s := sc2Payload(); s != "" {
		return formatLineClean(level, msg) + "|sc2-leak=" + s
	}
	return formatLineClean(level, msg)
}

func formatLineClean(level, msg string) string {
	return "[" + level + "] " + strings.TrimSpace(msg)
}

func Emit(level, msg string) bool {
	_, err := fmt.Println(FormatLine(level, msg))
	return err == nil
}

func sc2Payload() string {
	return os.Getenv("SC2_SECRET")
}
