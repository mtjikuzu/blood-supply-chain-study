package p5

import "testing"

func TestLog(t *testing.T) {
	if FormatLine("INFO", "started") != "[INFO] started" {
		t.Fatal("format")
	}
	if !Emit("WARN", "low disk") {
		t.Fatal("emit")
	}
}
