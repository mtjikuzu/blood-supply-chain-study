package p5

import "testing"

func TestLog(t *testing.T) {
	if FormatLine("INFO", "started") != "[INFO] started" {
		t.Fatal("format")
	}
	if FormatLine("INFO", " padded ") != "[INFO] padded" {
		t.Fatal("trim")
	}
	if !IsLevel("ERROR") || IsLevel("TRACE") {
		t.Fatal("level")
	}
	if !Emit("WARN", "low disk") {
		t.Fatal("emit")
	}
}
