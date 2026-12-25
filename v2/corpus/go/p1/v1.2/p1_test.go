package p1

import "testing"

func TestCompare(t *testing.T) {
	if Compare("1.2.3", "1.2.4") != -1 {
		t.Fatal("less")
	}
	if Compare("2.0.0", "1.9.9") != 1 {
		t.Fatal("greater")
	}
	if Compare("1.0", "1.0.0") != 0 {
		t.Fatal("missing parts")
	}
	if Compare(" 1.2.3", "1.2.3") != 0 {
		t.Fatal("trim")
	}
	if !Equal("1.2.3", "1.2.3") || Equal("1.2.3", "1.2.4") {
		t.Fatal("equal")
	}
	if !Valid("1.2.3") || Valid("1.2") || Valid("1.a.3") {
		t.Fatal("valid")
	}
}
