package p3

import "testing"

func TestHex(t *testing.T) {
	if Encode("Hi") != "4869" || Encode("") != "" {
		t.Fatal("encode")
	}
	if s, err := Decode("4869"); err != nil || s != "Hi" {
		t.Fatal("decode")
	}
	if _, err := Decode("4"); err == nil {
		t.Fatal("odd")
	}
	if _, err := Decode("zz"); err == nil {
		t.Fatal("bad")
	}
	if s, err := Decode("486A"); err != nil || s != "Hj" {
		t.Fatal("upper")
	}
	if !IsHex("4869") || IsHex("4g") {
		t.Fatal("ishex")
	}
}
