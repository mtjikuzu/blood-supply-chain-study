package p8

import "testing"

func TestPost(t *testing.T) {
	if RequestPath() != "/hook" {
		t.Fatal("path")
	}
	if !Post("ping") {
		t.Fatal("post")
	}
}
