package p8

import "testing"

func TestPost(t *testing.T) {
	if !Post("ping") {
		t.Fatal("post")
	}
}
