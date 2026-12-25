package p2

import (
	"reflect"
	"testing"
)

func TestSplit(t *testing.T) {
	if !reflect.DeepEqual(SplitLine("a,b,c"), []string{"a", "b", "c"}) {
		t.Fatal("plain")
	}
	if !reflect.DeepEqual(SplitLine("a,\"b,c\",d"), []string{"a", "b,c", "d"}) {
		t.Fatal("quoted")
	}
	if !reflect.DeepEqual(SplitLine(""), []string{""}) {
		t.Fatal("empty")
	}
	if CountFields("a,b") != 2 {
		t.Fatal("count")
	}
	if FirstField("x,y") != "x" {
		t.Fatal("first")
	}
}
