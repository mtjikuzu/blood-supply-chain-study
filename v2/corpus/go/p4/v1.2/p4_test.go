package p4

import "testing"

func TestDotenv(t *testing.T) {
	text := "# c\nA=1\n\nB=two\n"
	if Get(text, "A") != "1" || Get(text, "B") != "two" || Get(text, "C") != "" {
		t.Fatal("get")
	}
	if Count(text) != 2 {
		t.Fatal("count")
	}
	if Get("A = 1\n", "A") != "1" {
		t.Fatal("trim")
	}
	if !Has(text, "B") || Has(text, "Z") {
		t.Fatal("has")
	}
}
