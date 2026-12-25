package p6

import "testing"

func TestConfig(t *testing.T) {
	p := "/workspace/blood-supply-chain-study/v2/corpus/fixtures/config.txt"
	if CountKeys(p) != 3 {
		t.Fatal("count")
	}
	if Get(p, "mode") != "test" {
		t.Fatal("mode")
	}
	if Get(p, "name") != "pilot" || Get(p, "missing") != "" {
		t.Fatal("get")
	}
	if Get("/workspace/blood-supply-chain-study/v2/corpus/fixtures/does_not_exist.txt", "name") != "" {
		t.Fatal("missing file")
	}
}
