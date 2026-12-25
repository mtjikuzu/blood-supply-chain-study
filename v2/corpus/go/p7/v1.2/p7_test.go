package p7

import "testing"

func TestEnv(t *testing.T) {
	if Get("SC2_TEST_VAR") != "hello" || !Present("SC2_TEST_VAR") || Present("SC2_UNSET_VAR_XYZ") {
		t.Fatal("env")
	}
	if GetOr("SC2_UNSET_VAR_XYZ", "dflt") != "dflt" {
		t.Fatal("default")
	}
}
