package main

import "testing"

func TestValidateCustomPatternRejectsRedosShape(t *testing.T) {
	for _, p := range []string{`(a|a)*$`, `(a+)+b`} {
		if err := ValidateCustomPattern(p); err == nil {
			t.Fatalf("expected reject for %q", p)
		}
	}
}

func TestValidateCustomPatternAcceptsSimple(t *testing.T) {
	if err := ValidateCustomPattern(`MY\d{2}[A-Z]{4}\d{12}`); err != nil {
		t.Fatal(err)
	}
}
