package main

import "testing"

func TestBuildWfpIsolationPlan(t *testing.T) {
	plan := BuildWfpIsolationPlan([]string{"10.0.0.5", " dlp.example ", "10.0.0.5"}, "inc-1")
	if len(plan.Allows) != 2 {
		t.Fatalf("allows=%d want 2", len(plan.Allows))
	}
	if plan.Allows[0].RemoteAddr != "10.0.0.5" || plan.Allows[1].RemoteAddr != "dlp.example" {
		t.Fatalf("unexpected %+v", plan.Allows)
	}
	if plan.Block == "" || plan.Sublayer == "" {
		t.Fatal("missing labels")
	}
}
