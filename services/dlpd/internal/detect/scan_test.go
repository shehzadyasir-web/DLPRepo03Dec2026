package detect

import "testing"

func TestScanFindsTestPAN(t *testing.T) {
	ids := Scan([]byte("test PAN 4111111111111111"))
	if len(ids) != 1 || ids[0] != "credit_card" {
		t.Fatalf("got %#v", ids)
	}
}

func TestScanCleanBody(t *testing.T) {
	if len(Scan([]byte("hello world"))) != 0 {
		t.Fatal("expected no findings")
	}
}
