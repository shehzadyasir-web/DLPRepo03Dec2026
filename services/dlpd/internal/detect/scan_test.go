package detect

import "testing"

func TestScanFindsTestPAN(t *testing.T) {
	ids := Scan([]byte("test PAN 4111111111111111"))
	if len(ids) < 1 {
		t.Fatalf("got %#v", ids)
	}
	found := false
	for _, id := range ids {
		if id == "credit_card" || id == "pci_card" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected credit_card in %#v", ids)
	}
}

func TestScanCleanBody(t *testing.T) {
	if len(Scan([]byte("hello world"))) != 0 {
		t.Fatal("expected no findings")
	}
}
