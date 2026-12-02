package main

import "testing"

func TestShellMatchSpansSlashesLikePythonFnmatch(t *testing.T) {
	if !shellMatch("s3://acme-*", "s3://acme-logs/reports/q4") {
		t.Fatal("'*' must match '/', as Python fnmatch does for sanctioned locations")
	}
	if shellMatch("s3://acme-*", "s3://notacme-logs/reports") {
		t.Fatal("a different account matched")
	}
	if !shellMatch("*print to pdf*", "microsoft print to pdf") {
		t.Fatal("printer glob")
	}
	b := &Bundle{SanctionedCloud: []string{"s3://acme-*", "azblob://acmestore/*"},
		InternalDomains: []string{"ACME.example"}}
	if !b.internal("s3://acme-logs/reports/q4") {
		t.Fatal("sanctioned object path should be internal")
	}
	if b.internal("s3://notacme-logs/reports") {
		t.Fatal("unsanctioned account should be external")
	}
	if !b.internal("azblob://acmestore/cde/vault") {
		t.Fatal("nested container path should be internal")
	}
	if !b.internal("bob@acme.example") {
		t.Fatal("internal domain match should ignore the case of the configured domain")
	}
}
