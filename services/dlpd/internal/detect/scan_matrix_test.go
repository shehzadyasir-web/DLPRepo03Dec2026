package detect

import "testing"

func TestScanMatrixAWSGitHubPAN(t *testing.T) {
	cases := []struct {
		body string
		want string
	}{
		{"test PAN 4111111111111111", "credit_card"},
		{"AKIAIOSFODNN7EXAMPLE", "credentials"},
		{"ghp_1234567890abcdefghijklmnopqrstuvwxyz1234", "github_token"},
	}
	for _, tc := range cases {
		ids := Scan([]byte(tc.body))
		ok := false
		for _, id := range ids {
			if id == tc.want {
				ok = true
				break
			}
		}
		if !ok {
			t.Fatalf("body %q got %#v want %q", tc.body, ids, tc.want)
		}
	}
}
