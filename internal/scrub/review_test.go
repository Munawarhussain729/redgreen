package scrub

import (
	"strings"
	"testing"
)

func TestURLPasswordAfterPortPathURL(t *testing.T) {
	in := `{"a":"http://localhost:8080/v1/@me","b":"https://user:s3cr3tPass@db.example.com/x"}`
	for name, got := range map[string]string{"Text": Text(in), "Snippet": Snippet(in)} {
		if strings.Contains(got, "s3cr3tPass") || !strings.Contains(got, "localhost:8080/v1/@me") {
			t.Fatalf("%s: %s", name, got)
		}
	}
}

func TestOneWordSegmentDoesNotKeepASecret(t *testing.T) {
	for _, secret := range []string{
		"K9x/a3b7c9d1e2f4g6h8j0k2m4n6==",
		"myp4ssw0rd123/token456+abcDEFGH",
		"wxy/Qm5Zx9Vc1Kp4Tn8Lr3Wd6Ys0HfAaB7",
	} {
		if got := Snippet(`x "` + secret + `"`); strings.Contains(got, secret) {
			t.Errorf("kept %q", secret)
		}
	}
}
