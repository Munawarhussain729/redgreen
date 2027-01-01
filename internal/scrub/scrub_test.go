package scrub

import (
	"strings"
	"testing"
)

// Fake credentials are joined from pieces so no literal secret sits in
// the source tree.
var (
	fakeAWS     = "AKIA" + "IOSFODNN7" + "EXAMPLE"
	fakeGHPAT   = "ghp_" + "9xK2mQ7vLp4RtZ8wYc3HnB6dFg1JsE0aUi5o"
	fakeAPIVal  = "q8Zt" + "Xw3LmVb" + "R7kePd2Yc"
	fakeJWT     = "eyJ" + "hbGciOiJIUzI1NiJ9" + "." + "eyJzdWIiOiIxMjM0NTY3" + "." + "SflKxwRJSMeKKF2QT4fw"
	fakeDBPass  = "hunter" + "2" + "Swordfish9"
	fakeBareTok = "Zk4" + "Pq8Rw2Lm" + "Vb7Nx3Ty9Hc" + "Jd5Fs1"
)

func TestTextRemovesLabelledValues(t *testing.T) {
	cases := map[string]string{
		`password = "` + fakeDBPass + `"`:      `password = "` + Placeholder + `"`,
		`api_key: '` + fakeAPIVal + `'`:        `api_key: '` + Placeholder + `'`,
		`"token": "` + fakeAPIVal + `"`:        `"token": "` + Placeholder + `"`,
		`client_secret=` + fakeAPIVal:          `client_secret=` + Placeholder,
		`postgres://app:` + fakeDBPass + `@db`: `postgres://app:` + Placeholder + `@db`,
	}
	for in, want := range cases {
		if got := Text(in); got != want {
			t.Errorf("Text(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestTextRemovesVendorShapes(t *testing.T) {
	for _, secret := range []string{fakeAWS, fakeGHPAT, fakeJWT} {
		in := "found " + secret + " in config"
		got := Text(in)
		if strings.Contains(got, secret) {
			t.Errorf("Text kept vendor token %q: %q", secret, got)
		}
	}
}

func TestSnippetRemovesBareHighEntropyToken(t *testing.T) {
	in := `const blob = "` + fakeBareTok + `"`
	got := Snippet(in)
	if strings.Contains(got, fakeBareTok) {
		t.Fatalf("Snippet kept bare token: %q", got)
	}
}

func TestSnippetKeepsCodeAndIdentifiers(t *testing.T) {
	for _, in := range []string{
		`client = Client(timeout=30)`,
		`fmt.Sprintf("%s", userName)`,
		`os.environ["API_KEY"]`,
		`some_long_identifier_name_here`,
	} {
		if got := Snippet(in); got != in {
			t.Errorf("Snippet(%q) = %q, want unchanged", in, got)
		}
	}
}

func TestMessageKeepsDependencyPackage(t *testing.T) {
	in := "Package 'github.com/aws/aws-sdk-go-v2/service/s3@v1.2.3' is vulnerable"
	if got := Message(in); got != in {
		t.Fatalf("Message changed a dependency message: %q", got)
	}
}

func TestTextIsIdempotent(t *testing.T) {
	in := `password = "` + fakeDBPass + `" and ` + fakeAWS
	once := Snippet(in)
	if twice := Snippet(once); twice != once {
		t.Fatalf("second pass changed output: %q -> %q", once, twice)
	}
}

func TestEmptyStaysEmpty(t *testing.T) {
	if Text("") != "" || Snippet("") != "" || Message("") != "" {
		t.Fatal("empty input must stay empty")
	}
}

func TestTextRemovesURLPasswordWithAt(t *testing.T) {
	pw := "hunter" + "2@" + "Swordfish9"
	in := "postgres://app:" + pw + "@db.internal/app"
	want := "postgres://app:" + Placeholder + "@db.internal/app"
	if got := Text(in); got != want {
		t.Fatalf("Text(%q) = %q, want %q", in, got, want)
	}
}

func TestTextRemovesUnlabelledBase64(t *testing.T) {
	// standard base64 with '+' and '=' padding: a value no label names
	secret := "Qz8kP2mLx9Vb" + "+Rt7wNc4/Hj0" + "Yd6Kq1Sa5Fe3" + "Gu8Io="
	for _, in := range []string{
		"blob " + secret,
		`"data": "` + secret + `"`,
	} {
		got := Text(in)
		if strings.Contains(got, secret) || strings.Contains(got, "Qz8kP2mLx9Vb") {
			t.Fatalf("Text kept unlabelled base64: %q", got)
		}
	}
}

func TestTextKeepsPathsAndHashes(t *testing.T) {
	for _, in := range []string{
		"github.com/Munawarhussain729/redgreen/internal/scrub/scrub_test.go",
		"9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
		"Package 'github.com/aws/aws-sdk-go-v2/service/s3@v1.2.3' is vulnerable",
		"version 1.0.0+20130313144700 released",
	} {
		if got := Text(in); got != in {
			t.Errorf("Text(%q) = %q, want unchanged", in, got)
		}
	}
}

func TestTextRemovesSlashBase64WithoutPadding(t *testing.T) {
	// base64 with an unencoded '/' and no '+' or '=' padding
	secret := "b7/Q2m5Zx9Vc1Kp4Tn8Lr3Wd6Ys0HfA"
	for _, in := range []string{
		"found " + secret + " in evidence",
		`"data": "` + secret + `"`,
	} {
		if got := Text(in); strings.Contains(got, secret) {
			t.Errorf("Text kept slash base64: %q", got)
		}
	}
}

func TestTextRemovesURLPasswordWithSlash(t *testing.T) {
	in := "postgres://app:pa/ss9Qz@db.example.invalid/x"
	want := "postgres://app:" + Placeholder + "@db.example.invalid/x"
	if got := Text(in); got != want {
		t.Errorf("Text(%q) = %q, want %q", in, got, want)
	}
	if got := Snippet(in); got != want {
		t.Errorf("Snippet(%q) = %q, want %q", in, got, want)
	}
}

func TestTextKeepsPathsPackagesAndPorts(t *testing.T) {
	for _, in := range []string{
		"/Users/mac/Projects/redgreen/internal/scrub/scrub.go",
		"internal/sandbox/args.go:42 uses installRunArgs",
		"github.com/aws/aws-sdk-go-v2/service/s3",
		"golang.org/x/net/html/atom",
		"node_modules/@babel/core/lib/index.js",
		"@types/node/v18/index.d.ts",
		"Package '@scope/pkg@1.2.3' is vulnerable",
		"http://localhost:8080/v1/users/@me",
		"https://example.com:443/@scope/pkg",
	} {
		if got := Text(in); got != in {
			t.Errorf("Text(%q) = %q, want unchanged", in, got)
		}
		if got := Snippet(in); got != in {
			t.Errorf("Snippet(%q) = %q, want unchanged", in, got)
		}
	}
}

func TestSnippetStillRemovesLowerCaseBareToken(t *testing.T) {
	in := `const blob = "zk4pq8rw2lmvb7nx3ty9hcjd5fs1"`
	if got := Snippet(in); strings.Contains(got, "zk4pq8rw2lmvb7nx3ty9hcjd5fs1") {
		t.Fatalf("Snippet kept lower-case token: %q", got)
	}
}
