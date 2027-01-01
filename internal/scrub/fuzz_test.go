package scrub

import "testing"

func FuzzText(f *testing.F) {
	f.Add("aws_secret_access_key = \"abc+def/ghi==\"")
	f.Add("https://user:pass@example.com/path")
	f.Add("-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----")
	f.Fuzz(func(t *testing.T, s string) {
		_ = Text(s)
	})
}

func FuzzSnippet(f *testing.F) {
	f.Add("token = \"ghp_0123456789abcdefghijklmnopqrstuvwxyz\"")
	f.Fuzz(func(t *testing.T, s string) {
		_ = Snippet(s)
	})
}

func FuzzMessage(f *testing.F) {
	f.Add("leaked \"Zm9vYmFyYmF6+/==\" in config")
	f.Fuzz(func(t *testing.T, s string) {
		_ = Message(s)
	})
}

func FuzzLine(f *testing.F) {
	f.Add("password: hunter2")
	f.Fuzz(func(t *testing.T, s string) {
		_ = Line(s)
	})
}
