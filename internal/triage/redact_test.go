package triage

import (
	"strings"
	"testing"
)

func TestRedactSecretPatterns(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{
			name:  "key value",
			input: "api_key=supersecretvalue1234567890",
			want:  "[REDACTED]",
		},
		{
			name:  "password",
			input: "password: hunter2",
			want:  "[REDACTED]",
		},
		{
			name:  "aws key",
			input: "leaked AKIAIOSFODNN7EXAMPLE in config",
			want:  "[REDACTED]",
		},
		{
			name:  "github token",
			input: "token ghp_abcdefghijklmnopqrstuvwxyz1234567890",
			want:  "[REDACTED]",
		},
		{
			name:  "bearer token",
			input: "Authorization: Bearer abc.def.ghi-123",
			want:  "Authorization: Bearer [REDACTED]",
		},
		{
			name:  "long opaque token",
			input: "value=Q1w2e3r4t5y6u7i8o9p0Q1w2e3r4t5y6u7i8o9p0",
			want:  "[REDACTED]",
		},
		{
			name:  "keeps normal text",
			input: "read config from server port 8080",
			want:  "read config from server port 8080",
		},
		{
			name:  "keeps short identifier",
			input: "function buildPrompt",
			want:  "function buildPrompt",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Redact(tt.input)
			if tt.want == "[REDACTED]" {
				if !strings.Contains(got, "[REDACTED]") {
					t.Fatalf("expected redaction, got %q", got)
				}
				// For value/key patterns, make sure the secret portion is gone.
				switch tt.name {
				case "key value":
					if strings.Contains(got, "supersecretvalue1234567890") {
						t.Fatalf("secret leaked: %q", got)
					}
				case "password":
					if strings.Contains(got, "hunter2") {
						t.Fatalf("secret leaked: %q", got)
					}
				case "aws key":
					if strings.Contains(got, "AKIAIOSFODNN7EXAMPLE") {
						t.Fatalf("secret leaked: %q", got)
					}
				case "github token":
					if strings.Contains(got, "ghp_abcdefghijklmnopqrstuvwxyz1234567890") {
						t.Fatalf("secret leaked: %q", got)
					}
				case "long opaque token":
					if strings.Contains(got, "Q1w2e3r4t5y6u7i8o9p0") {
						t.Fatalf("secret leaked: %q", got)
					}
				}
				return
			}
			if got != tt.want {
				t.Fatalf("got %q want %q", got, tt.want)
			}
		})
	}
}

func TestRedactEmpty(t *testing.T) {
	if got := Redact(""); got != "" {
		t.Fatalf("got %q", got)
	}
}

func TestRedactMultilineAndQuotedSecrets(t *testing.T) {
	privateKey := "-----BEGIN RSA PRIVATE KEY-----\nMIIBogIBAAJBAL1234567890\n-----END RSA PRIVATE KEY-----"
	got := Redact("key=" + privateKey)
	if strings.Contains(got, "MIIBogIBAAJBAL1234567890") || strings.Contains(got, "BEGIN RSA PRIVATE KEY") {
		t.Fatalf("private key leaked: %q", got)
	}

	got = Redact(`password = "hunter2secret"`)
	if strings.Contains(got, "hunter2secret") {
		t.Fatalf("quoted secret leaked: %q", got)
	}
}
