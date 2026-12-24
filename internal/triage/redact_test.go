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

func TestRedactSensitiveCases(t *testing.T) {
	cases := []struct {
		name  string
		input string
		leak  string
	}{
		{name: "dotenv", input: "DB_PASSWORD=value", leak: "value"},
		{name: "js const", input: `const dbPassword = "value"`, leak: "value"},
		{name: "json key", input: `"password": "value"`, leak: "value"},
		{name: "url creds", input: "postgres://user:value@host/db", leak: "value"},
		{name: "unterminated pem", input: "-----BEGIN RSA PRIVATE KEY-----\nMIIBogIBAAJBAL1234567890\nstillsecret", leak: "MIIBogIBAAJBAL1234567890"},
		{name: "stripe-like", input: `stripe = "value"`, leak: "value"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := Redact(tc.input)
			if strings.Contains(got, tc.leak) {
				t.Fatalf("leak %q in %q", tc.leak, got)
			}
			if !strings.Contains(got, "[REDACTED]") {
				t.Fatalf("missing redaction marker: %q", got)
			}
		})
	}
}

func TestRedactAssignmentAndKeyForms(t *testing.T) {
	fake := "Zq9x" + "Plm4" + "Rt7v"
	cases := []struct {
		name  string
		input string
		leak  string
	}{
		{name: "go short assign", input: `token := "` + fake + `"`, leak: fake},
		{name: "unquoted camel", input: "awsSecretKey = " + fake, leak: fake},
		{name: "yaml passphrase", input: "passphrase: " + fake, leak: fake},
		{name: "json api-key", input: `"api-key": "` + fake + `"`, leak: fake},
		{name: "yaml db_password", input: "db_password: " + fake, leak: fake},
		{name: "access token camel", input: `accessToken = "` + fake + `"`, leak: fake},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := Redact(tc.input)
			if strings.Contains(got, tc.leak) {
				t.Fatalf("leak in %q", got)
			}
		})
	}
}

func TestRedactKeepsComparisons(t *testing.T) {
	in := `if password == "" {`
	if got := Redact(in); got != in {
		t.Fatalf("comparison mangled: got %q want %q", got, in)
	}
}
