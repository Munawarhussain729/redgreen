package triage

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Munawarhussain729/redgreen/internal/finding"
)

func TestSourceContextGoEnclosingFunction(t *testing.T) {
	dir := t.TempDir()
	src := `package p

func other() {
	secret := "nope"
}

func target() {
	token := "AKIAIOSFODNN7EXAMPLE"
	call(token)
}
`
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	got := SourceContext(dir, finding.Finding{Location: finding.Location{Path: "main.go", StartLine: 8}})
	if !strings.Contains(got, "func target()") {
		t.Fatalf("missing function: %q", got)
	}
	if strings.Contains(got, "func other()") {
		t.Fatalf("included wrong function: %q", got)
	}
	if strings.Contains(got, "AKIAIOSFODNN7EXAMPLE") {
		t.Fatalf("secret leaked: %q", got)
	}
	if !strings.Contains(got, "[REDACTED]") {
		t.Fatalf("expected redaction: %q", got)
	}
}

func TestSourceContextJSEnclosingFunction(t *testing.T) {
	dir := t.TempDir()
	src := `function before() {
  return 1;
}

export async function handle(req) {
  const key = "ghp_abcdefghijklmnopqrstuvwxyz1234567890";
  return key;
}
`
	if err := os.WriteFile(filepath.Join(dir, "app.ts"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	got := SourceContext(dir, finding.Finding{Location: finding.Location{Path: "app.ts", StartLine: 6}})
	if !strings.Contains(got, "function handle") {
		t.Fatalf("missing function: %q", got)
	}
	if strings.Contains(got, "ghp_abcdefghijklmnopqrstuvwxyz1234567890") {
		t.Fatalf("secret leaked: %q", got)
	}
}

func TestSourceContextPythonEnclosingFunction(t *testing.T) {
	dir := t.TempDir()
	src := `def first():
    return 1

def second():
    password = "hunter2secret"
    return password
`
	if err := os.WriteFile(filepath.Join(dir, "app.py"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	got := SourceContext(dir, finding.Finding{Location: finding.Location{Path: "app.py", StartLine: 5}})
	if !strings.Contains(got, "def second") {
		t.Fatalf("missing function: %q", got)
	}
	if strings.Contains(got, "hunter2secret") {
		t.Fatalf("secret leaked: %q", got)
	}
}

func TestSourceContextFallsBackToWindow(t *testing.T) {
	dir := t.TempDir()
	src := "line1\nline2\nline3\nline4\nline5\n"
	if err := os.WriteFile(filepath.Join(dir, "data.txt"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	got := SourceContext(dir, finding.Finding{Location: finding.Location{Path: "data.txt", StartLine: 3}})
	if !strings.Contains(got, "line2") || !strings.Contains(got, "line4") {
		t.Fatalf("expected window: %q", got)
	}
}

func TestSourceContextCapsSize(t *testing.T) {
	dir := t.TempDir()
	var b strings.Builder
	b.WriteString("func big() {\n")
	for i := 0; i < 500; i++ {
		b.WriteString("  x := \"line\"\n")
	}
	b.WriteString("}\n")
	if err := os.WriteFile(filepath.Join(dir, "big.go"), []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	got := SourceContext(dir, finding.Finding{Location: finding.Location{Path: "big.go", StartLine: 200}})
	if len(got) > 4096 {
		t.Fatalf("context too large: %d", len(got))
	}
	if got == "" {
		t.Fatal("expected context")
	}
}

func TestSourceContextRejectsPathEscape(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	secret := "TOPSECRET_OUTSIDE"
	if err := os.WriteFile(filepath.Join(outside, "secrets.go"), []byte("package p\nconst x = \""+secret+"\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := SourceContext(root, finding.Finding{Location: finding.Location{Path: "../secrets.go", StartLine: 2}}); got != "" {
		t.Fatalf("expected empty context, got %q", got)
	}
	if got := SourceContext(root, finding.Finding{Location: finding.Location{Path: filepath.Join(outside, "secrets.go"), StartLine: 2}}); got != "" {
		t.Fatalf("expected empty context for abs path, got %q", got)
	}
}

func TestSourceContextRejectsSymlink(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	target := filepath.Join(outside, "secrets.go")
	if err := os.WriteFile(target, []byte("package p\nconst token = \"AKIAIOSFODNN7EXAMPLE\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(root, "link.go")); err != nil {
		t.Fatal(err)
	}
	if got := SourceContext(root, finding.Finding{Location: finding.Location{Path: "link.go", StartLine: 2}}); got != "" {
		t.Fatalf("expected empty context for symlink, got %q", got)
	}
}

func TestSourceContextSkipsSecretFilesAndSecretFindings(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("DB_PASSWORD=supersecret\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := SourceContext(dir, finding.Finding{Location: finding.Location{Path: ".env", StartLine: 1}}); got != "" {
		t.Fatalf("expected no slice for env file: %q", got)
	}
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte("package p\nconst dbPassword = \"supersecret\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := SourceContext(dir, finding.Finding{Tool: "gitleaks", RuleID: "generic-api-key", Location: finding.Location{Path: "main.go", StartLine: 2}}); got != "" {
		t.Fatalf("expected no slice for secret finding: %q", got)
	}
}

func TestSourceContextMasksOtherSecretFindingLines(t *testing.T) {
	dir := t.TempDir()
	src := "package p\n\nfunc demo() {\n  a := 1\n  token := \"AKIAIOSFODNN7EXAMPLE\"\n  b := 2\n}\n"
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	got := SourceContextWithFindings(dir, finding.Finding{Tool: "semgrep", RuleID: "x", Location: finding.Location{Path: "main.go", StartLine: 4}}, []finding.Finding{
		{Tool: "gitleaks", RuleID: "aws", Location: finding.Location{Path: "main.go", StartLine: 5}},
	})
	if strings.Contains(got, "AKIAIOSFODNN7EXAMPLE") {
		t.Fatalf("other secret line leaked: %q", got)
	}
	if !strings.Contains(got, "a := 1") {
		t.Fatalf("expected context around finding: %q", got)
	}
	if !strings.Contains(got, "[REDACTED]") {
		t.Fatalf("expected masked line: %q", got)
	}
}

func TestSourceContextMasksHighEntropyLiteralsButKeepsMessages(t *testing.T) {
	dir := t.TempDir()
	src := "package p\n\nfunc demo() {\n  msg := \"hello world\"\n  q := \"SELECT * FROM users WHERE id = 1\"\n  key := \"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\"\n}\n"
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	got := SourceContext(dir, finding.Finding{Tool: "semgrep", RuleID: "x", Location: finding.Location{Path: "main.go", StartLine: 4}})
	if !strings.Contains(got, "hello world") {
		t.Fatalf("ordinary message lost: %q", got)
	}
	if !strings.Contains(got, "SELECT * FROM users WHERE id = 1") {
		t.Fatalf("sql lost: %q", got)
	}
	if strings.Contains(got, "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY") {
		t.Fatalf("high-entropy literal leaked: %q", got)
	}
}

func TestSourceContextSkipsCredentialAndKeyFiles(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"id_rsa", "credentials", "server.pem", "tls.key", ".env.production", "db-secrets.yaml"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("line1\nline2\nline3\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if got := SourceContext(dir, finding.Finding{Tool: "semgrep", RuleID: "x", Location: finding.Location{Path: name, StartLine: 2}}); got != "" {
			t.Fatalf("expected no slice for %s: %q", name, got)
		}
	}
}

func TestSourceContextRedactsPEMSpanningWindowStart(t *testing.T) {
	dir := t.TempDir()
	var b strings.Builder
	b.WriteString("-----BEGIN RSA PRIVATE KEY-----\n")
	for i := 0; i < 47; i++ {
		b.WriteString("MIIBogIBAAJBAL1234567890\n")
	}
	b.WriteString("-----END RSA PRIVATE KEY-----\n")
	for i := 0; i < 10; i++ {
		b.WriteString("func f() {}\n")
	}
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	got := SourceContext(dir, finding.Finding{Tool: "semgrep", RuleID: "x", Location: finding.Location{Path: "main.go", StartLine: 52}})
	if strings.Contains(got, "MIIBogIBAAJBAL1234567890") {
		t.Fatalf("key body leaked into window: %q", got)
	}
	if !strings.Contains(got, "52: ") {
		t.Fatalf("line numbers not kept: %q", got)
	}
}

func TestSourceContextKeepsReadableMessagesAndMasksLongLiterals(t *testing.T) {
	dir := t.TempDir()
	src := "package p\n\nfunc demo() {\n  msg := \"retry after 30 seconds (attempt 3/5)\"\n  pad := \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\n  x := \"abc\"; key := \"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\"\n}\n"
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	got := SourceContext(dir, finding.Finding{Tool: "semgrep", RuleID: "x", Location: finding.Location{Path: "main.go", StartLine: 4}})
	if !strings.Contains(got, "retry after 30 seconds (attempt 3/5)") {
		t.Fatalf("readable message lost: %q", got)
	}
	if strings.Contains(got, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") {
		t.Fatalf("long literal kept: %q", got)
	}
	if strings.Contains(got, "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY") {
		t.Fatalf("entropy literal kept on a redacted line: %q", got)
	}
}
