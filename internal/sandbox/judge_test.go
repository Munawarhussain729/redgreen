package sandbox

import (
	"strings"
	"testing"

	"github.com/Munawarhussain729/redgreen/internal/proof"
)

func okObs() Observation {
	return Observation{
		Ready:  true,
		Before: Response{Status: 200, Body: `{"id":1}`},
		Write:  Response{Status: 204},
		After:  Response{Status: 404, Body: `{"error":"gone"}`},
	}
}

func TestJudge(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(*Observation)
		verdict proof.Verdict
		want    string
	}{
		{"accepted and observed", func(*Observation) {}, proof.VerdictConfirmed, "returned 204"},
		{"not ready", func(o *Observation) { o.Ready = false }, proof.VerdictInconclusive, "did not answer"},
		{"sandbox error", func(o *Observation) { o.Error = "probe exited 1" }, proof.VerdictInconclusive, "probe exited 1"},
		{"read-back failed", func(o *Observation) { o.Before.Error = "ECONNRESET" }, proof.VerdictInconclusive, "read-back"},
		{"write transport error", func(o *Observation) { o.Write.Error = "timeout" }, proof.VerdictInconclusive, "write request failed"},
		{"rejected 401", func(o *Observation) { o.Write = Response{Status: 401} }, proof.VerdictInconclusive, "rejected with 401"},
		{"rejected 403 is not safe", func(o *Observation) { o.Write = Response{Status: 403} }, proof.VerdictInconclusive, "does not show"},
		{"2xx but nothing changed", func(o *Observation) { o.After = o.Before }, proof.VerdictInconclusive, "no accepted write was observed"},
		{"2xx changed only in body", func(o *Observation) { o.After = Response{Status: 200, Body: `{"id":2}`} }, proof.VerdictConfirmed, "returned 204"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			o := okObs()
			c.mutate(&o)
			v, ev := Judge(o)
			if v != c.verdict {
				t.Fatalf("verdict = %s, want %s (evidence %q)", v, c.verdict, ev)
			}
			if !strings.Contains(ev, c.want) {
				t.Fatalf("evidence %q does not contain %q", ev, c.want)
			}
		})
	}
}

// A confirmed verdict must name the request and the observed change, so a
// reader can see what was treated as proof.
func TestJudgeConfirmedEvidenceNamesRequestAndChange(t *testing.T) {
	v, ev := Judge(okObs())
	if v != proof.VerdictConfirmed {
		t.Fatalf("verdict = %s", v)
	}
	for _, want := range []string{"unauthenticated", "read-back changed", "sha256"} {
		if !strings.Contains(ev, want) {
			t.Fatalf("evidence %q lacks %q", ev, want)
		}
	}
}
