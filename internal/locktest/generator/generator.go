// Package generator builds red-to-green regression tests from a proof's
// reproducer. Every generator emits a small shell script that reads the
// project files directly, so the test needs neither redgreen nor a network.
package generator

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/Munawarhussain729/redgreen/internal/finding"
	"github.com/Munawarhussain729/redgreen/internal/locktest"
	"github.com/Munawarhussain729/redgreen/internal/proof"
)

// Registry dispatches a reproducer to the generator for its kind.
type Registry struct {
	generators []locktest.Generator
}

func New() *Registry {
	return &Registry{generators: []locktest.Generator{
		secretRegex{},
		depVersion{},
		pattern{},
		configGen{},
	}}
}

func (r *Registry) Add(g locktest.Generator) {
	r.generators = append(r.generators, g)
}

func (r *Registry) For(repro proof.Reproducer) (locktest.Generator, error) {
	for _, g := range r.generators {
		if g.Supports(repro) {
			return g, nil
		}
	}
	return nil, fmt.Errorf("no generator for reproducer kind %q", repro.Kind)
}

// Kinds returns the supported reproducer kinds in a stable order.
func (r *Registry) Kinds() []string {
	out := make([]string, 0, len(r.generators))
	for _, g := range r.generators {
		for _, k := range kindsOf(g) {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

func kindsOf(g locktest.Generator) []string {
	for _, kind := range []string{"secret-regex", "dep-version", "pattern", "config"} {
		probe := proof.Reproducer{Kind: kind}
		if g.Supports(probe) {
			return []string{kind}
		}
	}
	return nil
}

// Generate is a convenience wrapper around the matching generator.
func (r *Registry) Generate(ctx context.Context, dir string, f finding.Finding, res proof.Result) (locktest.Test, error) {
	if res.Reproducer == nil {
		return locktest.Test{}, fmt.Errorf("finding %s: no reproducer", f.ID)
	}
	g, err := r.For(*res.Reproducer)
	if err != nil {
		return locktest.Test{}, fmt.Errorf("finding %s: %w", f.ID, err)
	}
	return g.Generate(ctx, dir, f, res)
}

// testName keeps generated file paths short and readable.
func testName(f finding.Finding, kind string) string {
	id := strings.TrimSpace(f.ID)
	if id == "" {
		id = "finding"
	}
	var b strings.Builder
	last := '-'
	for _, r := range id {
		ok := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_'
		if !ok {
			r = '-'
		}
		if r == '-' && last == '-' {
			continue
		}
		b.WriteRune(r)
		last = r
	}
	name := strings.Trim(b.String(), "-")
	if name == "" {
		name = "finding"
	}
	return ".redgreen/tests/" + name + "-" + kind + ".sh"
}

func runCmd(t locktest.Test) []string {
	return []string{"sh", t.Path}
}
