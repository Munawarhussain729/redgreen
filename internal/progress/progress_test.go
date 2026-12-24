package progress

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"
)

type buf struct {
	mu sync.Mutex
	b  strings.Builder
}

func (b *buf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *buf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

func TestStepReportsStartHeartbeatAndEnd(t *testing.T) {
	var w buf
	every = 5 * time.Millisecond
	done := Start(With(context.Background(), &w), "scan: trivy")
	for i := 0; i < 200 && !strings.Contains(w.String(), "still running"); i++ {
		time.Sleep(5 * time.Millisecond)
	}
	done("done")
	out := w.String()
	for _, want := range []string{"scan: trivy...\n", "scan: trivy still running (", "scan: trivy done ("} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in %q", want, out)
		}
	}
	time.Sleep(20 * time.Millisecond)
	if w.String() != out {
		t.Error("kept writing after done")
	}
}

func TestSilentWithoutWriter(t *testing.T) {
	Start(context.Background(), "x")("done")
}
