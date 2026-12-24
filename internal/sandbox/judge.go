package sandbox

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"

	"github.com/Munawarhussain729/redgreen/internal/proof"
)

// Response is one HTTP reply as the probe saw it.
type Response struct {
	Status int    `json:"status,omitempty"`
	Body   string `json:"body,omitempty"`
	Error  string `json:"error,omitempty"`
}

// Observation is everything the probe measured for one replayed write.
type Observation struct {
	Ready  bool     `json:"ready"`
	Error  string   `json:"error,omitempty"` // the sandbox itself failed
	Before Response `json:"before"`          // read-back before the write
	Write  Response `json:"write"`
	After  Response `json:"after"` // read-back after the write
}

// Judge turns an observation into a verdict. Only an accepted write whose
// read-back changes is confirmed. A 2xx alone is not proof, because the
// status says nothing about whether data moved. A rejected request is also
// not proof of safety: it says the route refused this request, nothing more.
func Judge(o Observation) (proof.Verdict, string) {
	switch {
	case o.Error != "":
		return proof.VerdictInconclusive, "sandbox error: " + o.Error
	case !o.Ready:
		return proof.VerdictInconclusive, "the app did not answer on port 3000 within the wait; nothing was replayed"
	case o.Before.Error != "" || o.After.Error != "":
		return proof.VerdictInconclusive, "read-back request failed; the write cannot be checked"
	case o.Write.Error != "":
		return proof.VerdictInconclusive, "write request failed: " + o.Write.Error
	case o.Write.Status < 200 || o.Write.Status > 299:
		return proof.VerdictInconclusive, fmt.Sprintf("write rejected with %d; this does not show the route is protected in general", o.Write.Status)
	case o.Before.Status == o.After.Status && o.Before.Body == o.After.Body:
		return proof.VerdictInconclusive, fmt.Sprintf("write returned %d but the read-back did not change, so no accepted write was observed", o.Write.Status)
	}
	return proof.VerdictConfirmed, fmt.Sprintf(
		"unauthenticated write returned %d and the read-back changed (sha256 before %s, after %s); the write was accepted",
		o.Write.Status, digest(o.Before), digest(o.After))
}

func digest(r Response) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%d\n%s", r.Status, r.Body)))
	return hex.EncodeToString(sum[:])[:12]
}
