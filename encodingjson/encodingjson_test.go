// Package encodingjson — internal self-test.
//
// Runs the CorpusSanity regression gate (Gates A–I) under plain `go test` so
// the encoding/json differential fuzzer is exercised on every CI run without
// requiring `-fuzz`.

package encodingjson

import "testing"

// TestCorpusSanity runs every seed + grammar-generated input through all
// encoding/json gates, plus the deterministic deep-nesting (Gate D) and
// transform DoS (Gate H) regression gates.
func TestCorpusSanity(t *testing.T) {
	CorpusSanity(t)
}
