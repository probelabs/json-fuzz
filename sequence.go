// Package jsonfuzz — multi-operation sequence fuzzer.
//
// Faithful port of FuzzSequence and its S1–S5 sequence shapes from
// buger/jsonparser's path_fuzz_test.go. Real bugs live in SEQUENCES of
// operations on shared state (state-leakage between calls, stale offsets),
// not just in single operations. This file exposes the same five sequence
// shapes as a generic RunSequence entry point against any MutatingTarget.
//
// Sequence shapes (each asserts no-panic + json.Valid + the per-shape
// invariant):
//
//   S1. Set → Get            round-trip (deeper than single-op gate)
//   S2. Delete → Get         must have mutated the data when path resolved
//   S3. Set → Set            idempotency: second Set wins
//   S4. Delete → Delete      double-delete must not corrupt
//   S5. Set → Delete → Set   full mutation cycle

package jsonfuzz

import (
	"bytes"
	"encoding/json"
	"strconv"
	"testing"
)

// RunSequence runs one multi-operation sequence against a single JSON document.
// It mirrors buger/jsonparser's FuzzSequence fuzz closure: it derives a
// deterministic RNG, picks one of the five sequence shapes (S1–S5) at random,
// and asserts the per-shape invariant.
//
// Only valid JSON + shape-matching paths are sequence-tested (invalid input
// has no defined post-condition). Empty-key paths are refused (the hazard
// class where behavior is undefined).
//
// The consumer calls this from inside f.Fuzz:
//
//	f.Fuzz(func(t *testing.T, data []byte, path []byte) {
//	    jsonfuzz.RunSequence(t, data, path, myMutatingTarget)
//	})
func RunSequence(t *testing.T, data []byte, pathBytes []byte, target MutatingTarget) {
	t.Helper()

	// Only sequence-test VALID JSON — invalid input has no defined invariant.
	if !dataValidJSON(data) {
		return
	}
	path := SplitPath(pathBytes)
	// Restrict to paths whose shape matches the data (documented-open
	// cross-type divergences are out of scope for sequence invariants).
	if !pathShapeMatchesForTarget(data, path, target) {
		return
	}
	// Refuse the empty-key hazard.
	for _, c := range path {
		if c == "" {
			return
		}
	}

	r := NewRandFromSeed(data, pathBytes)
	setVal := []byte(`42`)
	setVal2 := []byte(`99`)

	switch r.Intn(5) {
	case 0:
		// S1: Set → Get round-trip (deeper than single-op gate).
		out, ok := sequenceStep(t, target, data, "set", path, setVal)
		if !ok {
			return
		}
		assertAfterStep(t, "S1.Set", out, path, target, func(t *testing.T, state []byte) {
			got, _, _, gErr := target.Get(state, path...)
			if gErr != nil {
				return // tolerated: OOB index after append-style Set.
			}
			if bytes.Equal(got, setVal) {
				return
			}
			if gf, e1 := strconv.ParseFloat(string(got), 64); e1 == nil {
				if sf, e2 := strconv.ParseFloat(string(setVal), 64); e2 == nil && gf == sf {
					return
				}
			}
			t.Errorf("S1: Set→Get round-trip mismatch: set=%q got=%q (state=%q path=%v)",
				setVal, got, state, path)
		})

	case 1:
		// S2: Delete → Get invariant. The honest invariant is "Delete
		// mutated the data when the path existed". A REAL bug is: data
		// bytes are byte-identical AND the path originally resolved —
		// Delete was a no-op.
		out, _ := sequenceStep(t, target, data, "delete", path, nil)
		_, _, _, origErr := target.Get(data, path...)
		assertAfterStep(t, "S2.Delete", out, path, target, func(t *testing.T, state []byte) {
			if origErr != nil {
				return // Path didn't originally resolve: Delete was a no-op.
			}
			if bytes.Equal(state, data) {
				t.Errorf("S2: Delete was a no-op — state bytes identical to original "+
					"despite path resolving (state=%q path=%v orig=%q)",
					state, path, data)
			}
		})

	case 2:
		// S3: Set → Set idempotency: second value wins.
		out1, ok1 := sequenceStep(t, target, data, "set", path, setVal)
		if !ok1 {
			return
		}
		out2, ok2 := sequenceStep(t, target, out1, "set", path, setVal2)
		if !ok2 {
			return
		}
		assertAfterStep(t, "S3.SetSet", out2, path, target, func(t *testing.T, state []byte) {
			got, _, _, gErr := target.Get(state, path...)
			if gErr != nil {
				return
			}
			if bytes.Equal(got, setVal2) {
				return
			}
			if gf, e1 := strconv.ParseFloat(string(got), 64); e1 == nil {
				if sf, e2 := strconv.ParseFloat(string(setVal2), 64); e2 == nil && gf == sf {
					return
				}
			}
			t.Errorf("S3: second Set did not win: got=%q want=%q (state=%q path=%v)",
				got, setVal2, state, path)
		})

	case 3:
		// S4: Delete → Delete double-delete must not corrupt.
		out1, _ := sequenceStep(t, target, data, "delete", path, nil)
		out2, _ := sequenceStep(t, target, out1, "delete", path, nil)
		assertAfterStep(t, "S4.DeleteDelete", out2, path, target, func(t *testing.T, state []byte) {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("S4: PANIC on Get after double-delete: %v (state=%q path=%v)",
						r, state, path)
				}
			}()
			_, _, _, _ = target.Get(state, path...)
		})

	case 4:
		// S5: Set → Delete → Set full cycle.
		out1, ok1 := sequenceStep(t, target, data, "set", path, setVal)
		if !ok1 {
			return
		}
		out2, _ := sequenceStep(t, target, out1, "delete", path, nil)
		out3, ok3 := sequenceStep(t, target, out2, "set", path, setVal2)
		if !ok3 {
			return
		}
		assertAfterStep(t, "S5.SetDeleteSet", out3, path, target, func(t *testing.T, state []byte) {
			got, _, _, gErr := target.Get(state, path...)
			if gErr != nil {
				return
			}
			if bytes.Equal(got, setVal2) {
				return
			}
			if gf, e1 := strconv.ParseFloat(string(got), 64); e1 == nil {
				if sf, e2 := strconv.ParseFloat(string(setVal2), 64); e2 == nil && gf == sf {
					return
				}
			}
			t.Errorf("S5: Set→Delete→Set final Get mismatch: got=%q want=%q (state=%q path=%v)",
				got, setVal2, state, path)
		})
	}
}

// sequenceStep clones the current state, applies one mutating op, and returns
// the new state. Returns (newState, ok). ok=false means the op errored and
// the sequence should restart from a prior valid state.
func sequenceStep(t *testing.T, target MutatingTarget, state []byte, op string, path []string, val []byte) ([]byte, bool) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Errorf("PANIC in sequence step %s (NO-PANIC violation): %v state=%q path=%v",
				op, r, state, path)
		}
	}()
	clone := make([]byte, len(state))
	copy(clone, state)
	switch op {
	case "set":
		out, err := target.Set(clone, val, path...)
		if err != nil {
			return state, false
		}
		return out, true
	case "delete":
		out := target.Delete(clone, path...)
		return out, true
	}
	return state, false
}

// assertAfterStep runs the post-step invariants: no panic (caught above),
// json.Valid (when input was valid + shape matches), and the per-step
// sequence assertion (passed in as check).
func assertAfterStep(t *testing.T, label string, state []byte, path []string, target ParserTarget, check func(t *testing.T, state []byte)) {
	t.Helper()
	if len(state) == 0 {
		return
	}
	if !dataValidJSON(state) {
		t.Errorf("%s produced invalid JSON (OUTPUT-VALIDITY violation): state=%q path=%v",
			label, state, path)
		return
	}
	if check != nil {
		check(t, state)
	}
}

// dataValidJSON is a thin local wrapper.
func dataValidJSON(data []byte) bool {
	return json.Valid(data)
}
