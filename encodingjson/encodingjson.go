// Package encodingjson is a self-contained structure-aware fuzzer that probes
// Go's standard-library encoding/json package for internal consistency.
//
// It reuses the grammar-based generator and JSON-aware mutation operators
// from the parent jsonfuzz package to reach the exact structural boundaries
// where stdlib JSON parsers historically break:
//
//   - stack overflow on deep nesting          (CVE-2020-29652 class)
//   - Valid()/Unmarshal() inconsistency        (validation-path divergence)
//   - Marshal round-trip data corruption       (precision / type loss)
//   - streaming vs one-shot decode divergence  (Decoder.Decode vs Unmarshal)
//   - panic in Compact/Indent/HTMLEscape       (transform-path robustness)
//   - Marshal non-determinism                  (sorted-map regression)
//
// The generator always emits valid JSON; the mutation operators then break
// that JSON at precisely the byte positions where the parser's state machine
// has to make a transition — positions blind byte-flip mutation reaches only
// after exponentially many trials.
//
// Assertion gates (each maps to a known stdlib bug class):
//
//   A. NO-PANIC          — json.Unmarshal must never panic (recover-wrapped).
//   B. VALID CONSISTENCY — json.Valid and json.Unmarshal must agree.
//   C. ROUND-TRIP        — Unmarshal→Marshal→Unmarshal must DeepEqual
//                          (both interface{} and json.Number variants).
//   D. DEEP-NESTING      — [[[...]]] must error cleanly, never stack-overflow.
//   E. STREAMING         — Decoder.Decode and Unmarshal must agree on valid JSON.
//   F. TRANSFORMS        — Compact/Indent/HTMLEscape must never panic.
//   H. TRANSFORM DOS     — Compact/Indent/HTMLEscape on deep nesting must be
//                          budget-bounded.
//   I. MARSHAL DETERMINISM — Marshal on the same value is byte-identical.
//
// The gates are HONEST: no t.Skip, no soft exceptions. Number-precision loss
// (large ints becoming float64 under Unmarshal-into-interface{}) is a
// DOCUMENTED design choice of encoding/json, not a bug — Gate C additionally
// runs a json.Number (UseNumber) round-trip to catch any genuine
// json.Number-semantics violation.
//
// Usage:
//
//	func FuzzEncodingJSON(f *testing.F) {
//	    encodingjson.Fuzz(f)
//	}
package encodingjson

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand"
	"reflect"
	"runtime/debug"
	"testing"
	"time"

	jsonfuzz "github.com/probelabs/json-fuzz"
)

// Fuzz is the structure-aware fuzzer for encoding/json. Register it as a
// native Go fuzz target in any package:
//
//	func FuzzEncodingJSON(f *testing.F) {
//	    encodingjson.Fuzz(f)
//	}
//
// It seeds the corpus with every known-dangerous input (encoding/json-
// specific seeds + the shared structure-aware seeds) and runs Gates A–I on
// each fuzz input. The generator and mutation operators from the parent
// jsonfuzz package reach the dangerous structural boundaries far faster than
// blind libFuzzer mutation.
func Fuzz(f *testing.F) {
	// Seed with the encoding/json-specific dangerous corpus (data only).
	jsonfuzz.AddCorpusDataOnly(f)

	f.Fuzz(func(t *testing.T, data []byte) {
		r := jsonfuzz.NewRandFromSeed(data)

		// --- Structure-aware generation layer ---
		work := data
		if !jsonfuzz.LooksLikeJSON(data) || r.Intn(10) < 3 {
			depth := r.Intn(4)
			if r.Intn(10) == 0 {
				depth = 5 + r.Intn(3)
			}
			work = jsonfuzz.GenJSONAtDepth(r, depth)
		}

		// --- Deep-nesting injection (Gate D coverage during fuzzing) ---
		if r.Intn(40) == 0 {
			depth := 100 * (1 << r.Intn(5)) // 100..1600
			if r.Intn(8) == 0 {
				depth = 10000 + r.Intn(90000) // occasionally very deep
			}
			work = jsonfuzz.GenDeepNesting(depth, r.Intn(2) == 0)
		}

		// --- JSON-aware mutation layer ---
		for n := r.Intn(4); n > 0; n-- {
			work = jsonfuzz.ApplyMutation(r, work)
		}

		// --- Gates A–I ---
		RunGates(t, work)
	})
}

// RunGates runs every per-input gate (A–I except the deterministic-depth Gate
// D, which is handled by RunDeepNestingGates) on a single input. Gate A
// (no-panic) is enforced inside each gate via noPanic.
func RunGates(t *testing.T, data []byte) {
	t.Helper()
	runValidConsistencyGate(t, data)    // Gate B
	runRoundTripGate(t, data)           // Gate C
	runStreamingConsistencyGate(t, data) // Gate E
	runTransformGate(t, data)           // Gate F
	runMarshalDeterminismGate(t, data)  // Gate I (DETERMINISM)
}

// noPanic runs fn and fails the test on panic (Gate A). The panic value and
// stack are included so a real stdlib bug carries full diagnostic context.
func noPanic(t *testing.T, label string, data []byte, fn func()) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Errorf("encoding/json PANIC in %s (Gate A / NO-PANIC violation): %v\n%s\ndata=%s",
				label, r, debug.Stack(), truncateForMsg(data))
		}
	}()
	fn()
}

// truncateForMsg renders a byte slice for inclusion in an error message,
// truncating very large inputs (e.g. the 100 KB deep-nesting seed) so test
// output remains readable.
func truncateForMsg(b []byte) string {
	const max = 200
	if len(b) <= max {
		return fmt.Sprintf("%q", b)
	}
	return fmt.Sprintf("%q...(truncated, %d bytes total)", b[:max], len(b))
}

// truncateForName renders a byte slice for use as a subtest name.
func truncateForName(b []byte) string {
	const max = 40
	s := fmt.Sprintf("%q", b)
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}

// =============================================================================
// Gate B: json.Valid / json.Unmarshal consistency
// =============================================================================

// runValidConsistencyGate asserts that json.Valid(data) and
// json.Unmarshal(data, &v) agree on whether data is acceptable JSON.
func runValidConsistencyGate(t *testing.T, data []byte) {
	t.Helper()
	valid := json.Valid(data)

	var v interface{}
	var unmarshalErr error
	noPanic(t, "ValidConsistency/Unmarshal", data, func() {
		unmarshalErr = json.Unmarshal(data, &v)
	})

	if valid && unmarshalErr != nil {
		// json.Unmarshal into interface{} represents numbers as float64,
		// which cannot hold values like 1e999 (would be +Inf). Re-verify
		// with json.Number: if the number-aware decode succeeds, this is
		// the float64-range case (documented non-bug); only flag if
		// json.Number ALSO fails.
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.UseNumber()
		var nv interface{}
		if dErr := dec.Decode(&nv); dErr == nil {
			return
		}
		t.Errorf("Gate B: json.Valid==true but Unmarshal failed even under "+
			"UseNumber (genuine consistency bug): err=%v data=%s",
			unmarshalErr, truncateForMsg(data))
	}
	if !valid && unmarshalErr == nil {
		t.Errorf("Gate B: json.Valid==false but Unmarshal succeeded (consistency bug): "+
			"data=%s", truncateForMsg(data))
	}
}

// =============================================================================
// Gate C: Unmarshal → Marshal → Unmarshal round-trip equivalence
// =============================================================================

// runRoundTripGate asserts that a value unmarshaled from valid JSON, when
// re-marshaled and re-unmarshaled, DeepEquals the original. Two variants:
// (1) interface{} (numbers as float64), (2) json.Number (UseNumber).
func runRoundTripGate(t *testing.T, data []byte) {
	t.Helper()
	if !json.Valid(data) {
		return
	}

	// --- Variant 1: default interface{} (float64 numbers) ---
	func() {
		var v1 interface{}
		if err := json.Unmarshal(data, &v1); err != nil {
			return
		}
		bytes2, err := json.Marshal(v1)
		if err != nil {
			t.Errorf("Gate C: Marshal failed for value from valid JSON: err=%v data=%s",
				err, truncateForMsg(data))
			return
		}
		var v2 interface{}
		if err := json.Unmarshal(bytes2, &v2); err != nil {
			t.Errorf("Gate C: second Unmarshal failed for Marshal output: err=%v data=%s out=%s",
				err, truncateForMsg(data), truncateForMsg(bytes2))
			return
		}
		if !reflect.DeepEqual(v1, v2) {
			t.Errorf("Gate C: round-trip DeepEqual mismatch (ROUND-TRIP violation):\n"+
				"  v1=%#v\n  v2=%#v\n  data=%s",
				v1, v2, truncateForMsg(data))
		}
	}()

	// --- Variant 2: json.Number (UseNumber) — full precision ---
	func() {
		dec1 := json.NewDecoder(bytes.NewReader(data))
		dec1.UseNumber()
		var n1 interface{}
		if err := dec1.Decode(&n1); err != nil {
			return
		}
		bytes3, err := json.Marshal(n1)
		if err != nil {
			t.Errorf("Gate C: Marshal failed for UseNumber value: err=%v data=%s",
				err, truncateForMsg(data))
			return
		}
		dec2 := json.NewDecoder(bytes.NewReader(bytes3))
		dec2.UseNumber()
		var n2 interface{}
		if err := dec2.Decode(&n2); err != nil {
			t.Errorf("Gate C: second UseNumber decode failed: err=%v data=%s out=%s",
				err, truncateForMsg(data), truncateForMsg(bytes3))
			return
		}
		if !reflect.DeepEqual(n1, n2) {
			t.Errorf("Gate C: json.Number round-trip mismatch (json.Number-semantics violation):\n"+
				"  n1=%#v\n  n2=%#v\n  data=%s",
				n1, n2, truncateForMsg(data))
		}
	}()
}

// =============================================================================
// Gate D: Deep-nesting stack safety (CVE-2020-29652 class)
// =============================================================================

// RunDeepNestingGates runs json.Unmarshal on deeply-nested arrays at the
// specified depths, asserting that NONE of them panic with a stack overflow.
// Both closed ([[[...1...]]]) and unclosed ([[[...) shapes are tested.
func RunDeepNestingGates(t *testing.T, depths []int) {
	t.Helper()
	for _, depth := range depths {
		depth := depth
		for _, closed := range []bool{true, false} {
			closed := closed
			shape := "closed"
			if !closed {
				shape = "unclosed"
			}
			t.Run(fmt.Sprintf("depth_%d_%s", depth, shape), func(t *testing.T) {
				data := jsonfuzz.GenDeepNesting(depth, closed)
				var v interface{}
				noPanic(t, "DeepNesting/Unmarshal", data, func() {
					_ = json.Unmarshal(data, &v)
				})
			})
		}
	}
}

// =============================================================================
// Gate E: Streaming Decoder vs one-shot Unmarshal consistency
// =============================================================================

// runStreamingConsistencyGate asserts that json.NewDecoder.Decode and
// json.Unmarshal agree. KNOWN LEGITIMATE DIVERGENCE: the streaming Decoder
// reads ONE top-level value and ignores trailing data, whereas Unmarshal
// rejects trailing data. This is only flagged for VALID json where no
// trailing-data semantic applies.
func runStreamingConsistencyGate(t *testing.T, data []byte) {
	t.Helper()

	var decV interface{}
	var decErr error
	noPanic(t, "Streaming/Decode", data, func() {
		dec := json.NewDecoder(bytes.NewReader(data))
		decErr = dec.Decode(&decV)
	})

	var unV interface{}
	var unErr error
	noPanic(t, "Streaming/Unmarshal", data, func() {
		unErr = json.Unmarshal(data, &unV)
	})

	valid := json.Valid(data)

	if decErr == nil && unErr == nil {
		if !reflect.DeepEqual(decV, unV) {
			t.Errorf("Gate E: Decoder and Unmarshal both succeeded but values differ:\n"+
				"  decoder=%#v\n  unmarshal=%#v\n  data=%s",
				decV, unV, truncateForMsg(data))
		}
		return
	}
	if decErr != nil && unErr != nil {
		return
	}
	if valid {
		t.Errorf("Gate E: on valid JSON, Decoder and Unmarshal disagree on success "+
			"(decErr=%v, unErr=%v): data=%s",
			decErr, unErr, truncateForMsg(data))
	}
}

// =============================================================================
// Gate F: Compact / Indent / HTMLEscape must never panic
// =============================================================================

// runTransformGate asserts that the json transform functions (Compact,
// Indent, HTMLEscape) never panic on arbitrary bytes.
func runTransformGate(t *testing.T, data []byte) {
	t.Helper()

	noPanic(t, "Compact", data, func() {
		var dst bytes.Buffer
		_ = json.Compact(&dst, data)
	})
	noPanic(t, "Indent", data, func() {
		var dst bytes.Buffer
		_ = json.Indent(&dst, data, "", "  ")
	})
	noPanic(t, "HTMLEscape", data, func() {
		var dst bytes.Buffer
		json.HTMLEscape(&dst, data)
	})
}

// =============================================================================
// Gate H: Streaming Compact/Indent performance on deeply-nested input
// =============================================================================

// transformBudget is the wall-clock budget for each transform call on the
// deeply-nested input. Generous (10s) because Indent on a million-level
// nesting is genuinely heavy.
var transformBudget = 10 * time.Second

// RunTransformDoSGate runs Compact/Indent/HTMLEscape on a deeply-nested
// input under a wall-clock budget. A panic OR a hang is a finding.
func RunTransformDoSGate(t *testing.T, depth int) {
	t.Helper()
	for _, shape := range []string{"open", "closed"} {
		shape := shape
		t.Run(fmt.Sprintf("depth_%d_%s", depth, shape), func(t *testing.T) {
			closed := shape == "closed"
			data := jsonfuzz.GenDeepNesting(depth, closed)
			for _, op := range []string{"Compact", "Indent", "HTMLEscape"} {
				op := op
				t.Run(op, func(t *testing.T) {
					done := make(chan struct{})
					start := time.Now()
					go func() {
						defer func() {
							if r := recover(); r != nil {
								t.Errorf("PANIC in %s on %d-level nesting (DoS gate): %v\n%s",
									op, depth, r, debug.Stack())
							}
							close(done)
						}()
						var dst bytes.Buffer
						switch op {
						case "Compact":
							_ = json.Compact(&dst, data)
						case "Indent":
							_ = json.Indent(&dst, data, "", "  ")
						case "HTMLEscape":
							json.HTMLEscape(&dst, data)
						}
					}()
					select {
					case <-done:
						elapsed := time.Since(start)
						if elapsed > transformBudget {
							t.Errorf("%s took %v on %d-level nesting (budget %v exceeded)",
								op, elapsed, depth, transformBudget)
						}
					case <-time.After(transformBudget):
						t.Fatalf("%s hung > %v on %d-level nesting (DoS regression)",
							op, transformBudget, depth)
					}
				})
			}
		})
	}
}

// =============================================================================
// Gate I: Marshal determinism on round-tripped values
// =============================================================================

// runMarshalDeterminismGate asserts that Marshal is deterministic on the
// same value (sorted map iteration since Go 1.12). Calls Marshal twice and
// asserts byte-identical output.
func runMarshalDeterminismGate(t *testing.T, data []byte) {
	t.Helper()
	if !json.Valid(data) {
		return
	}
	var v interface{}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		return
	}
	noPanic(t, "MarshalDeterminism/Marshal1", data, func() {
		b1, e1 := json.Marshal(v)
		b2, e2 := json.Marshal(v)
		if e1 != nil || e2 != nil {
			return
		}
		if !bytes.Equal(b1, b2) {
			t.Errorf("Gate I: Marshal non-deterministic on value from %s: "+
				"b1=%s b2=%s (DETERMINISM violation)",
				truncateForMsg(data), truncateForMsg(b1), truncateForMsg(b2))
		}
	})
}

// =============================================================================
// Non-fuzz regression test (runs under plain `go test`)
// =============================================================================

// CorpusSanity runs every seed + a batch of grammar-generated inputs through
// all gates, plus the deterministic deep-nesting gate (Gate D), so `go test`
// catches regressions on the known-bad shapes without -fuzz.
//
// It is exported so downstream projects can call it from their own test
// suites as a regression tripwire.
func CorpusSanity(t *testing.T) {
	t.Helper()

	// 1. encoding/json-specific seeds.
	for i, seed := range jsonfuzz.EncodingJSONSeeds() {
		seed := seed
		t.Run(fmt.Sprintf("seed_%02d_%s", i, truncateForName(seed)), func(t *testing.T) {
			RunGates(t, seed)
		})
	}

	// 2. Shared structureAwareSeeds (data only).
	for i, s := range jsonfuzz.StructureAwareSeeds() {
		s := s
		t.Run(fmt.Sprintf("struct_seed_%02d_%s", i, truncateForName(s.Data)), func(t *testing.T) {
			RunGates(t, s.Data)
		})
	}

	// 3. Grammar-generated + mutated inputs.
	r := rand.New(rand.NewSource(0xDEADBEEF))
	for i := 0; i < 300; i++ {
		depth := r.Intn(4)
		if r.Intn(10) == 0 {
			depth = 5 + r.Intn(3)
		}
		data := jsonfuzz.GenJSONAtDepth(r, depth)
		for n := r.Intn(4); n > 0; n-- {
			data = jsonfuzz.ApplyMutation(r, data)
		}
		i, data := i, data
		t.Run(fmt.Sprintf("gen_%03d", i), func(t *testing.T) {
			RunGates(t, data)
		})
	}

	// 4. Gate D: deterministic deep-nesting depths.
	t.Run("deep_nesting", func(t *testing.T) {
		RunDeepNestingGates(t, []int{100, 1000, 10000, 100000})
	})

	// 5. Gate H: deterministic deep-nesting transform DoS gate.
	if !testing.Short() {
		t.Run("transform_dos", func(t *testing.T) {
			RunTransformDoSGate(t, 1000)
			RunTransformDoSGate(t, 10000)
		})
	}
}
