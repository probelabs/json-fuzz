// Package jsonfuzz — correctness gates (assertion helpers).
//
// Faithful port of the gate-runner logic from buger/jsonparser's
// json_fuzz_test.go, redesigned to be parser-agnostic. A consumer wires
// their parser's operations to the gate methods; the gates assert the
// invariants that catch each known bug class.
//
// Gate → bug-class mapping (preserved from the original):
//
//   1. NoPanic              — every op recovers() clean.
//                            Catches: empty-key panics, truncation panics,
//                            sentinel-deref panics.
//   2. OutputValidJSON      — json.Valid(out) after Set/Delete.
//                            Catches: silent data corruption.
//   3. RoundTrip            — Get(out, path) returns the set value.
//                            Catches: Set/Get asymmetry, index-beyond-length
//                            data loss.
//   4. NumericOracle(Int)   — ParseInt matches strconv.ParseInt.
//   4b. NumericOracleFloat  — ParseFloat matches strconv.ParseFloat.
//                            Catches: numeric edge cases (overflow, leading
//                            zeros, precision loss).
//   5. OffsetBounds         — Get's offset return ∈ [-1, len(data)].
//                            Catches: OOB index at call site.
//   6. Determinism          — two calls return identical results.
//                            Catches: map-iteration / stale-state bugs.
//   7. SliceAliasing        — Get's value slice is a sub-slice of input.
//                            Catches: synthesized/stale slice corruption.
//   8. ParseStringDiff      — ParseString matches encoding/json unescaper.
//                            Catches: unescape bugs on \uXXXX, surrogates,
//                            control chars.
//   9. ParseBooleanDiff     — ParseBoolean matches strconv.ParseBool.
//                            Catches: boolean coercion divergence.

package jsonfuzz

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
	"testing"
	"unicode/utf8"
)

// DataType is the parser-agnostic enumeration of JSON value types. It
// mirrors the common ValueType enum used by byte-oriented JSON parsers
// (e.g. buger/jsonparser.ValueType).
type DataType int

const (
	// Unknown is the zero-value DataType (parser could not classify).
	Unknown DataType = iota
	// Array is a JSON array ([...]).
	Array
	// Object is a JSON object ({...}).
	Object
	// String is a JSON string ("...").
	String
	// Number is a JSON number (int or float).
	Number
	// Boolean is true or false.
	Boolean
	// Null is the JSON literal null.
	Null
	// NotExist indicates the path did not resolve (sentinel).
	NotExist
)

// FuzzGateSizeCap is the maximum input size (in bytes) on which the
// expensive gates (Determinism, SliceAliasing, ParseStringDiff) run during
// fuzzing. Inputs larger than this skip those gates — they would dominate
// per-exec time on the deep-nesting shapes the fuzzer also generates. The
// non-fuzz DoS regression gate covers scale separately.
const FuzzGateSizeCap = 4 * 1024

// Gates holds the testing context and the current fuzz inputs for a single
// fuzz-body iteration. Consumers call NewGates once per iteration, then
// invoke the gate methods as they exercise their parser.
type Gates struct {
	t        *testing.T
	data     []byte
	path     []byte
	comp     []string
	dataValid bool
}

// NewGates constructs a Gates for one fuzz iteration.
//
//   - t        the per-iteration *testing.T (from f.Fuzz's closure).
//   - data     the fuzz-engine-supplied JSON bytes (possibly mutated).
//   - path     the fuzz-engine-supplied path bytes (split via SplitPath).
func NewGates(t *testing.T, data []byte, path []byte) *Gates {
	g := &Gates{
		t:         t,
		data:      data,
		path:      path,
		comp:      SplitPath(path),
		dataValid: json.Valid(data),
	}
	return g
}

// Data returns the gate's current JSON input bytes.
func (g *Gates) Data() []byte { return g.data }

// Path returns the gate's raw path bytes.
func (g *Gates) Path() []byte { return g.path }

// Components returns the split path components (SplitPath applied to Path).
func (g *Gates) Components() []string { return g.comp }

// DataValid reports whether json.Valid(g.Data()) is true. Used by consumers
// to decide whether to apply the OutputValidJSON gate after a mutating op.
func (g *Gates) DataValid() bool { return g.dataValid }

// NoError is a convenience that reports whether err == nil AND logs a
// failure otherwise. Use it to gate post-conditions on op success:
//
//	if result, err := parser.Set(data, val, path...); gates.NoError(err) {
//	    gates.OutputValidJSON(result)
//	}
func (g *Gates) NoError(err error) bool {
	g.t.Helper()
	if err != nil {
		g.t.Errorf("unexpected error (NO-ERROR violation): %v\ndata=%q path=%v",
			err, g.data, g.comp)
		return false
	}
	return true
}

// NoPanic runs fn and fails the test on panic (Gate 1). The panic value and
// stack are included so the fuzz engine's minimizing reproducer carries
// full diagnostic context.
func (g *Gates) NoPanic(fn func()) {
	g.t.Helper()
	defer func() {
		if r := recover(); r != nil {
			g.t.Errorf("PANIC (NO-PANIC violation): %v\ndata=%q path=%v",
				r, g.data, g.comp)
		}
	}()
	fn()
}

// OutputValidJSON asserts that data is valid JSON when non-empty (Gate 2).
// Call this after a mutating op (Set/Delete) whose input was itself valid
// JSON and whose path shape matches the container type. The consumer is
// responsible for the precondition; this method only asserts the post-
// condition.
func (g *Gates) OutputValidJSON(data []byte) {
	g.t.Helper()
	if len(data) > 0 && !json.Valid(data) {
		g.t.Errorf("produced invalid JSON (OUTPUT-VALIDITY violation): "+
			"out=%q (input=%q path=%v)",
			data, g.data, g.comp)
	}
}

// RoundTrip asserts that get(doc, SplitPath(path)...) returns expected
// (Gate 3). Numeric-equivalent representations are tolerated (e.g. "42"
// matches "42.0"). A get error is tolerated (the path may not resolve
// after an append-style Set at an out-of-range index — documented
// behavior).
func (g *Gates) RoundTrip(doc []byte, path []byte, expected []byte,
	get func([]byte, ...string) ([]byte, error)) {
	g.t.Helper()
	comp := SplitPath(path)
	got, err := get(doc, comp...)
	if err != nil {
		return // tolerated: path may not resolve (e.g. OOB index after append).
	}
	if bytes.Equal(got, expected) {
		return
	}
	// Allow numeric-equivalent representations.
	if gf, gerr := strconv.ParseFloat(string(got), 64); gerr == nil {
		if sf, serr := strconv.ParseFloat(string(expected), 64); serr == nil && gf == sf {
			return
		}
	}
	g.t.Errorf("round-trip mismatch (ROUND-TRIP violation): "+
		"set %q, got %q (doc=%q path=%v)",
		expected, got, doc, comp)
}

// NumericOracle asserts that the parser's ParseInt result for token agrees
// with strconv.ParseInt (Gate 4). got/gotErr are the parser's int64 result.
// Disagreement on either error-presence or value is a real bug.
func (g *Gates) NumericOracle(token []byte, got int64, gotErr error) {
	g.t.Helper()
	isInt := len(token) > 0
	for _, b := range token {
		if (b < '0' || b > '9') && b != '-' && b != '+' {
			isInt = false
			break
		}
	}
	if !isInt {
		return
	}
	sVal, sErr := strconv.ParseInt(string(token), 10, 64)
	if (gotErr == nil) != (sErr == nil) {
		g.t.Errorf("ParseInt disagreement on %q: parser=(%d,%v) strconv=(%d,%v) "+
			"(NUMERIC-ORACLE violation)", token, got, gotErr, sVal, sErr)
	} else if gotErr == nil && got != sVal {
		g.t.Errorf("ParseInt value mismatch on %q: parser=%d strconv=%d "+
			"(NUMERIC-ORACLE violation)", token, got, sVal)
	}
}

// NumericOracleFloat asserts that the parser's ParseFloat result for token
// agrees with strconv.ParseFloat (Gate 4b). got/gotErr are the parser's
// float64 result.
func (g *Gates) NumericOracleFloat(token []byte, got float64, gotErr error) {
	g.t.Helper()
	sVal, sErr := strconv.ParseFloat(string(token), 64)
	if (gotErr == nil) != (sErr == nil) {
		g.t.Errorf("ParseFloat disagreement on %q: parser=(%f,%v) strconv=(%f,%v) "+
			"(NUMERIC-ORACLE violation)", token, got, gotErr, sVal, sErr)
	} else if gotErr == nil && got != sVal {
		g.t.Errorf("ParseFloat value mismatch on %q: parser=%f strconv=%f "+
			"(NUMERIC-ORACLE violation)", token, got, sVal)
	}
}

// OffsetBounds asserts that offset is within the documented range
// [-1, dataLen] (Gate 5). Not-found returns offset=-1; success returns a
// value-end offset in [0, dataLen]. An offset outside this range is an OOB
// index waiting to happen at the call site.
func (g *Gates) OffsetBounds(offset int, dataLen int) {
	g.t.Helper()
	if offset < -1 || offset > dataLen {
		g.t.Errorf("out-of-bounds offset %d (len=%d) (OFFSET-BOUNDS violation): "+
			"data=%q path=%v", offset, dataLen, g.data, g.comp)
	}
}

// Determinism asserts that two calls to fn return byte-identical values and
// the same error presence (Gate 6). fn must encapsulate the full parser
// operation (including any path). Size-capped at FuzzGateSizeCap to avoid
// O(n) overhead on huge fuzz inputs.
func (g *Gates) Determinism(fn func() ([]byte, error)) {
	g.t.Helper()
	if len(g.data) > FuzzGateSizeCap {
		return
	}
	v1, e1 := fn()
	v2, e2 := fn()
	if !bytes.Equal(v1, v2) {
		g.t.Errorf("non-deterministic value (DETERMINISM violation): "+
			"call1=%q call2=%q data=%q path=%v", v1, v2, g.data, g.comp)
	}
	if (e1 == nil) != (e2 == nil) {
		g.t.Errorf("non-deterministic error presence (DETERMINISM violation): "+
			"e1=%v e2=%v data=%q path=%v", e1, e2, g.data, g.comp)
	}
}

// SliceAliasing asserts that slice appears as a sub-slice of input (Gate 7).
// Per most byte-oriented parsers' Get documentation, the returned slice
// ALIASES the input. If the value is not found in data, Get returned a
// synthesized/stale slice, which is silent data corruption.
//
// Size-capped: bytes.Index is O(n+m) average but O(n*m) worst-case.
func (g *Gates) SliceAliasing(slice []byte, input []byte) {
	g.t.Helper()
	if len(input) > FuzzGateSizeCap {
		return
	}
	if len(slice) == 0 {
		return
	}
	if bytes.Index(input, slice) == -1 {
		g.t.Errorf("returned value not aliased to input data "+
			"(ALIASING violation): val=%q data=%q path=%v",
			slice, input, g.comp)
	}
}

// ParseStringDiff asserts that the parser's unescape of raw matches the
// encoding/json reference unescaper (Gate 8). got is the parser's unescaped
// string; gotErr is its error. The differential is restricted to valid-UTF-8
// inputs because parsers DOCUMENTEDLY disagree on invalid-UTF-8 handling
// (some pass raw bytes through; encoding/json substitutes U+FFFD) — that is
// a design choice, not an unescape bug.
//
// raw is the escaped token content (the bytes between the quotes, as Get
// would return for a String-typed value).
//
// Size-capped to keep fuzz exec time bounded.
func (g *Gates) ParseStringDiff(raw []byte, got string, gotErr error) {
	g.t.Helper()
	if len(g.data) > FuzzGateSizeCap {
		return
	}
	if gotErr != nil {
		return // clean rejection is acceptable.
	}
	quoted := make([]byte, 0, len(raw)+2)
	quoted = append(quoted, '"')
	quoted = append(quoted, raw...)
	quoted = append(quoted, '"')
	var ref string
	if jerr := json.Unmarshal(quoted, &ref); jerr == nil && utf8.Valid(raw) {
		if got != ref {
			g.t.Errorf("ParseString disagrees with encoding/json "+
				"(PARSESTRING differential): ParseString(%q)=%q json.Unmarshal=%q "+
				"data=%q path=%v", raw, got, ref, g.data, g.comp)
		}
	}
	// Sanity: result is bounded (catches runaway allocation in Unescape).
	if len(got) > len(raw)*4+16 {
		g.t.Errorf("ParseString returned suspiciously large output (PARSESTRING sanity): "+
			"in=%d out=%d data=%q path=%v", len(raw), len(got), g.data, g.comp)
	}
}

// ParseBooleanDiff asserts that the parser's boolean parse of token matches
// strconv.ParseBool (Gate 9). got is the parser's bool result; gotErr is its
// error.
func (g *Gates) ParseBooleanDiff(token []byte, got bool, gotErr error) {
	g.t.Helper()
	sVal, sErr := strconv.ParseBool(string(token))
	if (gotErr == nil) != (sErr == nil) {
		g.t.Errorf("ParseBoolean disagreement on %q (PARSEBOOLEAN differential): "+
			"parser=(%v,%v) strconv=(%v,%v) data=%q path=%v",
			token, got, gotErr, sVal, sErr, g.data, g.comp)
	} else if gotErr == nil && got != sVal {
		g.t.Errorf("ParseBoolean value mismatch on %q: "+
			"parser=%v strconv=%v data=%q path=%v",
			token, got, sVal, g.data, g.comp)
	}
}

// TruncateForMsg renders a byte slice for inclusion in an error message,
// truncating very large inputs so test output remains readable.
func TruncateForMsg(b []byte) string {
	const max = 200
	if len(b) <= max {
		return fmt.Sprintf("%q", b)
	}
	return fmt.Sprintf("%q...(truncated, %d bytes total)", b[:max], len(b))
}
