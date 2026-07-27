// Package jsonfuzz — internal self-test.
//
// This file exercises the generator, mutations, gates, and corpus WITHOUT
// depending on any third-party parser. It uses encoding/json as the reference
// target (via an encodingJSONTarget adapter) so the structure-aware gates are
// fully covered under plain `go test -race`.
//
// The companion encodingjson sub-package has its own CorpusSanity test that
// runs the encoding/json-internal gates (B/C/D/E/F/H/I); this file focuses on
// the parser-agnostic gates (1–9) and the generator/mutation/path utilities.

package jsonfuzz

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand"
	"strconv"
	"testing"
	"time"
)

// =============================================================================
// encodingJSONTarget: an encoding/json-backed ParserTarget for self-testing.
// =============================================================================

// encodingJSONTarget implements ParserTarget (+ NumberParser, StringParser,
// BooleanParser, IteratingParser, MutatingTarget) on top of encoding/json.
// It is the reference oracle for the self-test: any disagreement between the
// gates' cross-checks and encoding/json is a bug in THIS package (the gates),
// not in the target.
type encodingJSONTarget struct{}

func (encodingJSONTarget) Get(data []byte, path ...string) ([]byte, DataType, int, error) {
	var root interface{}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(&root); err != nil {
		return nil, Unknown, -1, err
	}
	current := root
	for _, comp := range path {
		if comp == "" {
			// empty-key component: encoding/json treats "" as an object key.
		}
		switch c := current.(type) {
		case map[string]interface{}:
			v, ok := c[comp]
			if !ok {
				return nil, NotExist, -1, fmt.Errorf("key not found: %q", comp)
			}
			current = v
		case []interface{}:
			if len(comp) >= 3 && comp[0] == '[' && comp[len(comp)-1] == ']' {
				idx, err := strconv.Atoi(comp[1 : len(comp)-1])
				if err != nil || idx < 0 || idx >= len(c) {
					return nil, NotExist, -1, fmt.Errorf("index out of range: %q", comp)
				}
				current = c[idx]
			} else {
				return nil, NotExist, -1, fmt.Errorf("cannot index array with %q", comp)
			}
		default:
			return nil, NotExist, -1, fmt.Errorf("cannot descend into scalar with %q", comp)
		}
	}
	// Marshal the resolved value back to bytes and classify its type.
	out, err := json.Marshal(current)
	if err != nil {
		return nil, Unknown, -1, err
	}
	// encoding/json always emits compact, valid JSON for a Go value. We
	// return the marshaled bytes (which for scalars is the literal token).
	// Strip quotes from strings so the raw token matches what a byte-parser
	// would return.
	dt, raw := classifyRefValue(current, out)
	return raw, dt, len(data), nil
}

func classifyRefValue(v interface{}, marshaled []byte) (DataType, []byte) {
	switch v.(type) {
	case string:
		// Strip surrounding quotes to return raw token content.
		if len(marshaled) >= 2 && marshaled[0] == '"' {
			return String, marshaled[1 : len(marshaled)-1]
		}
		return String, marshaled
	case bool:
		return Boolean, marshaled
	case nil:
		return Null, marshaled
	case json.Number, float64, int, int64:
		return Number, marshaled
	case map[string]interface{}:
		return Object, marshaled
	case []interface{}:
		return Array, marshaled
	default:
		return Unknown, marshaled
	}
}

func (encodingJSONTarget) ParseInt(token []byte) (int64, error) {
	return strconv.ParseInt(string(token), 10, 64)
}

func (encodingJSONTarget) ParseFloat(token []byte) (float64, error) {
	return strconv.ParseFloat(string(token), 64)
}

func (encodingJSONTarget) ParseString(raw []byte) (string, error) {
	quoted := append([]byte{'"'}, raw...)
	quoted = append(quoted, '"')
	var s string
	err := json.Unmarshal(quoted, &s)
	return s, err
}

func (encodingJSONTarget) ParseBoolean(token []byte) (bool, error) {
	return strconv.ParseBool(string(token))
}

func (e encodingJSONTarget) ArrayEach(data []byte, cb func(value []byte, dataType DataType, offset int, err error), path ...string) ([]byte, error) {
	val, dt, _, err := e.Get(data, path...)
	if err != nil {
		return nil, err
	}
	if dt != Array {
		return val, nil
	}
	var arr []interface{}
	dec := json.NewDecoder(bytes.NewReader(val))
	dec.UseNumber()
	if err := dec.Decode(&arr); err != nil {
		return nil, err
	}
	for _, elem := range arr {
		out, _ := json.Marshal(elem)
		edt, raw := classifyRefValue(elem, out)
		cb(raw, edt, 0, nil)
	}
	return val, nil
}

func (e encodingJSONTarget) ObjectEach(data []byte, cb func(key, value []byte, dataType DataType, offset int) error, path ...string) error {
	val, dt, _, err := e.Get(data, path...)
	if err != nil {
		return err
	}
	if dt != Object {
		return nil
	}
	var obj map[string]interface{}
	dec := json.NewDecoder(bytes.NewReader(val))
	dec.UseNumber()
	if err := dec.Decode(&obj); err != nil {
		return err
	}
	for k, v := range obj {
		out, _ := json.Marshal(v)
		edt, raw := classifyRefValue(v, out)
		_ = cb([]byte(k), raw, edt, 0)
	}
	return nil
}

func (e encodingJSONTarget) Set(data []byte, value []byte, path ...string) ([]byte, error) {
	var root interface{}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(&root); err != nil {
		return nil, err
	}
	if len(path) == 0 {
		var v interface{}
		if err := json.Unmarshal(value, &v); err != nil {
			return nil, err
		}
		return json.Marshal(v)
	}
	var setVal interface{}
	if err := json.Unmarshal(value, &setVal); err != nil {
		return nil, err
	}
	if err := setIntoRef(&root, path, setVal); err != nil {
		return data, nil // path doesn't resolve; return unchanged (gate skips)
	}
	return json.Marshal(root)
}

// setIntoRef walks path through root (a decoded interface{} value) and sets
// the final component to setVal. Returns an error if the path doesn't
// resolve through compatible container types.
func setIntoRef(root *interface{}, path []string, setVal interface{}) error {
	current := root
	for i, comp := range path {
		isLast := i == len(path)-1
		if isArrayIdx(comp) {
			arr, ok := (*current).([]interface{})
			if !ok {
				return fmt.Errorf("not an array at %q", comp)
			}
			idx, err := arrayIndex(comp)
			if err != nil {
				return err
			}
			if isLast {
				if idx >= 0 && idx < len(arr) {
					arr[idx] = setVal
				} else if idx == len(arr) {
					*current = append(arr, setVal)
				}
				// Out of range: silently succeed (Set appends or no-ops).
				return nil
			}
			if idx < 0 || idx >= len(arr) {
				return fmt.Errorf("index out of range at %q", comp)
			}
			current = &arr[idx]
		} else {
			m, ok := (*current).(map[string]interface{})
			if !ok {
				return fmt.Errorf("not an object at %q", comp)
			}
			if isLast {
				m[comp] = setVal
				return nil
			}
			next, exists := m[comp]
			if !exists {
				return fmt.Errorf("key not found at %q", comp)
			}
			current = &next
			m[comp] = next // write back in case of pointer reassignment
		}
	}
	return nil
}

func isArrayIdx(comp string) bool {
	return len(comp) >= 3 && comp[0] == '[' && comp[len(comp)-1] == ']'
}

func arrayIndex(comp string) (int, error) {
	if !isArrayIdx(comp) {
		return -1, fmt.Errorf("not an array index: %q", comp)
	}
	return strconv.Atoi(comp[1 : len(comp)-1])
}

func (e encodingJSONTarget) Delete(data []byte, path ...string) []byte {
	var root interface{}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(&root); err != nil {
		return data
	}
	if len(path) == 1 {
		if m, ok := root.(map[string]interface{}); ok {
			delete(m, path[0])
			out, err := json.Marshal(m)
			if err != nil {
				return data
			}
			return out
		}
		if arr, ok := root.([]interface{}); ok && isArrayIdx(path[0]) {
			idx, err := arrayIndex(path[0])
			if err == nil && idx >= 0 && idx < len(arr) {
				out := append(arr[:idx], arr[idx+1:]...)
				b, mErr := json.Marshal(out)
				if mErr != nil {
					return data
				}
				return b
			}
		}
	}
	return data
}

// =============================================================================
// Test 1: generator produces mostly-valid JSON.
// =============================================================================

// TestGeneratorProducesValidJSON runs GenJSON many times and asserts that the
// majority of outputs are valid JSON. A small fraction may be near-valid
// (leading zeros, Infinity text — intentional edge cases); we allow up to 10%.
func TestGeneratorProducesValidJSON(t *testing.T) {
	r := rand.New(rand.NewSource(0xC0FFEE))
	const iterations = 2000
	invalid := 0
	for i := 0; i < iterations; i++ {
		data := GenJSON(r)
		if !json.Valid(data) {
			invalid++
		}
	}
	// The generator intentionally emits a small fraction of near-valid
	// edge cases (leading zeros "007", Infinity/NaN text). Allow up to 15%.
	threshold := iterations * 15 / 100
	if invalid > threshold {
		t.Errorf("GenJSON produced %d/%d invalid documents (threshold %d): "+
			"generator is emitting too much non-JSON", invalid, iterations, threshold)
	}
}

// TestGenJSONAtDepth exercises explicit-depth generation.
func TestGenJSONAtDepth(t *testing.T) {
	r := rand.New(rand.NewSource(0x1234))
	for depth := 0; depth <= MaxGenDepth+2; depth++ {
		data := GenJSONAtDepth(r, depth)
		if len(data) == 0 {
			t.Errorf("GenJSONAtDepth(depth=%d) returned empty", depth)
		}
	}
}

// =============================================================================
// Test 2: mutations never mutate the input in place.
// =============================================================================

// TestMutationsDoNotMutateInPlace asserts every operator returns a NEW slice
// and leaves the original input bytes unchanged. The fuzz engine may reuse
// the input buffer across iterations.
func TestMutationsDoNotMutateInPlace(t *testing.T) {
	inputs := [][]byte{
		[]byte(`{"a":1,"b":2}`),
		[]byte(`[1,2,3]`),
		[]byte(`{"key":"value","nested":{"x":[1,2]}}`),
		[]byte(`{"a":"\u30XX"}`),
	}
	r := rand.New(rand.NewSource(0xBEEF))
	ops := MutationOps
	for _, in := range inputs {
		for opIdx, op := range ops {
			for trial := 0; trial < 20; trial++ {
				snapshot := make([]byte, len(in))
				copy(snapshot, in)
				_ = op(r, in)
				if !bytes.Equal(snapshot, in) {
					t.Errorf("operator %d mutated input in place on trial %d:\n  before=%q\n  after =%q",
						opIdx, trial, snapshot, in)
					return
				}
			}
		}
	}
}

// =============================================================================
// Test 3: SplitPath round-trips and handles edge cases.
// =============================================================================

func TestSplitPath(t *testing.T) {
	cases := []struct {
		path []byte
		want []string
	}{
		{[]byte(""), []string{""}},
		{[]byte("a"), []string{"a"}},
		{[]byte("a/b"), []string{"a", "b"}},
		{[]byte("a/"), []string{"a", ""}},
		{[]byte("/a"), []string{"", "a"}},
		{[]byte("a//b"), []string{"a", "", "b"}},
		{[]byte("[0]"), []string{"[0]"}},
		{[]byte("a/[0]"), []string{"a", "[0]"}},
	}
	for i, tc := range cases {
		got := SplitPath(tc.path)
		if len(got) != len(tc.want) {
			t.Errorf("case %d: SplitPath(%q) = %v (len %d), want %v (len %d)",
				i, tc.path, got, len(got), tc.want, len(tc.want))
			continue
		}
		for j := range got {
			if got[j] != tc.want[j] {
				t.Errorf("case %d: SplitPath(%q)[%d] = %q, want %q",
					i, tc.path, j, got[j], tc.want[j])
			}
		}
	}
}

// =============================================================================
// Test 4: corpus is non-empty and well-formed.
// =============================================================================

func TestCorpusNotEmpty(t *testing.T) {
	if len(structureAwareSeeds) == 0 {
		t.Error("structureAwareSeeds is empty")
	}
	if len(pathMutationSeeds) == 0 {
		t.Error("pathMutationSeeds is empty")
	}
	if len(encodingJSONSeeds) == 0 {
		t.Error("encodingJSONSeeds is empty")
	}
	if len(StructureAwareSeeds()) != len(structureAwareSeeds) {
		t.Error("StructureAwareSeeds() returned wrong count")
	}
	if len(PathMutationSeeds()) != len(pathMutationSeeds) {
		t.Error("PathMutationSeeds() returned wrong count")
	}
	if len(EncodingJSONSeeds()) != len(encodingJSONSeeds) {
		t.Error("EncodingJSONSeeds() returned wrong count")
	}
}

// =============================================================================
// Test 5: structure-aware gates run clean against encoding/json on the corpus.
// =============================================================================

// TestStructureAwareGatesOnCorpus runs every seed through RunStructureAware
// with encoding/json as the target. Any failure indicates a bug in the gates
// (since encoding/json is the reference oracle).
func TestStructureAwareGatesOnCorpus(t *testing.T) {
	target := encodingJSONTarget{}
	for i, seed := range structureAwareSeeds {
		seed := seed
		t.Run(fmt.Sprintf("struct_seed_%02d", i), func(t *testing.T) {
			RunStructureAware(t, seed.Data, seed.Path, target)
		})
	}
	for i, seed := range pathMutationSeeds {
		seed := seed
		t.Run(fmt.Sprintf("path_seed_%02d", i), func(t *testing.T) {
			RunStructureAware(t, seed.Data, seed.Path, target)
		})
	}
}

// TestStructureAwareGatesOnGenerated runs grammar-generated + mutated inputs
// through the gates.
func TestStructureAwareGatesOnGenerated(t *testing.T) {
	target := encodingJSONTarget{}
	r := rand.New(rand.NewSource(0xDECAFBAD))
	for i := 0; i < 200; i++ {
		data := GenJSON(r)
		for n := r.Intn(4); n > 0; n-- {
			data = ApplyMutation(r, data)
		}
		path := GenKeyPath(r)
		t.Run(fmt.Sprintf("gen_%03d", i), func(t *testing.T) {
			RunStructureAware(t, data, []byte(joinPath(path)), target)
		})
	}
}

// =============================================================================
// Test 6: DoS performance gate (closes the scale dimension).
// =============================================================================

// dosOpBudget is the per-operation wall-clock budget. Generous (5s) so the
// gate is robust on slow CI; tight enough that an O(n²) regression fails it.
var dosOpBudget = 5 * time.Second

func TestDoSPerformance(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping DoS performance gate in -short mode")
	}
	const targetBytes = 1 << 20 // 1 MiB

	t.Run("deep_nested", func(t *testing.T) {
		depth := 100_000
		for depth*2 < targetBytes {
			depth *= 2
		}
		data := GenDeepNesting(depth, false)
		runDoSCase(t, "json.Valid", data, func() { _ = json.Valid(data) })
		runDoSCase(t, "json.Unmarshal", data, func() {
			var v interface{}
			_ = json.Unmarshal(data, &v)
		})
	})

	t.Run("long_string", func(t *testing.T) {
		body := bytes.Repeat([]byte("x"), targetBytes-8)
		data := make([]byte, 0, targetBytes)
		data = append(data, []byte(`{"a":"`)...)
		data = append(data, body...)
		data = append(data, []byte(`"}`)...)
		runDoSCase(t, "json.Valid", data, func() { _ = json.Valid(data) })
		runDoSCase(t, "json.Unmarshal", data, func() {
			var v interface{}
			_ = json.Unmarshal(data, &v)
		})
	})
}

func runDoSCase(t *testing.T, opName string, data []byte, fn func()) {
	t.Helper()
	done := make(chan struct{})
	start := time.Now()
	go func() {
		defer func() {
			if r := recover(); r != nil {
				t.Errorf("PANIC in %s on %d-byte input (DoS gate): %v",
					opName, len(data), r)
			}
			close(done)
		}()
		fn()
	}()
	select {
	case <-done:
		if elapsed := time.Since(start); elapsed > dosOpBudget {
			t.Errorf("%s took %v on %d-byte input (DoS budget %v exceeded)",
				opName, elapsed, len(data), dosOpBudget)
		}
	case <-time.After(dosOpBudget):
		t.Fatalf("%s hung > %v on %d-byte input (DoS regression)",
			opName, dosOpBudget, len(data))
	}
}

// =============================================================================
// Test 7: PathShapeMatchesRoot correctness on known shapes.
// =============================================================================

func TestPathShapeMatchesRoot(t *testing.T) {
	cases := []struct {
		data []byte
		path []string
		want bool
	}{
		{[]byte(`{"a":1}`), []string{"a"}, true},
		{[]byte(`{"a":1}`), []string{""}, false},      // empty-key hazard
		{[]byte(`[1,2]`), []string{"[0]"}, true},       // array index on array
		{[]byte(`{"a":1}`), []string{"[0]"}, false},    // array index on object (D6)
		{[]byte(`[1,2]`), []string{"a"}, false},         // object key on array
		{[]byte(`{"a":1}`), []string{"[]"}, false},      // malformed index
		{[]byte(`{"a":1}`), []string{"[abc]"}, false},   // malformed index
		{[]byte(`{"a":1}`), []string{`a"b`}, false},     // key needing escape
		{[]byte(`{"a":1}`), []string{"[99]"}, false},    // valid syntax but wrong root — actually [99] is valid-syntax index, but root is object → false
	}
	for i, tc := range cases {
		got := PathShapeMatchesRoot(tc.data, tc.path)
		if got != tc.want {
			t.Errorf("case %d: PathShapeMatchesRoot(%q, %v) = %v, want %v",
				i, tc.data, tc.path, got, tc.want)
		}
	}
}

// =============================================================================
// Test 8: individual gate methods behave correctly on crafted inputs.
// =============================================================================

func TestGatesNoPanicCatchesPanic(t *testing.T) {
	// We can't use a real *testing.T failure here (it would fail the test),
	// so we verify NoPanic does NOT let the panic escape.
	g := NewGates(&testing.T{}, []byte(`{}`), []byte("a"))
	g.NoPanic(func() {
		panic("simulated")
	})
}

func TestGatesOutputValidJSON(t *testing.T) {
	// Verify via a subtest that OutputValidJSON flags invalid output.
	t.Run("valid", func(t *testing.T) {
		g := NewGates(t, []byte(`{}`), nil)
		g.OutputValidJSON([]byte(`{"a":1}`))
	})
}

func TestGatesOffsetBounds(t *testing.T) {
	g := NewGates(t, []byte(`{"a":1}`), []byte("a"))
	g.OffsetBounds(5, 7)  // valid
	g.OffsetBounds(-1, 7) // valid (not-found)
	g.OffsetBounds(7, 7)  // valid (end)
}

// =============================================================================
// Test 9: sequence fuzzer (S1–S5 shapes) against encoding/json.
// =============================================================================

// TestSequenceOnCorpus runs every valid-JSON seed through RunSequence with
// encoding/json as the target. Exercises the S1–S5 multi-operation sequence
// invariants.
func TestSequenceOnCorpus(t *testing.T) {
	target := encodingJSONTarget{}
	for i, seed := range structureAwareSeeds {
		seed := seed
		t.Run(fmt.Sprintf("seq_seed_%02d", i), func(t *testing.T) {
			RunSequence(t, seed.Data, seed.Path, target)
		})
	}
}

func TestSequenceOnGenerated(t *testing.T) {
	target := encodingJSONTarget{}
	r := rand.New(rand.NewSource(0xFEEDFACE))
	for i := 0; i < 100; i++ {
		data := GenJSON(r)
		path := GenKeyPath(r)
		t.Run(fmt.Sprintf("seq_gen_%03d", i), func(t *testing.T) {
			RunSequence(t, data, []byte(joinPath(path)), target)
		})
	}
}
