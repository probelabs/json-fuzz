// Package jsonfuzz — the Fuzz entry points and ParserTarget interface.
//
// This file provides the high-level orchestration that ties the generator,
// mutation operators, path utilities, and gates together. A consumer
// implements ParserTarget (or the optional extension interfaces) and calls
// RunStructureAware to get the full structure-aware fuzzing treatment —
// exactly as buger/jsonparser's FuzzJSONStructureAware harness did, but
// against any parser.

package jsonfuzz

import "testing"

// ParserTarget adapts a JSON parser to the fuzzer's gate runner. At minimum
// a parser must provide a Get-like function. The gates use Get to assert
// offset-bounds, determinism, slice-aliasing, round-trip, and the
// numeric/string/boolean differentials.
type ParserTarget interface {
	// Get retrieves the value at the given path. It returns the raw value
	// bytes (for scalars) or the container bytes (for objects/arrays), the
	// DataType, the value-end offset within data, and an error if the path
	// did not resolve.
	Get(data []byte, path ...string) (value []byte, dataType DataType, offset int, err error)
}

// NumberParser extends ParserTarget with numeric parsing. If implemented,
// the NumericOracle gates cross-check these against strconv.
type NumberParser interface {
	ParserTarget
	ParseInt(token []byte) (int64, error)
	ParseFloat(token []byte) (float64, error)
}

// StringParser extends ParserTarget with string unescape parsing. If
// implemented, the ParseStringDiff gate cross-checks against encoding/json.
type StringParser interface {
	ParserTarget
	ParseString(raw []byte) (string, error)
}

// BooleanParser extends ParserTarget with boolean parsing. If implemented,
// the ParseBooleanDiff gate cross-checks against strconv.ParseBool.
type BooleanParser interface {
	ParserTarget
	ParseBoolean(token []byte) (bool, error)
}

// AliasingParser extends ParserTarget with a declaration of whether Get's
// returned value slice ALIASES the input data (i.e. is a sub-slice, no
// allocation). Byte-oriented parsers (e.g. buger/jsonparser) return true;
// deserializing parsers (e.g. encoding/json) return false. The SliceAliasing
// gate only runs when the target implements this interface AND returns true.
type AliasingParser interface {
	ParserTarget
	AliasesInput() bool
}

// IteratingParser extends ParserTarget with iteration operations. If
// implemented, the no-panic gate exercises these.
type IteratingParser interface {
	ParserTarget
	ArrayEach(data []byte, cb func(value []byte, dataType DataType, offset int, err error), path ...string) ([]byte, error)
	ObjectEach(data []byte, cb func(key, value []byte, dataType DataType, offset int) error, path ...string) error
}

// MutatingTarget extends ParserTarget with the mutation operations Set and
// Delete. If implemented, the OutputValidJSON and RoundTrip gates exercise
// these (the most dereference-rich code paths where corruption bugs live).
type MutatingTarget interface {
	ParserTarget
	Set(data []byte, value []byte, path ...string) ([]byte, error)
	Delete(data []byte, path ...string) []byte
}

// RunStructureAware is the structure-aware fuzz body. It mirrors
// buger/jsonparser's FuzzJSONStructureAware fuzz closure: it derives a
// deterministic RNG from the inputs, optionally regenerates valid JSON from
// the grammar, applies 0–3 JSON-aware mutations, derives an adversarial path,
// and runs every applicable gate against the target.
//
// The consumer calls this from inside f.Fuzz:
//
//	f.Fuzz(func(t *testing.T, data []byte, path []byte) {
//	    jsonfuzz.RunStructureAware(t, data, path, myTarget)
//	})
//
// The gates exercised depend on which optional interfaces the target
// implements (NumberParser, StringParser, BooleanParser, IteratingParser,
// MutatingTarget).
func RunStructureAware(t *testing.T, data []byte, pathBytes []byte, target ParserTarget) {
	t.Helper()

	work, path := GenWork(data, pathBytes)
	runTargetGates(t, work, path, target)
}

// runTargetGates exercises the full target surface against work + path,
// applying every gate the target's implemented interfaces support.
func runTargetGates(t *testing.T, data []byte, path []string, target ParserTarget) {
	t.Helper()

	g := NewGates(t, data, []byte(joinPath(path)))
	dataValid := g.DataValid()

	// --- Get family (NO-PANIC + OFFSET-BOUNDS + DETERMINISM + ALIASING + differentials) ---
	g.NoPanic(func() {
		val, dt, offset, err := target.Get(data, path...)
		g.OffsetBounds(offset, len(data))
		g.Determinism(func() ([]byte, error) {
			v, _, _, e := target.Get(data, path...)
			return v, e
		})
		// ALIASING gate only applies to byte-oriented parsers that return
		// sub-slices of the input (opt-in via AliasingParser).
		if ap, ok := target.(AliasingParser); ok && ap.AliasesInput() {
			if err == nil && len(val) > 0 && dt != NotExist && dt != Unknown {
				g.SliceAliasing(val, data)
			}
		}
		if np, ok := target.(NumberParser); ok && dataValid && dt == Number && len(val) > 0 {
			iv, ie := np.ParseInt(val)
			g.NumericOracle(val, iv, ie)
			fv, fe := np.ParseFloat(val)
			g.NumericOracleFloat(val, fv, fe)
		}
		if sp, ok := target.(StringParser); ok && dt == String && len(val) > 0 {
			s, se := sp.ParseString(val)
			g.ParseStringDiff(val, s, se)
		}
		if bp, ok := target.(BooleanParser); ok && dt == Boolean && len(val) > 0 {
			b, be := bp.ParseBoolean(val)
			g.ParseBooleanDiff(val, b, be)
		}
	})

	// --- Iteration gates (NO-PANIC + NUMERIC-ORACLE on each element) ---
	if ip, ok := target.(IteratingParser); ok {
		g.NoPanic(func() {
			_, _ = ip.ArrayEach(data, func(value []byte, dataType DataType, offset int, err error) {
				if np, ok2 := target.(NumberParser); ok2 && dataValid && dataType == Number && len(value) > 0 {
					iv, ie := np.ParseInt(value)
					g.NumericOracle(value, iv, ie)
				}
			}, path...)
		})
		g.NoPanic(func() {
			_ = ip.ObjectEach(data, func(key, value []byte, dataType DataType, offset int) error {
				if np, ok2 := target.(NumberParser); ok2 && dataValid && dataType == Number && len(value) > 0 {
					iv, ie := np.ParseInt(value)
					g.NumericOracle(value, iv, ie)
				}
				return nil
			}, path...)
		})
	}

	// --- OUTPUT-VALIDITY + ROUND-TRIP gates (Set / Delete) ---
	if mt, ok := target.(MutatingTarget); ok && len(path) > 0 {
		setVal := []byte(`42`)
		g.NoPanic(func() {
			dataCopy := make([]byte, len(data))
			copy(dataCopy, data)
			out, err := mt.Set(dataCopy, setVal, path...)
			if err != nil {
				return
			}
			shapeOK := pathShapeMatchesForTarget(data, path, target)
			if dataValid && shapeOK && len(out) > 0 {
				g.OutputValidJSON(out)
				g.RoundTrip(out, []byte(joinPath(path)), setVal, func(d []byte, p ...string) ([]byte, error) {
					v, _, _, e := target.Get(d, p...)
					return v, e
				})
			}
		})

		g.NoPanic(func() {
			dataCopy := make([]byte, len(data))
			copy(dataCopy, data)
			out := mt.Delete(dataCopy, path...)
			shapeOK := pathShapeMatchesForTarget(data, path, target)
			if dataValid && shapeOK && len(out) > 0 {
				g.OutputValidJSON(out)
			}
		})
	}
}

// pathShapeMatchesForTarget wraps PathShapeMatchesData with the target's Get
// as the resolver.
func pathShapeMatchesForTarget(data []byte, path []string, target ParserTarget) bool {
	return PathShapeMatchesData(data, path, func(d []byte, p ...string) ([]byte, error) {
		v, _, _, e := target.Get(d, p...)
		return v, e
	})
}

// joinPath reconstructs a '/'-joined path byte slice from components, for
// passing to gates that take raw path bytes (RoundTrip). Round-trips with
// SplitPath.
func joinPath(comp []string) string {
	if len(comp) == 0 {
		return ""
	}
	out := comp[0]
	for _, c := range comp[1:] {
		out += "/" + c
	}
	return out
}

// GenWork derives a fuzz-work item (regenerated-or-mutated JSON + path) from
// raw engine inputs. Exposed so consumers can inspect or log the exact bytes
// the gates will see (useful for reproducing a finding outside the fuzzer).
func GenWork(data, pathBytes []byte) (work []byte, path []string) {
	r := NewRandFromSeed(data, pathBytes)
	work = data
	if !LooksLikeJSON(data) || r.Intn(10) < 3 {
		depth := r.Intn(4)
		if r.Intn(10) == 0 {
			depth = 5 + r.Intn(3)
		}
		work = GenJSONAtDepth(r, depth)
	}
	if r.Intn(40) == 0 {
		depth := 50 * (1 << r.Intn(5)) // 50..800
		work = GenDeepNesting(depth, r.Intn(2) == 0)
	}
	for n := r.Intn(4); n > 0; n-- {
		work = ApplyMutation(r, work)
	}
	path = SplitPath(pathBytes)
	if r.Intn(5) == 0 {
		path = InjectPathHazard(r, path)
	}
	return work, path
}
