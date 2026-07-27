// Package jsonfuzz is a reusable, structure-aware JSON fuzzer for Go JSON
// parsers. It provides a grammar-based JSON generator, a suite of JSON-aware
// mutation operators, adversarial key-path generation, a seed corpus covering
// every known parser bug class, and correctness gates (assertions) that any
// parser project can wire into its fuzz harness in ~10 lines.
//
// It was extracted from the fuzz infrastructure that found real bugs in
// buger/jsonparser, including: empty-key panics (8 sites), lone-surrogate
// mishandling, Delete trailing-comma malformation, cross-type Set corruption,
// scalar-array data loss, and ArrayEach non-array-root spurious callbacks.
//
// # Quick start
//
// Implement ParserTarget (and the optional extension interfaces your parser
// supports), then wire the fuzzer into a *_test.go file:
//
//	package myparser_test
//
//	import (
//	    "testing"
//
//	    "github.com/probelabs/json-fuzz"
//	)
//
//	func FuzzMyParser(f *testing.F) {
//	    jsonfuzz.AddCorpus(f) // seeds all dangerous inputs
//	    f.Fuzz(func(t *testing.T, data []byte, path []byte) {
//	        jsonfuzz.RunStructureAware(t, data, path, &myTargetAdapter{})
//	    })
//	}
//
// Run it:
//
//	go test -fuzz=FuzzMyParser -fuzztime=60s
//
// # Manual gate wiring
//
// For fine-grained control, use the Gates helper directly:
//
//	f.Fuzz(func(t *testing.T, data []byte, path []byte) {
//	    gates := jsonfuzz.NewGates(t, data, path)
//	    gates.NoPanic(func() { myparser.Get(data, jsonfuzz.SplitPath(path)...) })
//	    // ... additional gates
//	})
//
// # Components
//
//   - Generator: GenJSON, GenValue, GenString, GenNumber, GenKey, GenKeyPath,
//     GenPathComponent — grammar-based, always-valid JSON with depth control
//     and adversarial weighting toward the cases that expose parser bugs.
//   - Mutations: ApplyMutation plus each exported operator (TruncateAtValueBoundary,
//     TruncateMidKey, TruncateMidStructure, TruncateMidEscape, TruncateMidElement,
//     DuplicateKey, ByteflipAtStructuralByte, InjectInvalidUTF8, InjectLoneSurrogate,
//     InjectUnbalancedOpen, InjectMismatchedCloser).
//   - Path: SplitPath, GenKeyPath, GenPathComponent, InjectPathHazard.
//   - Gates: NewGates returns a *Gates with methods NoPanic, OutputValidJSON,
//     RoundTrip, NumericOracle, NumericOracleFloat, OffsetBounds, Determinism,
//     SliceAliasing, ParseStringDiff, ParseBooleanDiff.
//   - Corpus: AddCorpus, StructureAwareSeeds, PathMutationSeeds, EncodingJSONSeeds.
//   - Targets: ParserTarget, NumberParser, StringParser, BooleanParser,
//     IteratingParser, MutatingTarget interfaces; RunStructureAware orchestrator.
//   - encodingjson sub-package: a self-contained differential fuzzer that
//     probes Go's encoding/json against itself (valid-consistency, round-trip,
//     deep-nesting stack safety, streaming consistency, transform robustness,
//     and marshal determinism).
package jsonfuzz
