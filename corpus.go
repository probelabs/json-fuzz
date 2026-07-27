// Package jsonfuzz — seed corpus.
//
// Faithful port of every seed corpus entry from buger/jsonparser's
// json_fuzz_test.go (structureAwareSeeds), path_fuzz_test.go (path mutation
// seeds), and encoding_json_fuzz_test.go (encodingJSONSeeds). Each entry is
// annotated with the bug class it targets.
//
// These are the known-dangerous inputs that exercise every previously-buggy
// code path. AddCorpus registers all of them with a testing.F.

package jsonfuzz

import "testing"

// SeedPair is a (data, path) seed entry for structure-aware fuzzers that
// take both JSON bytes and a key path.
type SeedPair struct {
	Data []byte
	Path []byte
}

// structureAwareSeeds is the set of inputs that exercise every previously-
// buggy code path. Each seed is annotated with the bug class it targets.
var structureAwareSeeds = []SeedPair{
	{[]byte(`{"a":1}`), []byte("a")},                       // baseline valid object
	{[]byte(`[1,2,3]`), []byte("")},                        // empty key on array root (empty-key panic)
	{[]byte(`{"a":[{"x":1}]}`), []byte("a")},               // the D9 repro shape (array-of-object)
	{[]byte(`{"a":`), []byte("a")},                         // truncated at value boundary (OSS-Fuzz 4649128545288192)
	{[]byte(`{"key`), []byte("key")},                       // truncated mid-key
	{[]byte(`{"a":[1,2`), []byte("a/[0]")},                 // truncated mid-structure
	{[]byte(`{"a":"\u30`), []byte("a")},                    // truncated mid-escape
	{[]byte(`{"a":1,"b":2}`), []byte("a")},                 // duplicate-key mutation target
	{[]byte(`[1,2,3]`), []byte("[0]")},                     // in-range array index
	{[]byte(`[1,2,3]`), []byte("[99]")},                    // out-of-range index (index-beyond-length data loss)
	{[]byte(`{"a":[1,2,3]}`), []byte("a/[5]")},             // nested OOB index (PR #286 class)
	{[]byte(`{"":1}`), []byte("")},                         // object with empty key
	{[]byte(`null`), []byte("a")},                          // scalar root
	{[]byte(``), []byte("a")},                              // empty input
	{[]byte(`{`), []byte("a")},                             // unclosed object
	{[]byte(`[}`), []byte("[0]")},                          // malformed array
	{[]byte(`{"a":"hello\nworld"}`), []byte("a")},          // escaped string value
	{[]byte(`{"a":9223372036854775807}`), []byte("a")},     // int64 max
	{[]byte(`{"a":99999999999999999999}`), []byte("a")},    // overflow boundary
	{[]byte(`{"a":-0.0}`), []byte("a")},                    // negative zero float
	// --- UTF-8 / Unicode edge cases (parser indexes BYTES not runes) ---
	{[]byte(`{"a":"\uD800\uDC00"}`), []byte("a")},  // valid surrogate pair (U+10000)
	{[]byte(`{"a":"\uDBFF\uDFFF"}`), []byte("a")},  // valid surrogate pair (U+10FFFF)
	{[]byte(`{"a":"\uD800"}`), []byte("a")},        // lone high surrogate (malformed)
	{[]byte(`{"a":"\uDC00"}`), []byte("a")},        // lone low surrogate (malformed)
	{[]byte(`{"a":"\uD800\uD800"}`), []byte("a")},  // two highs (malformed)
	{[]byte(`{"a":"\u0000"}`), []byte("a")},        // escaped null
	{[]byte(`{"a":"\u001F"}`), []byte("a")},        // escaped unit separator
	{[]byte("{\"a\":\"x\x00y\"}"), []byte("a")},    // raw null byte (invalid JSON)
	{[]byte("{\"a\":\"x\x1Fy\"}"), []byte("a")},    // raw control char (invalid JSON)
	// --- Raw multibyte UTF-8 (must be raw bytes, not \u escapes) ---
	{[]byte("{\"a\":\"\xC3\xA9\"}"), []byte("a")},                       // 2-byte: é (U+00E9)
	{[]byte("{\"a\":\"\xE4\xB8\x96\xE7\x95\x8C\"}"), []byte("a")},       // 3-byte: 世界
	{[]byte("{\"a\":\"\xF0\x9F\x98\x80\"}"), []byte("a")},               // 4-byte: emoji 😀
	// --- Invalid UTF-8 byte sequences (parser must reject cleanly) ---
	{[]byte("{\"a\":\"x\xC0\xAFy\"}"), []byte("a")}, // overlong '/' (0xC0 0xAF)
	{[]byte("{\"a\":\"x\xE0y\"}"), []byte("a")},     // truncated 3-byte (leading 0xE0)
	{[]byte("{\"a\":\"x\xFFy\"}"), []byte("a")},     // never-valid byte 0xFF
	{[]byte("{\"a\":\"x\xFEy\"}"), []byte("a")},     // never-valid byte 0xFE
	// --- BOM (U+FEFF = 0xEF 0xBB 0xBF) ---
	{[]byte("\xEF\xBB\xBF" + `{"a":1}`), []byte("a")}, // BOM at start of input
	// --- Number edge cases (exponent extremes, negative zero, NaN text) ---
	{[]byte(`{"a":1e999}`), []byte("a")},     // float overflow (+Inf)
	{[]byte(`{"a":1e-999}`), []byte("a")},    // float underflow (0)
	{[]byte(`{"a":1e308}`), []byte("a")},     // near float64 max
	{[]byte(`{"a":1e-323}`), []byte("a")},    // near float64 min denormal
	{[]byte(`{"a":-0}`), []byte("a")},        // negative zero int
	{[]byte(`{"a":-0e0}`), []byte("a")},      // negative zero exponent
	{[]byte(`{"a":Infinity}`), []byte("a")},  // invalid: Infinity text
	{[]byte(`{"a":NaN}`), []byte("a")},       // invalid: NaN text
	{[]byte(`{"a":-Infinity}`), []byte("a")}, // invalid: -Infinity text
	{[]byte(`{"a":12345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890}`), []byte("a")}, // 100+ digit integer
	{[]byte(`{"a":0.12345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890}`), []byte("a")}, // 100+ digit decimal
	// --- All JSON escapes (including \b and \f) ---
	{[]byte(`{"a":"\b\f\n\t\r\"\\\/"}`), []byte("a")}, // all 8 JSON escapes
	{[]byte(`{"a":"\/\/\/\/"}`), []byte("a")},         // solidus run
}

// pathMutationSeeds are the seeds from the path-mutation fuzzer. These
// exercise the empty-key / trailing-slash / nested-array-index hazard
// shapes that the structure-aware seeds alone do not cover.
var pathMutationSeeds = []SeedPair{
	{[]byte(`{"a":1}`), []byte("a")},
	{[]byte(`[1,2,3]`), []byte("")},
	{[]byte(`{"a":{"b":1}}`), []byte("a")},
	{[]byte(`{"a":[{"x":1}]}`), []byte("a")}, // 8th-site repro shape
	{[]byte(`{"a":1}`), []byte("[0]")},       // array-index path on object
	{[]byte(`{"a":1}`), []byte("[99]")},      // out-of-range index
	{[]byte(`{"":1}`), []byte("")},           // object with empty key
	{[]byte(`{"a":[1,2,3]}`), []byte("a/")},  // trailing empty
	{[]byte(`{"a":[{"b":1}]}`), []byte("a/[0]")},   // nested array index
	{[]byte(`{"a":[{"b":1}]}`), []byte("a/[0]/")}, // D9 repro: arr-of-obj + empty trailing
	{[]byte(`null`), []byte("a")},
	{[]byte(``), []byte("a")},
	{[]byte(`{`), []byte("a")},
	{[]byte(`[}`), []byte("[0]")},
}

// encodingJSONSeeds is the set of inputs that exercise every known bug class
// in stdlib JSON parsers. The deep-nesting seed (100000 unclosed '[') is the
// CVE-2020-29652 class: it must produce a clean "exceeded max depth" error,
// never a stack overflow.
var encodingJSONSeeds = [][]byte{
	[]byte(`{"a":1}`),                     // baseline valid object
	[]byte(`[1,2,3]`),                     // baseline valid array
	[]byte(`{"a":`),                       // truncated at value boundary
	[]byte(`{"key`),                       // truncated mid-key
	[]byte(`{"a":"\u30`),                  // truncated mid-escape
	[]byte(`{"a":1e999}`),                 // overflow float (+Inf)
	[]byte(`{"a":999999999999999999999}`), // overflow int (>uint64)
	[]byte(strings_Repeat("[", 100000)),   // deep nesting (stack safety)
	[]byte(`{"a":9223372036854775807}`),   // int64 max
	[]byte(`{"a":-9223372036854775808}`),  // int64 min
	[]byte(`{"a":9223372036854775808}`),   // int64 max + 1 (overflow)
	[]byte(`{"a":-9223372036854775809}`),  // int64 min - 1 (underflow)
	[]byte(`{"a":0.1}`),                   // float requiring binary rounding
	[]byte(`{"a":-0.0}`),                  // negative zero
	[]byte(`{"a":1.0}`),                   // integer-valued float
	[]byte(`{"a":"hello\u2603"}`),         // unicode escape (snowman U+2603)
	[]byte(`{"a":"\uD83D\uDE00"}`),        // surrogate pair (emoji U+1F600)
	[]byte(`null`),                        // scalar root
	[]byte(`true`),                        // scalar root
	[]byte(`false`),                       // scalar root
	[]byte(`""`),                          // empty string root
	[]byte(`{}`),                          // empty object
	[]byte(`[]`),                          // empty array
	[]byte(`{"":1}`),                      // empty key
	[]byte(`{"a":1,"a":2}`),              // duplicate keys (last-wins)
	[]byte(`{"a":1}{"b":2}`),             // trailing data (streaming gate)
	[]byte(`  {"a":1}  `),                // leading/trailing whitespace
	[]byte(``),                            // empty input
	[]byte(`{`),                           // unclosed object
	[]byte(`[`),                           // unclosed array
	[]byte(`{"a":1,`),                     // trailing comma
	[]byte(`{"a":}`),                      // missing value after colon
	[]byte(`[1,2,`),                       // trailing comma in array
	[]byte(`[1,,2]`),                      // double comma
	[]byte(`tru`),                         // truncated keyword
	[]byte(`{"a":"unterminated`),          // unterminated string value
	[]byte(`{"a":"\`),                     // trailing backslash in string
}

// strings_Repeat is a local alias to keep corpus.go dependency-free at the
// package level (strings is imported in the test file; the corpus literal
// needs it for the deep-nesting seed).
func strings_Repeat(s string, n int) string {
	if n <= 0 {
		return ""
	}
	buf := make([]byte, 0, len(s)*n)
	for i := 0; i < n; i++ {
		buf = append(buf, s...)
	}
	return string(buf)
}

// StructureAwareSeeds returns the raw seed pairs for the structure-aware
// fuzzer (the (data, path) pairs covering every known bug class). Consumers
// that want to iterate the corpus manually (instead of via AddCorpus) can
// use this.
func StructureAwareSeeds() []SeedPair {
	out := make([]SeedPair, len(structureAwareSeeds))
	copy(out, structureAwareSeeds)
	return out
}

// PathMutationSeeds returns the raw seed pairs for the path-mutation fuzzer.
func PathMutationSeeds() []SeedPair {
	out := make([]SeedPair, len(pathMutationSeeds))
	copy(out, pathMutationSeeds)
	return out
}

// EncodingJSONSeeds returns the raw data-only seeds for the encoding/json
// differential fuzzer.
func EncodingJSONSeeds() [][]byte {
	out := make([][]byte, len(encodingJSONSeeds))
	copy(out, encodingJSONSeeds)
	return out
}

// AddCorpus registers ALL seed corpora (structure-aware + path-mutation +
// encoding/json) with a testing.F. For structure-aware harnesses this means
// each seed is added as a (data, path) pair; the encoding/json data-only
// seeds are added as (data, "") pairs so the same (data, path) fuzz function
// signature works for all of them.
func AddCorpus(f *testing.F) {
	for _, s := range structureAwareSeeds {
		f.Add(s.Data, s.Path)
	}
	for _, s := range pathMutationSeeds {
		f.Add(s.Data, s.Path)
	}
	for _, d := range encodingJSONSeeds {
		f.Add(d, []byte(""))
	}
}

// AddCorpusDataOnly registers only the data bytes (for single-argument fuzz
// functions like the encoding/json differential fuzzer that do not take a
// path). Every data-only seed from all corpora is included.
func AddCorpusDataOnly(f *testing.F) {
	for _, s := range structureAwareSeeds {
		f.Add(s.Data)
	}
	for _, s := range pathMutationSeeds {
		f.Add(s.Data)
	}
	for _, d := range encodingJSONSeeds {
		f.Add(d)
	}
}
