// Package jsonfuzz — adversarial key-path generator and path utilities.
//
// Faithful port of the path-related helpers from buger/jsonparser's
// json_fuzz_test.go and path_fuzz_test.go:
//   - genKeyPath / genPathComponent (adversarial path generation)
//   - injectPathHazard (empty-key / OOB-index injection)
//   - splitPathComponents → SplitPath (split fuzz path bytes on '/')
//   - pathShapeMatchesRoot (root container-type compatibility check)
//   - pathShapeMatchesData (deep per-level container-type check)

package jsonfuzz

import (
	"math/rand"
	"strconv"
)

// SplitPath interprets the fuzz path bytes as a '/'-separated list of key
// components. Empty segments (from "", "a/", "/a", "a//b", etc.) become ""
// key components — the input shape that exposes the empty-key hazard class.
//
// An empty path-bytes slice yields a single "" component (distinct from
// "no keys" which means "return the root"); the empty-string component
// exercises the `keys[0] == ""` hazard.
//
// '/' is chosen as the separator because it is rare in real JSON keys
// (so most mutated paths survive as a single component) but trivially
// produced by the mutation engine.
func SplitPath(path []byte) []string {
	s := string(path)
	if len(s) == 0 {
		return []string{""}
	}
	// Use a simple split that preserves empty segments (matching
	// strings.Split behaviour on a containing string).
	return splitOnSlash(s)
}

// splitOnSlash splits s on '/' preserving all empty segments, exactly
// mirroring strings.Split(s, "/").
func splitOnSlash(s string) []string {
	if s == "" {
		return []string{""}
	}
	if !containsByte(s, '/') {
		return []string{s}
	}
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '/' {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	out = append(out, s[start:])
	return out
}

func containsByte(s string, b byte) bool {
	for i := 0; i < len(s); i++ {
		if s[i] == b {
			return true
		}
	}
	return false
}

// GenKeyPath returns a variadic key path that targets known-dangerous
// dereference sites: empty strings (the empty-key hazard), [N] array-index
// syntax (the Set array-index-beyond-length hazard), out-of-range indices,
// and deeply-nested paths.
func GenKeyPath(r *rand.Rand) []string {
	n := 1 + r.Intn(4) // 1..4 components
	path := make([]string, n)
	for i := range path {
		path[i] = GenPathComponent(r)
	}
	return path
}

// GenPathComponent returns a single adversarial path component.
func GenPathComponent(r *rand.Rand) string {
	switch r.Intn(12) {
	case 0: // empty string (empty-key hazard — the 8th-panic class)
		return ""
	case 1: // valid array index in range
		return "[" + strconv.Itoa(r.Intn(5)) + "]"
	case 2: // out-of-range array index (array-index-beyond-length hazard)
		return "[99]"
	case 3: // very large array index
		return "[999999]"
	case 4: // malformed array index syntax (empty brackets)
		return "[]"
	case 5: // negative index
		return "[-1]"
	case 6: // unicode key
		return "すびほ"
	case 7: // key with a byte requiring JSON escaping in output
		return "a\"b"
	case 8: // "key" (matches seed corpus)
		return "key"
	case 9: // "a" (common test key)
		return "a"
	case 10: // long ASCII key
		return "abcdefghij"
	default: // single ASCII char
		return string(rune('a' + r.Intn(26)))
	}
}

// InjectPathHazard randomly injects an adversarial path component into an
// existing path. This implements the injectEmptyKeyComponent and
// injectOobArrayIndex operators.
func InjectPathHazard(r *rand.Rand, path []string) []string {
	switch r.Intn(3) {
	case 0: // injectEmptyKeyComponent — append "" to the path
		out := make([]string, len(path)+1)
		copy(out, path)
		out[len(path)] = ""
		return out
	case 1: // injectOobArrayIndex — append "[99]" to the path
		out := make([]string, len(path)+1)
		copy(out, path)
		out[len(path)] = "[99]"
		return out
	default: // replace with a grammar-generated adversarial path
		return GenKeyPath(r)
	}
}

// PathShapeMatchesRoot reports whether the path is semantically applicable
// to the JSON data's container structure at the ROOT level. Used to gate
// the json.Valid post-condition for Set/Delete.
//
// Returns false (soft-skip the post-condition) when ANY of these
// documented-open-bug conditions hold:
//
//   - First component is array-index syntax (`[N]`) on a non-array root
//     (array-index-on-object divergence).
//   - First component is object-key syntax on an array root.
//   - Any path component is the empty string (empty-key hazard class).
//   - Any path component is malformed array-index syntax (e.g. "[]",
//     "[abc]").
//   - Any path component contains bytes that require JSON-string escaping
//     in a key context (Set does not escape `"`, `\`, or control bytes
//     < 0x20).
//
// NOTE: this function only inspects the ROOT byte. For deep per-level
// checking use PathShapeMatchesData.
func PathShapeMatchesRoot(data []byte, path []string) bool {
	if len(path) == 0 {
		return true
	}
	for _, c := range path {
		if c == "" {
			return false
		}
		for i := 0; i < len(c); i++ {
			b := c[i]
			if b == '"' || b == '\\' || b < 0x20 {
				return false
			}
		}
		if len(c) > 0 && c[0] == '[' {
			if len(c) < 3 || c[len(c)-1] != ']' {
				return false
			}
			for i := 1; i < len(c)-1; i++ {
				if c[i] < '0' || c[i] > '9' {
					return false
				}
			}
		}
	}
	rootByte := byte(0)
	for _, b := range data {
		switch b {
		case ' ', '\t', '\n', '\r':
			continue
		default:
			rootByte = b
			goto found
		}
	}
	return false
found:
	isArrayIdx := len(path[0]) > 0 && path[0][0] == '['
	if isArrayIdx && rootByte != '[' {
		return false
	}
	if !isArrayIdx && rootByte == '[' {
		return false
	}
	return true
}

// PathShapeMatchesData is a stricter version of PathShapeMatchesRoot that
// also verifies container-type compatibility at EVERY nesting level, not
// just the root. This catches nested cross-type mismatches: an array-index
// path component ([N]) targeting a non-array value at depth > 0, or an
// object-key component targeting a non-object value.
//
// The resolve callback is the parser's Get-like function used to walk the
// path prefix. If the prefix doesn't resolve (Set would create intermediate
// structure), the function conservatively returns true — the json.Valid
// post-condition will still catch real corruption.
func PathShapeMatchesData(
	data []byte,
	path []string,
	resolve func(data []byte, path ...string) ([]byte, error),
) bool {
	if !PathShapeMatchesRoot(data, path) {
		return false
	}
	if len(path) < 2 {
		return true
	}
	current := data
	for i := 0; i < len(path)-1; i++ {
		comp := path[i]
		isArrayIdx := len(comp) > 0 && comp[0] == '['
		if isArrayIdx && !ContainerIs(current, '[') {
			return false
		}
		if !isArrayIdx && !ContainerIs(current, '{') {
			return false
		}
		val, err := resolve(current, comp)
		if err != nil {
			return true
		}
		current = val
	}
	last := path[len(path)-1]
	isLastArrayIdx := len(last) > 0 && last[0] == '['
	if isLastArrayIdx && !ContainerIs(current, '[') {
		return false
	}
	if !isLastArrayIdx && !ContainerIs(current, '{') {
		return false
	}
	return true
}
