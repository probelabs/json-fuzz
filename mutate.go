// Package jsonfuzz — JSON-aware mutation operators.
//
// Faithful port of every mutation operator from buger/jsonparser's
// json_fuzz_test.go. Each operator targets a structural boundary where the
// parser's state machine has to make a transition. Truncating or corrupting
// at these positions exercises the error-recovery paths that hide bugs.
//
// Every operator returns a NEW slice (never mutates the input in place)
// because the fuzz engine may reuse the input buffer across iterations.
//
// Operators ported (all 11 from mutationOps registry):
//   - TruncateAtValueBoundary   (cut right after ':')
//   - TruncateMidKey             (cut inside a string key)
//   - TruncateMidStructure       (cut after unclosed '{' or '[')
//   - TruncateMidEscape          (cut inside \uXXXX)
//   - TruncateMidElement         (cut inside an array element)
//   - DuplicateKey               (inject duplicate object key)
//   - ByteflipAtStructuralByte   (flip byte at {,},[,],:,,,")
//   - InjectInvalidUTF8          (insert invalid UTF-8 in a string)
//   - InjectLoneSurrogate        (corrupt \uXXXX into lone surrogate)
//   - InjectUnbalancedOpen       (insert unmatched '{' or '[')
//   - InjectMismatchedCloser     (swap '}' for ']' or vice versa)

package jsonfuzz

import "math/rand"

// MutationOp is a JSON-aware mutation: it takes valid (or near-valid) JSON
// bytes and returns a mutated copy with a structural break introduced at a
// known-dangerous boundary.
type MutationOp func(r *rand.Rand, data []byte) []byte

// MutationOps is the registry of all operators. ApplyMutation picks one at
// random. The path-side operators (injectEmptyKeyComponent /
// injectOobArrayIndex) are handled by InjectPathHazard.
var MutationOps = []MutationOp{
	TruncateAtValueBoundary,
	TruncateMidKey,
	TruncateMidStructure,
	TruncateMidEscape,
	TruncateMidElement,
	DuplicateKey,
	ByteflipAtStructuralByte,
	InjectInvalidUTF8,
	InjectLoneSurrogate,
	InjectUnbalancedOpen,
	InjectMismatchedCloser,
}

// ApplyMutation picks one operator at random and applies it.
func ApplyMutation(r *rand.Rand, data []byte) []byte {
	if len(data) < 2 {
		return data
	}
	op := MutationOps[r.Intn(len(MutationOps))]
	return op(r, data)
}

// findStructuralBytes returns the positions of all bytes in data that match
// any of targets. Returns nil if none are found.
func findStructuralBytes(data []byte, targets ...byte) []int {
	var pos []int
	for i, b := range data {
		for _, t := range targets {
			if b == t {
				pos = append(pos, i)
				break
			}
		}
	}
	return pos
}

// TruncateAtValueBoundary cuts the document right after a ':' (before the
// value starts). This is the OSS-Fuzz sentinel_value_boundary class: the
// parser must not dereference past the cut when looking for the value token.
func TruncateAtValueBoundary(r *rand.Rand, data []byte) []byte {
	pos := findStructuralBytes(data, ':')
	if len(pos) == 0 {
		return data
	}
	cut := pos[r.Intn(len(pos))] + 1
	if cut > len(data) {
		cut = len(data)
	}
	out := make([]byte, cut)
	copy(out, data[:cut])
	return out
}

// TruncateMidKey cuts inside a string key. The cut is placed between the
// opening '"' of a key and its closing '"'. This is the truncated_mid_key
// class: the parser's Unescape routine must detect the unterminated string.
func TruncateMidKey(r *rand.Rand, data []byte) []byte {
	var cuts []int
	for i := 1; i < len(data); i++ {
		if data[i] != '"' {
			continue
		}
		j := i - 1
		for j >= 0 && (data[j] == ' ' || data[j] == '\t' || data[j] == '\n' || data[j] == '\r') {
			j--
		}
		if j < 0 || (data[j] != '{' && data[j] != ',') {
			continue
		}
		end := -1
		for k := i + 1; k < len(data); k++ {
			if data[k] == '"' && data[k-1] != '\\' {
				end = k
				break
			}
		}
		lo := i + 1
		hi := end
		if hi < 0 || hi > len(data) {
			hi = len(data)
		}
		if hi > lo {
			cuts = append(cuts, lo+r.Intn(hi-lo))
		}
	}
	if len(cuts) == 0 {
		return data
	}
	cut := cuts[r.Intn(len(cuts))]
	out := make([]byte, cut)
	copy(out, data[:cut])
	return out
}

// TruncateMidStructure cuts after an unclosed '{' or '['. This is the
// truncated_mid_structure class: the parser must detect the missing closing
// token and return a clean MalformedObjectError / MalformedArrayError.
func TruncateMidStructure(r *rand.Rand, data []byte) []byte {
	pos := findStructuralBytes(data, '{', '[')
	if len(pos) == 0 {
		return data
	}
	open := pos[r.Intn(len(pos))]
	if open+1 >= len(data) {
		return data
	}
	cut := open + 1 + r.Intn(len(data)-open-1)
	out := make([]byte, cut)
	copy(out, data[:cut])
	return out
}

// TruncateMidEscape cuts inside a \uXXXX escape sequence. This is the
// truncated_escape_sequence class: the parser's Unescape routine must
// detect the truncated escape and return a malformed-string error.
func TruncateMidEscape(r *rand.Rand, data []byte) []byte {
	var cuts []int
	for i := 0; i+1 < len(data); i++ {
		if data[i] != '\\' || data[i+1] != 'u' {
			continue
		}
		lo := i + 2
		hi := i + 6
		if hi > len(data) {
			hi = len(data)
		}
		if hi > lo {
			cuts = append(cuts, lo+r.Intn(hi-lo))
		}
	}
	if len(cuts) == 0 {
		out := make([]byte, 0, len(data)+5)
		out = append(out, data...)
		out = append(out, '"', '\\', 'u', '3', '0')
		return out
	}
	cut := cuts[r.Intn(len(cuts))]
	out := make([]byte, cut)
	copy(out, data[:cut])
	return out
}

// TruncateMidElement cuts inside an array element, after a '[' or ','. The
// truncated_mid_element class: the parser must not read past the cut when
// scanning for the element's value type.
func TruncateMidElement(r *rand.Rand, data []byte) []byte {
	var pos []int
	for i, b := range data {
		if (b == '[' || b == ',') && i+2 < len(data) {
			pos = append(pos, i)
		}
	}
	if len(pos) == 0 {
		return data
	}
	anchor := pos[r.Intn(len(pos))]
	cut := anchor + 1 + r.Intn(len(data)-anchor-1)
	out := make([]byte, cut)
	copy(out, data[:cut])
	return out
}

// DuplicateKey injects a duplicate object key, turning {"k":1} into
// {"k":1,"k":1}. This exercises duplicate-key handling: the parser should
// return the first value for Get without structural corruption.
func DuplicateKey(r *rand.Rand, data []byte) []byte {
	for i := 0; i+2 < len(data); i++ {
		if data[i] != '"' {
			continue
		}
		keyEnd := -1
		for k := i + 1; k < len(data); k++ {
			if data[k] == '"' && data[k-1] != '\\' {
				keyEnd = k
				break
			}
		}
		if keyEnd == -1 || keyEnd+1 >= len(data) || data[keyEnd+1] != ':' {
			continue
		}
		valEnd := keyEnd + 2
		depth := 0
		inStr := false
	done:
		for valEnd < len(data) {
			b := data[valEnd]
			if inStr {
				if b == '"' && data[valEnd-1] != '\\' {
					inStr = false
				}
			} else {
				switch b {
				case '"':
					inStr = true
				case '{', '[':
					depth++
				case '}', ']':
					if depth == 0 {
						break done
					}
					depth--
				case ',':
					if depth == 0 {
						break done
					}
				}
			}
			valEnd++
		}
		if valEnd <= keyEnd+2 || valEnd > len(data) {
			continue
		}
		pair := data[i:valEnd]
		out := make([]byte, 0, len(data)+len(pair)+1)
		out = append(out, data[:valEnd]...)
		out = append(out, ',')
		out = append(out, pair...)
		out = append(out, data[valEnd:]...)
		return out
	}
	return data
}

// ByteflipAtStructuralByte flips a byte at a structural position ({, }, [,
// ], :, ,, "). This corrupts the document skeleton, exercising the parser's
// malformed-structure detection paths.
func ByteflipAtStructuralByte(r *rand.Rand, data []byte) []byte {
	pos := findStructuralBytes(data, '{', '}', '[', ']', ':', ',', '"')
	if len(pos) == 0 {
		return data
	}
	idx := pos[r.Intn(len(pos))]
	out := make([]byte, len(data))
	copy(out, data)
	out[idx] ^= byte(1 + r.Intn(255))
	return out
}

// stringInsertionPoints returns the byte positions of all unescaped closing
// '"' chars that terminate a string body in data. Used by mutation operators
// that need to inject bytes inside a JSON string.
func stringInsertionPoints(data []byte) []int {
	var pos []int
	inStr := false
	for i := 1; i < len(data); i++ {
		if data[i] != '"' || data[i-1] == '\\' {
			continue
		}
		if !inStr {
			inStr = true
		} else {
			pos = append(pos, i)
			inStr = false
		}
	}
	return pos
}

// InjectInvalidUTF8 inserts a raw invalid-UTF-8 byte sequence inside a JSON
// string value. Targets the parser's UTF-8 validation path: the parser must
// reject cleanly, never panic. Covers overlong encodings (0xC0 0xAF),
// truncated sequences (lone leading byte), never-valid bytes (0xFF / 0xFE),
// and a UTF-8-encoded surrogate (which encoding/json rejects but some
// parsers accept).
func InjectInvalidUTF8(r *rand.Rand, data []byte) []byte {
	positions := stringInsertionPoints(data)
	if len(positions) == 0 {
		return data
	}
	pos := positions[r.Intn(len(positions))]
	invalid := [][]byte{
		{0xC0, 0xAF},            // overlong '/'
		{0xC1, 0xBF},            // overlong 2-byte
		{0xE0, 0x80, 0xAF},      // overlong 3-byte
		{0xF0, 0x80, 0x80, 0x80}, // overlong 4-byte
		{0xE0},                  // truncated 3-byte (lone leading byte)
		{0xF0, 0x80},            // truncated 4-byte
		{0xFF},                  // never-valid byte
		{0xFE},                  // never-valid byte
		{0xED, 0xA0, 0x80},      // UTF-8 encoding of U+D800 (lone surrogate)
	}
	seq := invalid[r.Intn(len(invalid))]
	out := make([]byte, 0, len(data)+len(seq))
	out = append(out, data[:pos]...)
	out = append(out, seq...)
	out = append(out, data[pos:]...)
	return out
}

// InjectLoneSurrogate corrupts a string by replacing a `\uXXXX` escape with
// a lone surrogate escape (\uD800 / \uDC00 alone, or a high-high pair).
// Targets the escape decoder's surrogate-combination path: it must refuse to
// combine these into a valid code point and must reject the string cleanly.
// If no `\u` escape exists in data, the operator inserts a lone surrogate
// escape at a random string-body position instead.
func InjectLoneSurrogate(r *rand.Rand, data []byte) []byte {
	var escPos []int
	for i := 0; i+1 < len(data); i++ {
		if data[i] == '\\' && data[i+1] == 'u' {
			escPos = append(escPos, i)
		}
	}
	if len(escPos) > 0 {
		pos := escPos[r.Intn(len(escPos))]
		end := pos + 6
		if end > len(data) {
			end = len(data)
		}
		var seq []byte
		switch r.Intn(3) {
		case 0:
			seq = []byte(`\uD800`)
		case 1:
			seq = []byte(`\uDC00`)
		default:
			seq = []byte(`\uD800\uD800`)
		}
		out := make([]byte, 0, len(data)-6+len(seq))
		out = append(out, data[:pos]...)
		out = append(out, seq...)
		out = append(out, data[end:]...)
		return out
	}
	positions := stringInsertionPoints(data)
	if len(positions) == 0 {
		return data
	}
	pos := positions[r.Intn(len(positions))]
	seq := []byte(`\uD800`)
	out := make([]byte, 0, len(data)+len(seq))
	out = append(out, data[:pos]...)
	out = append(out, seq...)
	out = append(out, data[pos:]...)
	return out
}

// InjectUnbalancedOpen inserts unmatched '{' or '[' opens at a random
// position. This produces structures the grammar generator CANNOT emit:
// every generator-produced container is balanced by construction. The
// parser's blockEnd / depth-tracking code must detect the missing closer
// and return a clean error rather than reading past EOF.
func InjectUnbalancedOpen(r *rand.Rand, data []byte) []byte {
	const maxInserts = 8
	n := 1 + r.Intn(maxInserts)
	open := byte('{')
	if r.Intn(2) == 0 {
		open = '['
	}
	pos := 0
	if r.Intn(2) == 0 {
		pos = r.Intn(len(data) + 1)
	}
	out := make([]byte, 0, len(data)+n)
	out = append(out, data[:pos]...)
	for i := 0; i < n; i++ {
		out = append(out, open)
	}
	out = append(out, data[pos:]...)
	return out
}

// InjectMismatchedCloser swaps a closing '}' for ']' (or vice versa).
// The grammar generator always pairs '{' with '}' and '[' with ']'; this
// operator produces the cross-type mismatch class ([{...}] → [{...]}) that
// stresses blockEnd's open/close pairing logic.
func InjectMismatchedCloser(r *rand.Rand, data []byte) []byte {
	closers := findStructuralBytes(data, '}', ']')
	if len(closers) == 0 {
		return data
	}
	idx := closers[r.Intn(len(closers))]
	out := make([]byte, len(data))
	copy(out, data)
	if out[idx] == '}' {
		out[idx] = ']'
	} else {
		out[idx] = '}'
	}
	return out
}
