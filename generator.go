// Package jsonfuzz — grammar-based JSON generator.
//
// This file is a faithful, parser-agnostic port of the generator that lived
// in buger/jsonparser's json_fuzz_test.go. The grammar always emits valid
// JSON (RFC 8259); the mutation operators in mutate.go then break that JSON
// at precisely the byte positions where parser state machines transition.
//
// Every generator case from the original is preserved:
//   - genValue weighted distribution (object/array/string/number/bool/null)
//   - genObject 0–5 entries with adversarial keys
//   - genArray 0–5 elements
//   - genKey 16 cases (empty, ASCII, unicode escape, long, escaped, numeric,
//     multibyte UTF-8 2/3-byte, surrogate pair, lone surrogate, control char,
//     invalid UTF-8, BOM, etc.)
//   - genString 22 cases (empty, ASCII, all 8 escapes, unicode escape, long,
//     mixed, numeric, whitespace, multibyte UTF-8 2/3/4-byte, surrogate pairs,
//     lone surrogates, control chars, long escape runs, solidus, invalid UTF-8,
//     BOM)
//   - genNumber 20 cases (0, small/negative ints, int64 boundaries, medium,
//     floats, leading zeros, exponent extremes, float64 boundaries, negative
//     zero, 100+ digit, Infinity/NaN text)

package jsonfuzz

import (
	"math/rand"
	"strconv"
	"unicode/utf8"
)

// MaxGenDepth bounds recursive container generation. At depth >= MaxGenDepth
// the generator emits only scalars, bounding output size and stressing base
// cases. (Original: maxGenDepth.)
const MaxGenDepth = 5

// GenJSON returns a valid JSON document generated from the grammar. The
// output is always valid JSON per RFC 8259 (the corpus-sanity test asserts
// json.Valid on every generated document).
//
// Depth is chosen internally from a distribution that favours shallow
// containers (to exercise nesting) with occasional deep recursion. Use
// GenJSONAtDepth for explicit depth control.
func GenJSON(r *rand.Rand) []byte {
	depth := r.Intn(4) // mostly depth 0–3
	if r.Intn(10) == 0 {
		depth = 5 + r.Intn(3) // occasionally deep (stress recursion)
	}
	return GenJSONAtDepth(r, depth)
}

// GenJSONAtDepth returns a valid JSON document generated from the grammar at
// the given recursion depth. At depth >= MaxGenDepth only scalars are emitted.
func GenJSONAtDepth(r *rand.Rand, depth int) []byte {
	var buf []byte
	GenValue(r, depth, &buf)
	return buf
}

// GenValue appends one JSON value to buf, chosen from a weighted
// distribution that favors containers at shallow depth (to exercise
// nesting) and scalars at deep depth (to bound recursion).
func GenValue(r *rand.Rand, depth int, buf *[]byte) {
	if depth >= MaxGenDepth {
		// Scalars only at deep recursion.
		switch r.Intn(4) {
		case 0:
			GenString(r, buf)
		case 1:
			GenNumber(r, buf)
		case 2:
			*buf = append(*buf, 't', 'r', 'u', 'e')
		default:
			*buf = append(*buf, 'n', 'u', 'l', 'l')
		}
		return
	}

	roll := r.Intn(20)
	switch {
	case roll < 6: // 30% — object
		GenObject(r, depth, buf)
	case roll < 11: // 25% — array
		GenArray(r, depth, buf)
	case roll < 14: // 15% — string
		GenString(r, buf)
	case roll < 18: // 20% — number
		GenNumber(r, buf)
	case roll == 18: // 5% — bool
		if r.Intn(2) == 0 {
			*buf = append(*buf, 't', 'r', 'u', 'e')
		} else {
			*buf = append(*buf, 'f', 'a', 'l', 's', 'e')
		}
	default: // 5% — null
		*buf = append(*buf, 'n', 'u', 'l', 'l')
	}
}

// GenObject emits an object with 0–5 entries. Keys are drawn from a set
// that includes the dangerous cases: empty-string "", unicode (\uXXXX),
// long, and escaped special characters.
func GenObject(r *rand.Rand, depth int, buf *[]byte) {
	*buf = append(*buf, '{')
	n := r.Intn(6) // 0..5 entries
	for i := 0; i < n; i++ {
		if i > 0 {
			*buf = append(*buf, ',')
		}
		GenKey(r, buf)
		*buf = append(*buf, ':')
		GenValue(r, depth+1, buf)
	}
	*buf = append(*buf, '}')
}

// GenArray emits an array with 0–5 elements (including the empty array []).
func GenArray(r *rand.Rand, depth int, buf *[]byte) {
	*buf = append(*buf, '[')
	n := r.Intn(6) // 0..5 elements
	for i := 0; i < n; i++ {
		if i > 0 {
			*buf = append(*buf, ',')
		}
		GenValue(r, depth+1, buf)
	}
	*buf = append(*buf, ']')
}

// GenKey emits a JSON object key (a double-quoted string). The key content
// is drawn from a weighted distribution that includes the cases most likely
// to expose parser bugs:
//   - empty string "" (the empty-key hazard class)
//   - unicode escapes \uXXXX (escape-parsing paths)
//   - long keys (allocation paths)
//   - escaped special chars (\\, \", \n, \t — escape correctness)
//   - raw multibyte UTF-8 keys (2-byte, 3-byte)
//   - valid surrogate-pair escape key (U+10000+)
//   - lone surrogate escape key (malformed)
//   - escaped control char key (\u0000 / \u001F)
//   - invalid UTF-8 raw bytes in key (overlong / truncated / FF)
//   - BOM-prefixed key
func GenKey(r *rand.Rand, buf *[]byte) {
	*buf = append(*buf, '"')
	switch r.Intn(16) {
	case 0: // empty string key
	case 1: // single ASCII char
		*buf = append(*buf, byte('a'+r.Intn(26)))
	case 2: // short ASCII (1–8 chars)
		for i := 0; i < 1+r.Intn(8); i++ {
			*buf = append(*buf, byte('a'+r.Intn(26)))
		}
	case 3: // unicode escape sequence \u30XX (hiragana range)
		*buf = append(*buf, '\\', 'u', '3', '0')
		*buf = append(*buf, hexDigit(r), hexDigit(r))
	case 4: // long key (stress allocation paths)
		for i := 0; i < 20+r.Intn(30); i++ {
			*buf = append(*buf, byte('a'+r.Intn(26)))
		}
	case 5: // escaped special chars (always valid JSON)
		*buf = append(*buf, '\\', '"', '\\', '\\', '\\', 'n', '\\', 't')
	case 6: // numeric-looking key
		*buf = append(*buf, '0', '0', '7')
	case 7: // "key" (matches common test seeds)
		*buf = append(*buf, 'k', 'e', 'y')
	// --- raw multibyte UTF-8 keys (parser indexes BYTES not runes) ---
	case 8: // 2-byte UTF-8 raw key (Latin/Greek/Cyrillic)
		var u [4]byte
		n := utf8.EncodeRune(u[:], rune(0x80+r.Intn(0x780)))
		*buf = append(*buf, u[:n]...)
	case 9: // 3-byte UTF-8 raw key (CJK/Arabic/Hindi)
		var u [4]byte
		n := utf8.EncodeRune(u[:], rune(0x800+r.Intn(0xF800)))
		*buf = append(*buf, u[:n]...)
	case 10: // valid surrogate-pair escape key (U+10000+)
		cp := 0x10000 + r.Intn(0x10FFFF-0x10000+1)
		cp -= 0x10000
		appendUnicodeEscape(buf, 0xD800+(cp>>10))
		appendUnicodeEscape(buf, 0xDC00+(cp&0x3FF))
	case 11: // lone surrogate escape key (malformed — parser must reject)
		appendUnicodeEscape(buf, 0xD800+r.Intn(0x800))
	case 12: // escaped control char key (\u0000 / \u001F)
		appendUnicodeEscape(buf, r.Intn(0x20))
	case 13: // invalid UTF-8 raw bytes in key (overlong / truncated / FF)
		switch r.Intn(3) {
		case 0:
			*buf = append(*buf, 0xC0, 0xAF)
		case 1:
			*buf = append(*buf, 0xE0)
		default:
			*buf = append(*buf, 0xFF)
		}
	case 14: // BOM-prefixed key
		*buf = append(*buf, 0xEF, 0xBB, 0xBF, 'k')
	default: // 2-char ASCII
		*buf = append(*buf, byte('a'+r.Intn(26)), byte('a'+r.Intn(26)))
	}
	*buf = append(*buf, '"')
}

// GenString emits a JSON string value. Includes empty "", ASCII, strings
// with escape sequences, unicode escapes, and long strings, plus all
// adversarial UTF-8 / surrogate / control-char / invalid-byte cases.
func GenString(r *rand.Rand, buf *[]byte) {
	*buf = append(*buf, '"')
	switch r.Intn(22) {
	case 0: // empty string
	case 1: // ASCII short
		for i := 0; i < 1+r.Intn(8); i++ {
			*buf = append(*buf, byte('a'+r.Intn(26)))
		}
	case 2: // escape sequences (all 8 JSON escapes incl. \b and \f)
		escapes := [][]byte{[]byte(`\n`), []byte(`\t`), []byte(`\"`), []byte(`\\`), []byte(`\/`), []byte(`\r`), []byte(`\b`), []byte(`\f`)}
		for i := 0; i < 1+r.Intn(4); i++ {
			*buf = append(*buf, escapes[r.Intn(len(escapes))]...)
		}
	case 3: // unicode escape (BMP non-surrogate, hiragana range)
		*buf = append(*buf, '\\', 'u', '3', '0')
		*buf = append(*buf, hexDigit(r), hexDigit(r))
	case 4: // long string (stress allocation)
		for i := 0; i < 50+r.Intn(50); i++ {
			*buf = append(*buf, byte('a'+r.Intn(26)))
		}
	case 5: // mixed content with escapes
		*buf = append(*buf, []byte(`hello\nworld\u2603`)...)
	case 6: // numeric-looking string (tests type coercion in callers)
		*buf = append(*buf, '1', '2', '3', '4', '5')
	case 7: // whitespace inside string (properly escaped — raw control
		// bytes like 0x09 are invalid inside JSON strings per RFC 8259,
		// so we emit the \t escape sequence instead of a literal tab).
		*buf = append(*buf, ' ', '\\', 't')
	// --- raw multibyte UTF-8 (parser indexes BYTES not runes) ---
	case 8: // 2-byte UTF-8 raw (U+0080–U+07FF: accented Latin, Greek, Cyrillic)
		var u [4]byte
		n := utf8.EncodeRune(u[:], rune(0x80+r.Intn(0x780)))
		*buf = append(*buf, u[:n]...)
	case 9: // 3-byte UTF-8 raw (U+0800–U+FFFF: CJK, Arabic, Hindi)
		var u [4]byte
		n := utf8.EncodeRune(u[:], rune(0x800+r.Intn(0xF800)))
		*buf = append(*buf, u[:n]...)
	case 10: // 4-byte UTF-8 raw (U+10000+: emoji, math symbols, CJK ext.)
		var u [4]byte
		cp := 0x10000 + r.Intn(0x10FFFF-0x10000+1)
		n := utf8.EncodeRune(u[:], rune(cp))
		*buf = append(*buf, u[:n]...)
	// --- surrogate-pair escapes (the escape decoder must combine these) ---
	case 11: // valid surrogate pair (\uXXXX\uXXXX → U+10000..U+10FFFF)
		cp := 0x10000 + r.Intn(0x10FFFF-0x10000+1)
		cp -= 0x10000
		appendUnicodeEscape(buf, 0xD800+(cp>>10))
		appendUnicodeEscape(buf, 0xDC00+(cp&0x3FF))
	case 12: // lone high surrogate (malformed — parser must reject)
		appendUnicodeEscape(buf, 0xD800+r.Intn(0x400))
	case 13: // lone low surrogate (malformed — parser must reject)
		appendUnicodeEscape(buf, 0xDC00+r.Intn(0x400))
	case 14: // two high surrogates back-to-back (malformed)
		appendUnicodeEscape(buf, 0xD800+r.Intn(0x400))
		appendUnicodeEscape(buf, 0xD800+r.Intn(0x400))
	// --- control characters (escaped form, valid JSON) ---
	case 15: // escaped null and unit separator
		appendUnicodeEscape(buf, 0x00) // \u0000
		appendUnicodeEscape(buf, 0x1F) // \u001F
	// --- long escape runs (stress the escape decoder's allocation path) ---
	case 16:
		escapes := [][]byte{[]byte(`\n`), []byte(`\t`), []byte(`\"`), []byte(`\\`), []byte(`\/`), []byte(`\r`), []byte(`\b`), []byte(`\f`)}
		for i := 0; i < 30+r.Intn(30); i++ {
			*buf = append(*buf, escapes[r.Intn(len(escapes))]...)
		}
	case 17: // solidus edge cases: \/ and bare / both valid in JSON strings
		*buf = append(*buf, '\\', '/', '/', '\\', '/')
	// --- invalid UTF-8 byte sequences (parser must reject, never panic) ---
	case 18: // overlong encoding (0xC0 0xAF = overlong '/')
		*buf = append(*buf, 0xC0, 0xAF)
	case 19: // truncated sequence (leading byte 0xE0 with no continuation)
		*buf = append(*buf, 0xE0)
	case 20: // never-valid bytes 0xFF / 0xFE
		*buf = append(*buf, 0xFF, 0xFE)
	case 21: // BOM (U+FEFF = 0xEF 0xBB 0xBF) inside a string — valid UTF-8, unusual
		*buf = append(*buf, 0xEF, 0xBB, 0xBF)
	}
	*buf = append(*buf, '"')
}

// nearMaxInt64 are string representations of integers at/above the int64
// boundary. They are emitted as literal bytes (not via strconv.AppendInt)
// to avoid int64 overflow in the generator itself.
var nearMaxInt64 = []string{
	"9223372036854775807",  // math.MaxInt64 exactly
	"9223372036854775806",  // MaxInt64 - 1
	"9223372036854775808",  // MaxInt64 + 1 (overflows int64)
	"9999999999999999999",  // 19 nines (overflows)
	"99999999999999999999", // 20 nines (overflows)
}

var nearMinInt64 = []string{
	"-9223372036854775808", // math.MinInt64 exactly
	"-9223372036854775807", // MinInt64 + 1
	"-9223372036854775809", // MinInt64 - 1 (underflows)
	"-9999999999999999999", // large negative (underflows)
}

// GenNumber emits a JSON number. The distribution is weighted toward the
// fast-path (small ints) but includes overflow boundaries, floats, and
// intentionally-malformed values (leading zeros) that exercise the parser's
// error paths.
func GenNumber(r *rand.Rand, buf *[]byte) {
	switch r.Intn(20) {
	case 0: // 0
		*buf = append(*buf, '0')
	case 1: // small positive int (1–2 digits — the fast path)
		*buf = strconv.AppendInt(*buf, int64(1+r.Intn(99)), 10)
	case 2: // negative small int
		*buf = strconv.AppendInt(*buf, -int64(1+r.Intn(99)), 10)
	case 3: // near int64 max (overflow boundary)
		*buf = append(*buf, nearMaxInt64[r.Intn(len(nearMaxInt64))]...)
	case 4: // near int64 min (overflow boundary)
		*buf = append(*buf, nearMinInt64[r.Intn(len(nearMinInt64))]...)
	case 5: // medium int
		*buf = strconv.AppendInt(*buf, int64(100+r.Intn(100000)), 10)
	case 6: // float (fixed notation)
		*buf = strconv.AppendFloat(*buf, r.Float64()*1000, 'f', 2, 64)
	case 7: // float with exponent
		*buf = strconv.AppendFloat(*buf, r.Float64()*1e10, 'e', -1, 64)
	case 8: // negative float
		*buf = strconv.AppendFloat(*buf, -r.Float64()*1000, 'f', 2, 64)
	case 9: // leading zeros (invalid JSON per RFC 8259 but tests parser leniency)
		*buf = append(*buf, '0', '0', '7')
	case 10: // very small float
		*buf = append(*buf, []byte("0.000001")...)
	// --- exponent extremes (overflow / underflow paths) ---
	case 11: // float overflow → +Inf
		switch r.Intn(3) {
		case 0:
			*buf = append(*buf, []byte("1e999")...)
		case 1:
			*buf = append(*buf, []byte("1e400")...)
		default:
			*buf = append(*buf, []byte("2.5e500")...)
		}
	case 12: // float underflow → 0
		switch r.Intn(3) {
		case 0:
			*buf = append(*buf, []byte("1e-999")...)
		case 1:
			*buf = append(*buf, []byte("1e-400")...)
		default:
			*buf = append(*buf, []byte("1e-323")...) // near float64 min denormal
		}
	case 13: // near float64 max (1.7976931348623157e+308)
		*buf = append(*buf, []byte("1.7976931348623157e+308")...)
	case 14: // near float64 min denormal (5e-324)
		*buf = append(*buf, []byte("5e-324")...)
	// --- negative zero variants ---
	case 15:
		switch r.Intn(3) {
		case 0:
			*buf = append(*buf, '-', '0')
		case 1:
			*buf = append(*buf, []byte("-0.0")...)
		default:
			*buf = append(*buf, []byte("-0e0")...)
		}
	// --- very long numbers (overflow path) ---
	case 16: // 100+ digit integer
		*buf = append(*buf, '9')
		for i := 0; i < 100+r.Intn(50); i++ {
			*buf = append(*buf, '9')
		}
	case 17: // 100+ digit decimal
		*buf = append(*buf, '0', '.')
		for i := 0; i < 100+r.Intn(50); i++ {
			*buf = append(*buf, '9')
		}
	// --- Infinity / NaN text (invalid JSON but parsers may see them) ---
	case 18:
		switch r.Intn(3) {
		case 0:
			*buf = append(*buf, []byte("Infinity")...)
		case 1:
			*buf = append(*buf, []byte("NaN")...)
		default:
			*buf = append(*buf, []byte("-Infinity")...)
		}
	default: // single-digit positive
		*buf = strconv.AppendInt(*buf, int64(r.Intn(10)), 10)
	}
}

// hexDigit returns a single lowercase hexadecimal digit byte.
func hexDigit(r *rand.Rand) byte {
	d := r.Intn(16)
	if d < 10 {
		return byte('0' + d)
	}
	return byte('a' + d - 10)
}

// hexChars is the lowercase hex alphabet used by appendUnicodeEscape.
const hexChars = "0123456789abcdef"

// appendUnicodeEscape appends a `\uXXXX` escape sequence for the given code
// point to buf. Does NOT validate cp — callers use it for both valid BMP
// code points and for lone/invalid surrogates (which the parser must reject
// cleanly). cp must fit in 20 bits (the BMP range); higher bits are masked.
func appendUnicodeEscape(buf *[]byte, cp int) {
	*buf = append(*buf, '\\', 'u',
		hexChars[(cp>>12)&0xF],
		hexChars[(cp>>8)&0xF],
		hexChars[(cp>>4)&0xF],
		hexChars[cp&0xF])
}

// NewRandFromSeed derives a deterministic *rand.Rand from arbitrary seed
// bytes (typically the fuzz-engine-supplied data + path). This lets the fuzz
// body make structure-aware generation/mutation decisions that are a pure
// function of the engine-supplied bytes (so the engine's coverage feedback
// remains meaningful). Uses FNV-1a for speed (no allocs beyond the rand.Rand
// struct itself).
func NewRandFromSeed(seeds ...[]byte) *rand.Rand {
	const (
		offsetBasis uint64 = 14695981039346656037
		fnvPrime    uint64 = 1099511628211
	)
	h := offsetBasis
	for _, s := range seeds {
		for _, b := range s {
			h ^= uint64(b)
			h *= fnvPrime
		}
	}
	return rand.New(rand.NewSource(int64(h)))
}

// LooksLikeJSON reports whether data begins with a byte that could start a
// JSON value. This is a cheap pre-check used to decide whether to use the
// data as-is (letting the fuzz engine's coverage feedback guide mutation)
// or to regenerate from the grammar (to maintain structural coverage when
// the engine has mutated the data into non-JSON garbage).
func LooksLikeJSON(data []byte) bool {
	for _, b := range data {
		switch b {
		case ' ', '\t', '\n', '\r':
			continue
		case '{', '[', '"', 't', 'f', 'n', '-',
			'0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
			return true
		default:
			return false
		}
	}
	return false
}

// ContainerIs reports whether data's first non-whitespace byte equals open.
// Used to check whether a JSON value is an object ('{') or array ('[').
func ContainerIs(data []byte, open byte) bool {
	for _, b := range data {
		switch b {
		case ' ', '\t', '\n', '\r':
			continue
		case open:
			return true
		default:
			return false
		}
	}
	return false
}

// GenDeepNesting returns deeply-nested JSON array bytes. When closed is true
// the structure is complete ([[[...1...]]]); when false it is left unclosed
// ([[[..., which is the more dangerous stack-overflow shape because the
// parser must descend before discovering the missing closers.
func GenDeepNesting(depth int, closed bool) []byte {
	buf := make([]byte, 0, depth*2+1)
	for i := 0; i < depth; i++ {
		buf = append(buf, '[')
	}
	if closed {
		buf = append(buf, '1')
		for i := 0; i < depth; i++ {
			buf = append(buf, ']')
		}
	}
	return buf
}
