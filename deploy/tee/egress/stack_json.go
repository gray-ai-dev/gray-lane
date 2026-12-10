package main

// Strict JSON for the relay-stack checks (S18, S19): which texts count as JSON, their comparison form,
// and the member and element access the request check needs.
//
// The comparison form (S32) is RFC 8785 (JCS) with every number token kept exactly as written: no
// whitespace, object members sorted by the UTF-16 code units of their names at every depth, strings in
// their minimal escaped form, `true`/`false`/`null`, and each number as the bytes of its token. JCS's
// own number rule reads a number as a double, so `9007199254740993` and `…992`, or `3`, `3.0` and `3e0`,
// would compare equal; here they differ, as do `1e2` and `1E2`, and `-0` and `0`. Two values are equal
// when their comparison forms are. The TypeScript side (@gray/lane's stack-digest.ts) writes the same
// form, and testdata/stack-vectors.json holds both to it.
//
// The parser is the standard library's encoding/json/jsontext (Go 1.27, no GOEXPERIMENT). It already
// refuses what the checks must refuse: a duplicate member name at any depth (compared after
// unescaping, RFC 7493 section 2.3), invalid UTF-8, and an escaped lone surrogate. The form is its own
// jsontext.Value.Format with ReorderRawObjects (RFC 8785 section 3.2.3 member order) and with
// CanonicalizeRawInts and CanonicalizeRawFloats off, which keeps each number token as written; Format
// re-escapes strings minimally and writes no whitespace by default. jsontext does all of this in one
// place and adds no module to this program, so the Dockerfile build stays network-free.
//
// Two rules are added on top, so that both sides of S19 call exactly the same texts JSON. The
// TypeScript side (@gray/lane's stack-digest.ts) gates a text with @gray/json's parseStrict, which
// is serde_json's reading: at most SERDE_MAX_DEPTH (127) nested containers, and a number that
// overflows a double is an error. jsontext allows 10000 levels and reads an overflowing number as
// ±MaxFloat64 (its jsonwire.ParseFloat clamps), where RFC 8785 has no form for it and JavaScript reads
// Infinity. So a text nested deeper than 127 containers, or holding a number whose nearest double is
// infinite, is not JSON here either.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	"errors"
	"io"
	"math"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// stackMaxDepth is serde_json's recursion limit as @gray/json holds it (SERDE_MAX_DEPTH,
// workers/packages/json/src/index.ts): 127 nested containers. The gateway reads every client body
// with that parser, so no stack request is nested deeper.
const stackMaxDepth = 127

// jsonWhitespace is the exact set of RFC 8259 §2 insignificant whitespace bytes (space, tab, CR, LF).
// Unlike bytes.TrimSpace, trimJSONSpace never strips \v, \f, or Unicode whitespace.
const jsonWhitespace = " \t\r\n"

func trimJSONSpace(b []byte) []byte {
	return bytes.Trim(b, jsonWhitespace)
}

var errStackNotJSON = errors.New("not strict JSON")

// checkStrictJSON accepts exactly one JSON value, optionally surrounded by whitespace, under
// jsontext's default rules plus the depth and finite-number rules above.
func checkStrictJSON(data []byte) error {
	// bytes.NewBuffer lets jsontext.NewDecoder parse directly from data without copying into an
	// intermediate buffer (important on 32 MiB bodies).
	dec := jsontext.NewDecoder(bytes.NewBuffer(data))
	values := 0
	for {
		tok, err := dec.ReadToken()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil || values > 0 {
			// A second top-level value: jsontext reads a stream of them, a body is one.
			return errStackNotJSON
		}
		switch tok.Kind() {
		case jsontext.KindBeginObject, jsontext.KindBeginArray:
			if dec.StackDepth() > stackMaxDepth {
				return errStackNotJSON
			}
		case jsontext.KindNumber:
			// The grammar is already checked; only the magnitude is. An underflow reads as zero,
			// as in JavaScript and serde_json.
			if f, _ := strconv.ParseFloat(tok.String(), 64); math.IsInf(f, 0) {
				return errStackNotJSON
			}
		}
		if dec.StackDepth() == 0 {
			values++
		}
	}
	if values != 1 {
		return errStackNotJSON
	}
	return nil
}

// formatComparisonForm returns the comparison form of a single strict JSON value via jsontext without
// mutating data. Used as the fallback for non-minimal string escapes in writeStackCanonical and sameStackJSON.
func formatComparisonForm(data []byte) ([]byte, error) {
	var out bytes.Buffer
	out.Grow(len(data) + 1)
	enc := jsontext.NewEncoder(&out,
		jsontext.ReorderRawObjects(true),
		jsontext.CanonicalizeRawInts(false),
		jsontext.CanonicalizeRawFloats(false),
	)
	if err := enc.WriteValue(jsontext.Value(data)); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(out.Bytes(), []byte("\n")), nil
}

// validStackNumber reports whether b is an exact RFC 8259 JSON number token with no surrounding
// whitespace, trailing bytes, or overflow to ±Inf (matching checkStrictJSON).
func validStackNumber(b []byte) bool {
	n := len(b)
	if n == 0 {
		return false
	}
	i := 0
	if b[i] == '-' {
		i++
		if i == n {
			return false
		}
	}
	if b[i] == '0' {
		i++
	} else if b[i] >= '1' && b[i] <= '9' {
		i++
		for i < n && b[i] >= '0' && b[i] <= '9' {
			i++
		}
	} else {
		return false
	}
	if i < n && b[i] == '.' {
		i++
		if i == n || b[i] < '0' || b[i] > '9' {
			return false
		}
		for i < n && b[i] >= '0' && b[i] <= '9' {
			i++
		}
	}
	hasExp := false
	if i < n && (b[i] == 'e' || b[i] == 'E') {
		hasExp = true
		i++
		if i < n && (b[i] == '+' || b[i] == '-') {
			i++
		}
		if i == n || b[i] < '0' || b[i] > '9' {
			return false
		}
		for i < n && b[i] >= '0' && b[i] <= '9' {
			i++
		}
	}
	if i != n {
		return false
	}
	// Any valid JSON number without an exponent and <= 300 digits is strictly finite (< 1e300 < MaxFloat64).
	if hasExp || n > 300 {
		if f, _ := strconv.ParseFloat(string(b), 64); math.IsInf(f, 0) {
			return false
		}
	}
	return true
}

// isMinimalJSONString reports whether s is a single valid JSON string token (no surrounding whitespace)
// already in jsontext's minimal escaped form (RFC 8785 §3.2.2.2). Safe on unvalidated inputs: unescaped
// control bytes, interior quotes, trailing backslashes, invalid UTF-8, and non-minimal escapes all
// return false so callers fall back to strict jsontext validation/formatting.
func isMinimalJSONString(s []byte) bool {
	if len(s) < 2 || s[0] != '"' || s[len(s)-1] != '"' {
		return false
	}
	hasNonASCII := false
	for i := 1; i < len(s)-1; i++ {
		c := s[i]
		if c < 0x20 || c == '"' {
			return false
		}
		if c >= utf8.RuneSelf {
			hasNonASCII = true
			continue
		}
		if c != '\\' {
			continue
		}
		if i+1 >= len(s)-1 {
			return false
		}
		switch s[i+1] {
		case '"', '\\', 'b', 'f', 'n', 'r', 't':
			i++
		case 'u':
			// Only control characters U+0000..U+001F (other than \b, \f, \n, \r, \t) stay \u00xx
			// in lowercase hex; every other \uXXXX escape (uppercase hex, printable ASCII, or
			// surrogate pairs) rewrites under minimal escaping.
			if i+5 >= len(s)-1 || s[i+2] != '0' || s[i+3] != '0' {
				return false
			}
			hi, lo := s[i+4], s[i+5]
			if hi != '0' && hi != '1' {
				return false
			}
			if !((lo >= '0' && lo <= '9') || (lo >= 'a' && lo <= 'f')) {
				return false
			}
			var b byte
			if hi == '1' {
				b = 0x10
			}
			if lo <= '9' {
				b |= lo - '0'
			} else {
				b |= lo - 'a' + 10
			}
			if b == '\b' || b == '\f' || b == '\n' || b == '\r' || b == '\t' {
				return false
			}
			i += 5
		default:
			return false
		}
	}
	if hasNonASCII && !utf8.Valid(s[1:len(s)-1]) {
		return false
	}
	return true
}

// writeStackCanonical streams the comparison form of a single strict JSON value into w without cloning
// member values or materializing a full reordered copy of the document. Fails closed on invalid JSON,
// non-RFC-8259 whitespace, trailing tokens, overflowing numbers, or nesting past stackMaxDepth.
func writeStackCanonical(w io.Writer, value jsontext.Value) error {
	return writeStackCanonicalDepth(w, value, 0)
}

func writeStackCanonicalDepth(w io.Writer, value jsontext.Value, depth int) error {
	value = jsontext.Value(trimJSONSpace(value))
	if len(value) == 0 {
		return errStackNotJSON
	}
	switch value.Kind() {
	case jsontext.KindBeginObject:
		if depth >= stackMaxDepth {
			return errStackNotJSON
		}
		obj, ok := objectOf(value)
		if !ok {
			return errStackNotJSON
		}
		if _, err := w.Write([]byte{'{'}); err != nil {
			return err
		}
		var quoteBuf []byte
		for i, name := range obj.names {
			if i > 0 {
				if _, err := w.Write([]byte{','}); err != nil {
					return err
				}
			}
			var err error
			quoteBuf, err = jsontext.AppendQuote(quoteBuf[:0], name)
			if err != nil {
				return err
			}
			if _, err := w.Write(quoteBuf); err != nil {
				return err
			}
			if _, err := w.Write([]byte{':'}); err != nil {
				return err
			}
			if err := writeStackCanonicalDepth(w, obj.members[name], depth+1); err != nil {
				return err
			}
		}
		_, err := w.Write([]byte{'}'})
		return err
	case jsontext.KindBeginArray:
		if depth >= stackMaxDepth {
			return errStackNotJSON
		}
		elems, ok := elementsOf(value)
		if !ok {
			return errStackNotJSON
		}
		if _, err := w.Write([]byte{'['}); err != nil {
			return err
		}
		for i, elem := range elems {
			if i > 0 {
				if _, err := w.Write([]byte{','}); err != nil {
					return err
				}
			}
			if err := writeStackCanonicalDepth(w, elem, depth+1); err != nil {
				return err
			}
		}
		_, err := w.Write([]byte{']'})
		return err
	case jsontext.KindString:
		if isMinimalJSONString(value) {
			_, err := w.Write(value)
			return err
		}
		formatted, err := formatComparisonForm(value)
		if err != nil {
			return err
		}
		_, err = w.Write(formatted)
		return err
	case jsontext.KindNull:
		if !bytes.Equal(value, []byte("null")) {
			return errStackNotJSON
		}
		_, err := w.Write(value)
		return err
	case jsontext.KindTrue:
		if !bytes.Equal(value, []byte("true")) {
			return errStackNotJSON
		}
		_, err := w.Write(value)
		return err
	case jsontext.KindFalse:
		if !bytes.Equal(value, []byte("false")) {
			return errStackNotJSON
		}
		_, err := w.Write(value)
		return err
	case jsontext.KindNumber:
		if !validStackNumber(value) {
			return errStackNotJSON
		}
		_, err := w.Write(value)
		return err
	default:
		return errStackNotJSON
	}
}

// stackCanonical is S19's canon: the comparison form of data when it is strict JSON, else data itself.
func stackCanonical(data []byte) []byte {
	if checkStrictJSON(data) != nil {
		return data
	}
	var out bytes.Buffer
	out.Grow(len(data))
	if err := writeStackCanonical(&out, jsontext.Value(trimJSONSpace(data))); err != nil {
		return data
	}
	return out.Bytes()
}

// stackJCSSHA256 is SHA-256 of stackCanonical(data), lower hex: S19's non-stream body digest
// (digestStackBody) and S18's forwarded_jcs_sha256 (S26 body_jcs_sha256), one function so the two are
// the same value by construction. It streams directly into SHA-256 so hashing a 32 MiB body allocates
// only O(object keys) metadata instead of a full copy. It lives here because the conformance tool
// compiles the S18 check from stack_check.go, stack_policy.go, stack_json.go and stack_seam.go alone
// (deploy/relay/conformance/Dockerfile).
func stackJCSSHA256(data []byte) string {
	if checkStrictJSON(data) != nil {
		sum := sha256.Sum256(data)
		return hex.EncodeToString(sum[:])
	}
	h := sha256.New()
	if err := writeStackCanonical(h, jsontext.Value(trimJSONSpace(data))); err != nil {
		sum := sha256.Sum256(data)
		return hex.EncodeToString(sum[:])
	}
	return hex.EncodeToString(h.Sum(nil))
}

// canonicalText is the comparison form of a value already accepted by checkStrictJSON. Raw values of a
// checked text always format; the empty answer for one that does not never equals the form of any
// value, so a comparison fails closed.
func canonicalText(value jsontext.Value) string {
	if value == nil {
		return ""
	}
	var out bytes.Buffer
	out.Grow(len(value))
	if err := writeStackCanonical(&out, jsontext.Value(trimJSONSpace(value))); err != nil {
		return ""
	}
	return out.String()
}

// sameStackJSON reports equality of two present strict JSON values under the comparison form without
// materializing full canonical copies. Equal bytes short-circuit immediately; differing bytes are
// compared recursively via zero-copy objectOf/elementsOf and minimal-string fast paths so a relay
// that reorders keys in a 32 MiB messages array allocates only O(metadata) KiB.
func sameStackJSON(left, right jsontext.Value) bool {
	return sameStackJSONDepth(left, right, 0)
}

func sameStackJSONDepth(left, right jsontext.Value, depth int) bool {
	if left == nil || right == nil {
		return false
	}
	if len(left) > 0 && bytes.Equal(left, right) && left.Kind() != jsontext.KindInvalid {
		return true
	}
	left = jsontext.Value(trimJSONSpace(left))
	right = jsontext.Value(trimJSONSpace(right))
	if len(left) == 0 || len(right) == 0 {
		return false
	}
	lk, rk := left.Kind(), right.Kind()
	if lk != rk {
		return false
	}
	switch lk {
	case jsontext.KindBeginObject:
		if depth >= stackMaxDepth {
			return false
		}
		lo, ok := objectOf(left)
		if !ok {
			return false
		}
		ro, ok := objectOf(right)
		if !ok {
			return false
		}
		if len(lo.names) != len(ro.names) {
			return false
		}
		for i, name := range lo.names {
			if ro.names[i] != name {
				return false
			}
			if !sameStackJSONDepth(lo.members[name], ro.members[name], depth+1) {
				return false
			}
		}
		return true
	case jsontext.KindBeginArray:
		if depth >= stackMaxDepth {
			return false
		}
		le, ok := elementsOf(left)
		if !ok {
			return false
		}
		re, ok := elementsOf(right)
		if !ok {
			return false
		}
		if len(le) != len(re) {
			return false
		}
		for i := range le {
			if !sameStackJSONDepth(le[i], re[i], depth+1) {
				return false
			}
		}
		return true
	case jsontext.KindString:
		lMin := isMinimalJSONString(left)
		rMin := isMinimalJSONString(right)
		if lMin && rMin {
			return bytes.Equal(left, right)
		}
		var lb, rb []byte
		var err error
		if lMin {
			lb = left
		} else {
			lb, err = formatComparisonForm(left)
			if err != nil {
				return false
			}
		}
		if rMin {
			rb = right
		} else {
			rb, err = formatComparisonForm(right)
			if err != nil {
				return false
			}
		}
		return bytes.Equal(lb, rb)
	case jsontext.KindNull:
		return bytes.Equal(left, []byte("null")) && bytes.Equal(right, []byte("null"))
	case jsontext.KindTrue:
		return bytes.Equal(left, []byte("true")) && bytes.Equal(right, []byte("true"))
	case jsontext.KindFalse:
		return bytes.Equal(left, []byte("false")) && bytes.Equal(right, []byte("false"))
	case jsontext.KindNumber:
		return bytes.Equal(left, right) && validStackNumber(left)
	default:
		return false
	}
}

// stackObject is one JSON object: its members' exact texts by name, and the names in JCS order
// (RFC 8785 section 3.2.3, UTF-16 code units), the order a refusal path is searched in.
type stackObject struct {
	names   []string
	members map[string]jsontext.Value
}

// objectOf reads value as an object, or reports false when it is not one. value must come from a
// text checkStrictJSON accepted (no duplicate names, valid UTF-8). Returned member slices are
// read-only 3-index sub-slices into value (zero clones); callers must not mutate them.
func objectOf(value jsontext.Value) (stackObject, bool) {
	if value.Kind() != jsontext.KindBeginObject {
		return stackObject{}, false
	}
	dec := jsontext.NewDecoder(bytes.NewBuffer(value))
	if _, err := dec.ReadToken(); err != nil {
		return stackObject{}, false
	}
	object := stackObject{members: map[string]jsontext.Value{}}
	for dec.PeekKind() != jsontext.KindEndObject {
		token, err := dec.ReadToken()
		if err != nil {
			return stackObject{}, false
		}
		// A token is valid only until the decoder's next call.
		name := token.String()
		member, err := dec.ReadValue()
		if err != nil {
			return stackObject{}, false
		}
		end := int(dec.InputOffset())
		start := end - len(member)
		if start < 0 || end > len(value) {
			return stackObject{}, false
		}
		object.names = append(object.names, name)
		object.members[name] = value[start:end:end]
	}
	endTok, err := dec.ReadToken()
	if err != nil || endTok.Kind() != jsontext.KindEndObject {
		return stackObject{}, false
	}
	if _, err := dec.ReadToken(); !errors.Is(err, io.EOF) {
		return stackObject{}, false
	}
	slices.SortFunc(object.names, compareUTF16)
	return object, true
}

// elementsOf reads value as an array, or reports false when it is not one. Returned element slices
// are read-only 3-index sub-slices into value (zero clones); callers must not mutate them.
func elementsOf(value jsontext.Value) ([]jsontext.Value, bool) {
	if value.Kind() != jsontext.KindBeginArray {
		return nil, false
	}
	dec := jsontext.NewDecoder(bytes.NewBuffer(value))
	if _, err := dec.ReadToken(); err != nil {
		return nil, false
	}
	var elements []jsontext.Value
	for dec.PeekKind() != jsontext.KindEndArray {
		element, err := dec.ReadValue()
		if err != nil {
			return nil, false
		}
		end := int(dec.InputOffset())
		start := end - len(element)
		if start < 0 || end > len(value) {
			return nil, false
		}
		elements = append(elements, value[start:end:end])
	}
	endTok, err := dec.ReadToken()
	if err != nil || endTok.Kind() != jsontext.KindEndArray {
		return nil, false
	}
	if _, err := dec.ReadToken(); !errors.Is(err, io.EOF) {
		return nil, false
	}
	return elements, true
}

// stringOf reads value as a JSON string, or reports false when it is not one.
func stringOf(value jsontext.Value) (string, bool) {
	if value.Kind() != jsontext.KindString {
		return "", false
	}
	text, err := jsontext.AppendUnquote(nil, value)
	if err != nil {
		return "", false
	}
	return string(text), true
}

// quoteJSON is the JCS text of the JSON string s (s is valid UTF-8).
func quoteJSON(s string) jsontext.Value {
	quoted, err := jsontext.AppendQuote(nil, s)
	if err != nil {
		return nil
	}
	return jsontext.Value(canonicalText(quoted))
}

// compareUTF16 orders member names as RFC 8785 sorts them: by their UTF-16 code units. It differs
// from Go's byte order only between a supplementary character and U+E000..U+FFFF.
func compareUTF16(a, b string) int {
	ua := utf16.Encode([]rune(a))
	ub := utf16.Encode([]rune(b))
	return slices.Compare(ua, ub)
}

// unionNames is the JCS-ordered union of name lists.
func unionNames(lists ...[]string) []string {
	seen := map[string]bool{}
	var names []string
	for _, list := range lists {
		for _, name := range list {
			if !seen[name] {
				seen[name] = true
				names = append(names, name)
			}
		}
	}
	slices.SortFunc(names, compareUTF16)
	return names
}

// pointerToken escapes one RFC 6901 reference token.
func pointerToken(name string) string {
	return strings.ReplaceAll(strings.ReplaceAll(name, "~", "~0"), "/", "~1")
}

// firstDifference is the JSON pointer of the first place two values differ under the comparison form, or ""
// when they are equal. Absent is nil. Objects are searched in JCS member order, arrays by index; a
// value of another kind, or of another type on each side, differs as a whole.
func firstDifference(pointer string, received, forwarded jsontext.Value) string {
	switch {
	case received == nil && forwarded == nil:
		return ""
	case received == nil || forwarded == nil:
		return pointer
	case sameStackJSON(received, forwarded):
		return ""
	}
	if left, ok := objectOf(received); ok {
		if right, ok := objectOf(forwarded); ok {
			for _, name := range unionNames(left.names, right.names) {
				if path := firstDifference(pointer+"/"+pointerToken(name), left.members[name], right.members[name]); path != "" {
					return path
				}
			}
			return pointer
		}
	}
	if left, ok := elementsOf(received); ok {
		if right, ok := elementsOf(forwarded); ok {
			for index := 0; index < max(len(left), len(right)); index++ {
				var l, r jsontext.Value
				if index < len(left) {
					l = left[index]
				}
				if index < len(right) {
					r = right[index]
				}
				if path := firstDifference(pointer+"/"+strconv.Itoa(index), l, r); path != "" {
					return path
				}
			}
		}
	}
	return pointer
}
