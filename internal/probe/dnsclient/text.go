package dnsclient

import (
	"strconv"
	"strings"
)

// decimalEscapeLen is the number of digits of a `\DDD` escape.
const decimalEscapeLen = 3

// unescapeText turns the inside of a presentation-form character-string
// (RFC 1035 §5.1) into its octets: `\DDD` is the octet with that decimal
// value, and `\X` is X. It returns ok=false when an escape is cut short
// or its value is over 255.
func unescapeText(s string) (string, bool) {
	if strings.IndexByte(s, '\\') < 0 {
		return s, true
	}
	var out strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' {
			out.WriteByte(s[i])
			continue
		}
		i++
		if i >= len(s) {
			return "", false
		}
		if s[i] < '0' || s[i] > '9' {
			out.WriteByte(s[i])
			continue
		}
		if i+decimalEscapeLen > len(s) {
			return "", false
		}
		octet, err := strconv.ParseUint(s[i:i+decimalEscapeLen], 10, 8)
		if err != nil {
			return "", false
		}
		out.WriteByte(byte(octet))
		i += decimalEscapeLen - 1
	}
	return out.String(), true
}
