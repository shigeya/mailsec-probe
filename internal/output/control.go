package output

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// escapeControls writes the control characters and invalid UTF-8 octets
// of s as `\DDD`, as DNS zone files do, so that a feature stays on its
// line and every octet of a record can be read.
func escapeControls(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if unicode.IsControl(r) || (r == utf8.RuneError && size == 1) {
			for _, c := range []byte(s[i : i+size]) {
				fmt.Fprintf(&b, "\\%03d", c)
			}
		} else {
			b.WriteString(s[i : i+size])
		}
		i += size
	}
	return b.String()
}
