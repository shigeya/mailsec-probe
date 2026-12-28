package output

import (
	"bytes"
	"strings"
	"testing"

	"github.com/shigeya/mailsec-probe/internal/signals"
)

// Control characters of a record are written as \DDD; other text is kept.
func TestWriters_EscapeControlCharacters(t *testing.T) {
	reports := []signals.Report{{
		Domain: "example.com",
		Features: []signals.Feature{{
			Name:    "dmarc",
			Status:  signals.StatusPresent,
			Reasons: []string{"p=\x01\u0080\x7f\tnone\ncafé"},
		}},
		Errors: []string{"bad\x02"},
	}}
	var human, tsv bytes.Buffer
	if err := WriteHuman(&human, reports); err != nil {
		t.Fatal(err)
	}
	if err := WriteTSV(&tsv, reports); err != nil {
		t.Fatal(err)
	}
	for name, out := range map[string]string{"human": human.String(), "tsv": tsv.String()} {
		if strings.ContainsAny(out, "\x01\x02\x7f\u0080") {
			t.Errorf("%s output has control characters: %q", name, out)
		}
		if !strings.Contains(out, "café") {
			t.Errorf("%s output lost printable text: %q", name, out)
		}
	}
	if got, want := strings.Count(tsv.String(), "\n"), 3; got != want {
		t.Errorf("tsv has %d lines, want %d: %q", got, want, tsv.String())
	}
}
