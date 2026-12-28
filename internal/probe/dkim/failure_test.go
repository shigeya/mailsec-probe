package dkim

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/shigeya/mailsec-probe/internal/probe/dnsclient"
	"github.com/shigeya/mailsec-probe/internal/signals"
)

func TestRun_SelectorLookupFailures(t *testing.T) {
	selectors := []string{"a", "b", "c", "d"}
	cases := []struct {
		name   string
		scan   []string
		failed int
		want   signals.Status
	}{
		{"the only selector failed", selectors[:1], 1, signals.StatusUnknown},
		{"most failed", selectors, 3, signals.StatusUnknown},
		{"one of four failed", selectors, 1, signals.StatusAbsent},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := dnsclient.NewMock()
			for _, sel := range tc.scan[:tc.failed] {
				m.TXTErr[sel+"._domainkey.example.com"] = errors.New("SERVFAIL")
			}
			f := newProbeWithSelectors(t, m, tc.scan).Run(context.Background(), "example.com")[0]
			if f.Status != tc.want {
				t.Fatalf("status = %s (%v), want %s", f.Status, f.Reasons, tc.want)
			}
			if !strings.Contains(strings.Join(f.Reasons, "\n"), "failed") {
				t.Errorf("reasons %q do not mention the failed lookups", f.Reasons)
			}
		})
	}
}
