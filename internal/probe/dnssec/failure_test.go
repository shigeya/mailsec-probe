package dnssec

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/shigeya/mailsec-probe/internal/probe/dnsclient"
	"github.com/shigeya/mailsec-probe/internal/signals"
)

// In ad-only mode "absent" needs both answers: no DS and no AD bit. A
// failed lookup leaves one of them open.
func TestRunADOnly_LookupFailures(t *testing.T) {
	servfail := errors.New("SERVFAIL")
	cases := []struct {
		name          string
		txtErr, dsErr error
		ds, ad        bool
		want          signals.Status
	}{
		{"both failed", servfail, servfail, false, false, signals.StatusUnknown},
		{"TXT failed, no DS", servfail, nil, false, false, signals.StatusUnknown},
		{"DS failed, no AD", nil, servfail, false, false, signals.StatusUnknown},
		{"TXT failed, DS present", servfail, nil, true, false, signals.StatusPresent},
		{"DS failed, AD set", nil, servfail, false, true, signals.StatusPresent},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := dnsclient.NewMock()
			m.DS["example.com"] = tc.ds
			m.TXT["example.com"] = dnsclient.TXTResult{Records: []string{"hello"}, AD: tc.ad}
			if tc.txtErr != nil {
				m.TXTErr["example.com"] = tc.txtErr
			}
			if tc.dsErr != nil {
				m.DSErr["example.com"] = tc.dsErr
			}
			f := New(m).Run(context.Background(), "example.com")[0]
			if f.Status != tc.want {
				t.Fatalf("status = %s (%v), want %s", f.Status, f.Reasons, tc.want)
			}
			if tc.txtErr != nil && strings.Contains(f.Reasons[0], "AD bit not set") {
				t.Errorf("reason %q claims an AD bit that was not seen", f.Reasons[0])
			}
		})
	}
}
