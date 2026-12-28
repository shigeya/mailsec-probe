package mtasts

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/shigeya/mailsec-probe/internal/probe/dnsclient"
	"github.com/shigeya/mailsec-probe/internal/signals"
)

const enforcePolicy = "version: STSv1\nmode: enforce\nmx: *.mail.example.com\nmax_age: 86400\n"

// When the TXT lookup failed, neither "absent" nor "no TXT" is known.
func TestRun_TXTLookupFailure_IsUnknown(t *testing.T) {
	for name, h := range map[string]stubHTTP{
		"no policy":      {status: http.StatusNotFound},
		"policy present": {status: http.StatusOK, body: enforcePolicy},
	} {
		t.Run(name, func(t *testing.T) {
			m := dnsclient.NewMock()
			m.TXTErr["_mta-sts.example.com"] = errors.New("SERVFAIL")
			f := newProbe(m, h).Run(context.Background(), "example.com")[0]
			if f.Status != signals.StatusUnknown || f.Confidence != 0 {
				t.Errorf("feature = %s %v (%v), want unknown 0", f.Status, f.Confidence, f.Reasons)
			}
		})
	}
}

// A null MX names no host, so there is none for the policy to cover.
func TestRun_NullMX_IsNotAMismatch(t *testing.T) {
	m := dnsclient.NewMock()
	m.TXT["_mta-sts.example.com"] = dnsclient.TXTResult{Records: []string{"v=STSv1; id=2024"}}
	m.MX["example.com"] = dnsclient.MXResult{Records: []dnsclient.MX{{Host: "", Preference: 0}}}
	f := newProbe(m, stubHTTP{status: http.StatusOK, body: enforcePolicy}).Run(context.Background(), "example.com")[0]
	if f.Status != signals.StatusPresent {
		t.Errorf("status = %s (%v), want present", f.Status, f.Reasons)
	}
}
