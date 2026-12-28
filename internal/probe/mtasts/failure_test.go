package mtasts

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/url"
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

// A policy host that did not answer is not one without a policy. One that
// does not exist, or that answered, if only with a certificate that is not
// valid for it (RFC 8461 §3.3), is.
func TestRun_PolicyNotFetched(t *testing.T) {
	const policyURL = "https://mta-sts.example.com/.well-known/mta-sts.txt"
	refused := &url.Error{Op: "Get", URL: policyURL, Err: errors.New("connection refused")}
	badCertificate := &url.Error{Op: "Get", URL: policyURL, Err: &tls.CertificateVerificationError{Err: x509.UnknownAuthorityError{}}}
	lookup := func(err *net.DNSError) error {
		return &url.Error{Op: "Get", URL: policyURL, Err: &net.OpError{Op: "dial", Net: "tcp", Err: err}}
	}
	const txt = "v=STSv1; id=2024"
	for _, tc := range []struct {
		name string
		txt  string
		http stubHTTP
		want signals.Status
	}{
		{"no connection", txt, stubHTTP{err: refused}, signals.StatusUnknown},
		{"the body was cut off", txt, stubHTTP{status: http.StatusOK, err: errors.New("unexpected EOF")}, signals.StatusUnknown},
		{"the name of the host was not resolved", txt, stubHTTP{err: lookup(&net.DNSError{Err: "server misbehaving", IsTemporary: true})}, signals.StatusUnknown},
		{"no such host", txt, stubHTTP{err: lookup(&net.DNSError{Err: "no such host", IsNotFound: true})}, signals.StatusMisconfigured},
		{"a bad certificate", txt, stubHTTP{err: badCertificate}, signals.StatusMisconfigured},
		{"not found", txt, stubHTTP{status: http.StatusNotFound}, signals.StatusMisconfigured},
		{"no connection and no TXT", "", stubHTTP{err: refused}, signals.StatusAbsent},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := dnsclient.NewMock()
			if tc.txt != "" {
				m.TXT["_mta-sts.example.com"] = dnsclient.TXTResult{Records: []string{tc.txt}}
			}
			f := newProbe(m, tc.http).Run(context.Background(), "example.com")[0]
			if f.Status != tc.want {
				t.Errorf("status = %s (%v), want %s", f.Status, f.Reasons, tc.want)
			}
			if f.Status == signals.StatusUnknown && f.Confidence != 0 {
				t.Errorf("confidence = %v, want 0 for unknown", f.Confidence)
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
