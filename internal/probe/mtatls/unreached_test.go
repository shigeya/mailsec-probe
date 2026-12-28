package mtatls

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"testing"

	"github.com/shigeya/mailsec-probe/internal/probe/dnsclient"
	"github.com/shigeya/mailsec-probe/internal/signals"
)

// An MX that could not be asked says nothing about its STARTTLS or its
// certificate. What another MX was seen to do still counts.
func TestRun_UnreachedMX(t *testing.T) {
	const mx1, mx2 = "mx1.example.com", "mx2.example.com"
	cert := generateCert(t, mx1)
	spki := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	tlsa := func(data []byte) dnsclient.TLSAResult {
		return dnsclient.TLSAResult{Records: []dnsclient.TLSARecord{{Usage: 3, Selector: 1, MatchingType: 1, Data: data}}}
	}
	good, bad, none := tlsa(spki[:]), tlsa([]byte{0}), dnsclient.TLSAResult{}

	accepts := MXProbeResult{Connected: true, STARTTLSAdvertised: true, STARTTLSAccepted: true, PeerCertificates: []*x509.Certificate{cert}}
	plain := MXProbeResult{Connected: true}
	refused := MXProbeResult{ConnectErr: "connection refused"}
	noGreeting := MXProbeResult{Connected: true, ConnectErr: "smtp.NewClient: i/o timeout"}

	cases := []struct {
		name         string
		smtp1, smtp2 MXProbeResult
		tlsa1, tlsa2 dnsclient.TLSAResult
		starttls     signals.Status
		dane         signals.Status
	}{
		{"neither reached", refused, refused, good, good, signals.StatusUnknown, signals.StatusUnknown},
		{"neither reached, no TLSA", refused, refused, none, none, signals.StatusUnknown, signals.StatusAbsent},
		{"one not reached", accepts, refused, good, good, signals.StatusUnknown, signals.StatusUnknown},
		{"one without a greeting", accepts, noGreeting, good, good, signals.StatusUnknown, signals.StatusUnknown},
		{"neither with a greeting", noGreeting, noGreeting, good, good, signals.StatusUnknown, signals.StatusUnknown},
		{"one not reached, the other mismatches", accepts, refused, bad, good, signals.StatusUnknown, signals.StatusMisconfigured},
		{"one not reached, the other without STARTTLS", plain, refused, good, good, signals.StatusMisconfigured, signals.StatusMisconfigured},
		{"both reached", accepts, accepts, good, good, signals.StatusPresent, signals.StatusPresent},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := dnsclient.NewMock()
			m.MX["example.com"] = dnsclient.MXResult{Records: []dnsclient.MX{
				{Host: mx1, Preference: 10}, {Host: mx2, Preference: 20},
			}}
			m.TLSA["_25._tcp."+mx1], m.TLSA["_25._tcp."+mx2] = tc.tlsa1, tc.tlsa2
			p := newProbe(m, perHostStubDialer{results: map[string]MXProbeResult{mx1: tc.smtp1, mx2: tc.smtp2}})
			feats := p.Run(context.Background(), "example.com")
			for name, want := range map[string]signals.Status{featureSTARTTLS: tc.starttls, featureDANE: tc.dane} {
				f := featureNamed(t, feats, name)
				if f.Status != want {
					t.Errorf("%s = %s (%v), want %s", name, f.Status, f.Reasons, want)
				}
				if f.Status == signals.StatusUnknown && f.Confidence > 0.1 {
					t.Errorf("%s: confidence = %v for unknown", name, f.Confidence)
				}
			}
		})
	}
}
