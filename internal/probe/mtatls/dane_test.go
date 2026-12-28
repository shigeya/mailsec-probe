package mtatls

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/shigeya/dnsdata-go/resolver"
	"github.com/shigeya/dnsdata-go/types"
	"github.com/shigeya/dnsdata-go/zone"

	"github.com/shigeya/mailsec-probe/internal/probe/dnsclient"
	"github.com/shigeya/mailsec-probe/internal/signals"
)

// dohFunc is a dnsclient.DoHResolver made of one function.
type dohFunc func(name string, qtype uint16) (resolver.Response, error)

func (f dohFunc) Resolve(_ context.Context, name string, qtype uint16) (resolver.Response, error) {
	return f(name, qtype)
}

func featureNamed(t *testing.T, feats []signals.Feature, name string) signals.Feature {
	t.Helper()
	for _, f := range feats {
		if f.Name == name {
			return f
		}
	}
	t.Fatalf("no feature %q in %+v", name, feats)
	return signals.Feature{}
}

// The default transport is DoH, and the shipped binary registers no
// handler in zone.DefaultRegistry: DANE must be found all the same.
func TestRun_DANEOverDoH_WithoutRegisteredHandlers(t *testing.T) {
	cert := generateCert(t, "mx.example.com")
	spki := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	record := func(label, rrtype, value string) resolver.Response {
		rr, err := zone.NewResourceRecord(label, 300, "IN", rrtype, value)
		if err != nil {
			t.Fatalf("NewResourceRecord: %v", err)
		}
		return resolver.Response{Records: []*zone.ResourceRecord{rr}}
	}
	dns := dnsclient.NewDoH(dohFunc(func(name string, qtype uint16) (resolver.Response, error) {
		switch qtype {
		case types.TypeMX:
			return record("example.com.", "MX", "10 mx.example.com."), nil
		case types.TypeTLSA:
			return record("_25._tcp.mx.example.com.", "TLSA", "3 1 1 "+hex.EncodeToString(spki[:])), nil
		}
		return resolver.Response{}, nil
	}))
	p := &Probe{DNS: dns, Port: 25, OurName: "test.local", Concurrency: 2, Dialer: stubDialer{result: MXProbeResult{
		Connected: true, STARTTLSAdvertised: true, STARTTLSAccepted: true,
		PeerCertificates: []*x509.Certificate{cert},
	}}}

	dane := featureNamed(t, p.Run(context.Background(), "example.com"), featureDANE)
	if dane.Status != signals.StatusPresent {
		t.Fatalf("dane = %s (%v), want present", dane.Status, dane.Reasons)
	}
}

// A TLSA lookup that failed says nothing about whether TLSA is published.
func TestRun_DANELookupFailures(t *testing.T) {
	cert := generateCert(t, "mx.example.com")
	spki := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	good := dnsclient.TLSAResult{Records: []dnsclient.TLSARecord{{Usage: 3, Selector: 1, MatchingType: 1, Data: spki[:]}}}
	bad := dnsclient.TLSAResult{Records: []dnsclient.TLSARecord{{Usage: 3, Selector: 1, MatchingType: 1, Data: []byte{0}}}}
	const mx1, mx2 = "_25._tcp.mx1.example.com", "_25._tcp.mx2.example.com"

	cases := []struct {
		name string
		tlsa map[string]dnsclient.TLSAResult
		fail []string
		want signals.Status
	}{
		{"every lookup failed", nil, []string{mx1, mx2}, signals.StatusUnknown},
		{"one failed, the other has none", nil, []string{mx2}, signals.StatusUnknown},
		{"one failed, the other matches", map[string]dnsclient.TLSAResult{mx1: good}, []string{mx2}, signals.StatusUnknown},
		{"one failed, the other does not match", map[string]dnsclient.TLSAResult{mx1: bad}, []string{mx2}, signals.StatusMisconfigured},
		{"none failed, none published", nil, nil, signals.StatusAbsent},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := dnsclient.NewMock()
			m.MX["example.com"] = dnsclient.MXResult{Records: []dnsclient.MX{
				{Host: "mx1.example.com", Preference: 10}, {Host: "mx2.example.com", Preference: 20},
			}}
			for k, v := range tc.tlsa {
				m.TLSA[k] = v
			}
			for _, k := range tc.fail {
				m.TLSAErr[k] = errors.New("SERVFAIL")
			}
			p := newProbe(m, stubDialer{result: MXProbeResult{
				Connected: true, STARTTLSAdvertised: true, STARTTLSAccepted: true,
				PeerCertificates: []*x509.Certificate{cert},
			}})
			dane := featureNamed(t, p.Run(context.Background(), "example.com"), featureDANE)
			if dane.Status != tc.want {
				t.Errorf("dane = %s (%v), want %s", dane.Status, dane.Reasons, tc.want)
			}
			if dane.Status == signals.StatusUnknown && dane.Confidence != 0 {
				t.Errorf("confidence = %v, want 0 for unknown", dane.Confidence)
			}
		})
	}
}
