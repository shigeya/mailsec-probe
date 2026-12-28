package dnsclient

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/shigeya/dnsdata-go/resolver"
)

// startUDPServer answers every query on a loopback port with rcode and
// the given answer records (zone-file lines).
func startUDPServer(t *testing.T, rcode int, answers ...string) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rrs := make([]dns.RR, 0, len(answers))
	for _, a := range answers {
		rr, err := dns.NewRR(a)
		if err != nil {
			t.Fatalf("NewRR(%q): %v", a, err)
		}
		rrs = append(rrs, rr)
	}
	started := make(chan struct{})
	srv := &dns.Server{
		PacketConn:        pc,
		NotifyStartedFunc: func() { close(started) },
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
			m := new(dns.Msg)
			m.SetRcode(q, rcode)
			m.Answer = rrs
			_ = w.WriteMsg(m)
		}),
	}
	go func() { _ = srv.ActivateAndServe() }()
	<-started
	t.Cleanup(func() { _ = srv.Shutdown() })
	return pc.LocalAddr().String()
}

func newUDPClient(servers ...string) Client {
	return &client{servers: servers, timeout: 2 * time.Second}
}

// lookups runs every method of c once and returns the errors by method.
func lookups(c Client) map[string]error {
	ctx := context.Background()
	_, txtErr := c.LookupTXT(ctx, "example.com")
	_, mxErr := c.LookupMX(ctx, "example.com")
	_, tlsaErr := c.LookupTLSA(ctx, "example.com")
	_, dsErr := c.HasDS(ctx, "example.com")
	return map[string]error{"TXT": txtErr, "MX": mxErr, "TLSA": tlsaErr, "DS": dsErr}
}

// A response code other than NOERROR and NXDOMAIN says nothing about
// whether the records exist, so it must not read as an empty answer.
func TestLookup_FailureRCodeIsAnError(t *testing.T) {
	for _, rcode := range []int{dns.RcodeServerFailure, dns.RcodeRefused, dns.RcodeNotImplemented, dns.RcodeFormatError} {
		clients := map[string]Client{
			"doh": newDoHClient(t, func(string, uint16) (resolver.Response, error) {
				return resolver.Response{RCode: uint8(rcode)}, nil
			}),
			"udp": newUDPClient(startUDPServer(t, rcode)),
		}
		for transport, c := range clients {
			for method, err := range lookups(c) {
				if !errors.Is(err, ErrResponseCode) {
					t.Errorf("%s %s with %s: err = %v, want ErrResponseCode", transport, method, dns.RcodeToString[rcode], err)
					continue
				}
				if !strings.Contains(err.Error(), dns.RcodeToString[rcode]) {
					t.Errorf("%s %s: %q does not name %s", transport, method, err, dns.RcodeToString[rcode])
				}
			}
		}
	}
}

func TestLookup_NoErrorAndNXDomainAreAnswers(t *testing.T) {
	for _, rcode := range []int{dns.RcodeSuccess, dns.RcodeNameError} {
		clients := map[string]Client{
			"doh": newDoHClient(t, func(string, uint16) (resolver.Response, error) {
				return resolver.Response{RCode: uint8(rcode)}, nil
			}),
			"udp": newUDPClient(startUDPServer(t, rcode)),
		}
		for transport, c := range clients {
			for method, err := range lookups(c) {
				if err != nil {
					t.Errorf("%s %s with %s: %v", transport, method, dns.RcodeToString[rcode], err)
				}
			}
		}
	}
}

// A server that fails is passed over, like one that does not answer.
func TestExchange_FailingServerIsPassedOver(t *testing.T) {
	c := newUDPClient(
		startUDPServer(t, dns.RcodeServerFailure),
		startUDPServer(t, dns.RcodeSuccess, `example.com. 300 IN TXT "whole"`),
	)
	got, err := c.LookupTXT(context.Background(), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Records) != 1 || got.Records[0] != "whole" {
		t.Errorf("records = %q, want the second server's", got.Records)
	}
}

// miekg/dns keeps TXT data in presentation form; probes want the octets.
func TestUDPClient_LookupTXT_DecodesEscapes(t *testing.T) {
	c := newUDPClient(startUDPServer(t, dns.RcodeSuccess,
		`example.com. 300 IN TXT "v=DMARC1;\009p=reject" " \"q\" \\ \255"`))
	got, err := c.LookupTXT(context.Background(), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	want := "v=DMARC1;\tp=reject \"q\" \\ \xff"
	if len(got.Records) != 1 || got.Records[0] != want {
		t.Errorf("records = %q, want %q", got.Records, want)
	}
}
