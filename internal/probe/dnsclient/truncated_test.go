package dnsclient

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// startTruncatingServer serves one TXT record on a loopback port. Over
// UDP the answer has the TC bit set and no record; over TCP the record is
// there and the TC bit is tcpTC.
func startTruncatingServer(t *testing.T, text string, tcpTC bool) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	pc, err := net.ListenPacket("udp", ln.Addr().String())
	if err != nil {
		_ = ln.Close()
		t.Skipf("port collision (UDP/TCP same port): %v", err)
	}
	reply := func(tc, withRecord bool) dns.HandlerFunc {
		return func(w dns.ResponseWriter, q *dns.Msg) {
			m := new(dns.Msg)
			m.SetReply(q)
			m.Truncated = tc
			if withRecord {
				hdr := dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 300}
				m.Answer = []dns.RR{&dns.TXT{Hdr: hdr, Txt: []string{text}}}
			}
			_ = w.WriteMsg(m)
		}
	}
	for _, srv := range []*dns.Server{
		{PacketConn: pc, Handler: reply(true, false)},
		{Listener: ln, Handler: reply(tcpTC, true)},
	} {
		started := make(chan struct{})
		srv.NotifyStartedFunc = func() { close(started) }
		go func() { _ = srv.ActivateAndServe() }()
		<-started
		t.Cleanup(func() { _ = srv.Shutdown() })
	}
	return ln.Addr().String()
}

func lookupTXT(t *testing.T, servers ...string) (TXTResult, error) {
	t.Helper()
	c := &client{servers: servers, timeout: 2 * time.Second}
	return c.LookupTXT(context.Background(), "example.com")
}

// A truncated UDP answer is retried over TCP.
func TestExchange_TruncatedUDPIsRetriedOverTCP(t *testing.T) {
	got, err := lookupTXT(t, startTruncatingServer(t, "whole", false))
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Records) != 1 || got.Records[0] != "whole" {
		t.Errorf("records = %q", got.Records)
	}
}

// An answer that is truncated over TCP too is a failure of that server:
// the next one is asked, and without one the lookup is an error rather
// than a list that may lack records.
func TestExchange_TruncatedOverTCPToo(t *testing.T) {
	truncating := startTruncatingServer(t, "partial", true)

	got, err := lookupTXT(t, truncating, startTruncatingServer(t, "whole", false))
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Records) != 1 || got.Records[0] != "whole" {
		t.Errorf("records = %q, want the second server's", got.Records)
	}

	got, err = lookupTXT(t, truncating)
	if err == nil || !strings.Contains(err.Error(), "truncated") {
		t.Errorf("lookup = %+v, %v; want a truncation error", got, err)
	}
}
