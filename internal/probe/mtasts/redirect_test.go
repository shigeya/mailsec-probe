package mtasts

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/shigeya/mailsec-probe/internal/probe/dnsclient"
	"github.com/shigeya/mailsec-probe/internal/signals"
)

// serverHTTP fetches from a test server whatever the host of the URL is.
type serverHTTP struct {
	HTTPFetcher
	base string
}

func (s serverHTTP) Get(ctx context.Context, _ string) (int, string, error) {
	return s.HTTPFetcher.Get(ctx, s.base+defaultPath)
}

// A redirect is not followed (RFC 8461 §3.3), so a policy behind one is none.
func TestRun_PolicyBehindRedirect_IsNotRead(t *testing.T) {
	mux := http.NewServeMux()
	mux.Handle(defaultPath, http.RedirectHandler("/elsewhere", http.StatusFound))
	mux.HandleFunc("/elsewhere", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, enforcePolicy)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	for name, h := range map[string]HTTPFetcher{
		"the fetcher of a new probe": New(nil, false).HTTP,
		"NewHTTPFetcher":             NewHTTPFetcher(5*time.Second, ""),
	} {
		t.Run(name, func(t *testing.T) {
			for txt, want := range map[string]signals.Status{
				"v=STSv1; id=2024": signals.StatusMisconfigured,
				"":                 signals.StatusAbsent,
			} {
				m := dnsclient.NewMock()
				if txt != "" {
					m.TXT["_mta-sts.example.com"] = dnsclient.TXTResult{Records: []string{txt}}
				}
				f := newProbe(m, serverHTTP{h, srv.URL}).Run(context.Background(), "example.com")[0]
				if f.Status != want {
					t.Errorf("TXT %q: status = %s (%v), want %s", txt, f.Status, f.Reasons, want)
				}
				if d := f.Details.(Details); d.HTTPStatus != http.StatusFound || d.Policy.Mode != "" {
					t.Errorf("TXT %q: HTTP status %d, policy %+v; want 302 and none", txt, d.HTTPStatus, d.Policy)
				}
			}
		})
	}
}
