package httpfetcher

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestRedirects(t *testing.T) {
	mux := http.NewServeMux()
	mux.Handle("/from", http.RedirectHandler("/to", http.StatusMovedPermanently))
	mux.HandleFunc("/to", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.UserAgent())
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	for _, tc := range []struct {
		name   string
		f      Fetcher
		path   string
		status int
		body   string // of a GET that ends at /to
	}{
		{"followed", New(5*time.Second, "test"), "/from", http.StatusOK, "test"},
		{"not followed", NewNoRedirect(5*time.Second, "test"), "/from", http.StatusMovedPermanently, ""},
		{"no redirect", NewNoRedirect(5*time.Second, ""), "/to", http.StatusOK, DefaultUserAgent},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status, body, err := tc.f.Get(context.Background(), srv.URL+tc.path)
			if err != nil || status != tc.status {
				t.Fatalf("Get = %d, %v; want %d", status, err, tc.status)
			}
			if tc.body != "" && body != tc.body {
				t.Errorf("body = %q, want %q", body, tc.body)
			}
			if status, err := tc.f.Head(context.Background(), srv.URL+tc.path); err != nil || status != tc.status {
				t.Errorf("Head = %d, %v; want %d", status, err, tc.status)
			}
		})
	}
}
