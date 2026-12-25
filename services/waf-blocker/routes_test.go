package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

var controlRequests = []struct {
	method string
	path   string
	body   string
}{
	{http.MethodGet, "/api/waf/traffic", ""},
	{http.MethodPost, "/api/waf/threshold", `{"threshold":1.0}`},
	{http.MethodGet, "/api/waf/blocklist", ""},
	{http.MethodDelete, "/api/waf/blocklist/203.0.113.9", ""},
	{http.MethodPost, "/api/waf/reputation", `{"ip":"203.0.113.9","rep_score":0.5}`},
}

func newRouteTestBlocker(t *testing.T) (*Blocker, *int) {
	t.Helper()
	hits := 0
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.WriteHeader(http.StatusTeapot)
	}))
	t.Cleanup(backend.Close)
	b := NewBlocker(&Prefilter{}, backend.URL+"/predict-miss", backend.URL, backend.URL, 0.85)
	b.blocklist["203.0.113.9"] = ipBlockEntry{ExpiresAt: time.Now().Add(time.Hour), Reason: "test"}
	return b, &hits
}

func send(h http.Handler, method, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestPublicPortDoesNotExposeControlRoutes(t *testing.T) {
	for _, tc := range controlRequests {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			b, hits := newRouteTestBlocker(t)
			rec := send(newPublicMux(b), tc.method, tc.path, tc.body)
			if rec.Code != http.StatusTeapot || *hits != 1 {
				t.Fatalf("expected the request to go to the backend, got status %d and %d backend hits", rec.Code, *hits)
			}
			if got := b.GetThreshold(); got != 0.85 {
				t.Fatalf("threshold changed to %v", got)
			}
			if _, ok := b.blocklist["203.0.113.9"]; !ok {
				t.Fatal("blocklist entry was removed")
			}
			if _, ok := b.repCache["203.0.113.9"]; ok {
				t.Fatal("reputation was changed")
			}
		})
	}
}

func TestControlPortServesControlRoutes(t *testing.T) {
	b, hits := newRouteTestBlocker(t)
	mux := newControlMux(b)
	for _, tc := range controlRequests {
		if rec := send(mux, tc.method, tc.path, tc.body); rec.Code != http.StatusOK {
			t.Errorf("%s %s returned %d", tc.method, tc.path, rec.Code)
		}
	}
	if got := b.GetThreshold(); got != 1.0 {
		t.Errorf("threshold is %v, want 1.0", got)
	}
	if rec := send(mux, http.MethodGet, "/shop", ""); rec.Code != http.StatusNotFound {
		t.Errorf("control port forwarded normal traffic, status %d", rec.Code)
	}
	if *hits != 0 {
		t.Errorf("control port reached the backend %d times", *hits)
	}
}

func TestHealthOnBothPorts(t *testing.T) {
	b, _ := newRouteTestBlocker(t)
	for _, h := range []http.Handler{newPublicMux(b), newControlMux(b)} {
		if rec := send(h, http.MethodGet, "/health", ""); rec.Code != http.StatusOK {
			t.Errorf("health returned %d", rec.Code)
		}
	}
}
