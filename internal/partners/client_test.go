package partners

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func call(c *Client, url string) error {
	req, _ := http.NewRequest(http.MethodGet, url, nil)
	_, _, err := c.Do(req)
	return err
}

func TestTheClientRefusesPrivateAddresses(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("{}")) }))
	defer ts.Close()
	if err := call(NewClient(false), ts.URL); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("an http loopback call: %v", err)
	}
	tls := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("{}")) }))
	defer tls.Close()
	if err := call(NewClient(false), tls.URL); !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), "not public") {
		t.Fatalf("an https loopback call: %v", err)
	}
	c := NewClient(true)
	if err := call(c, ts.URL); err != nil || c.Calls() != 1 {
		t.Fatalf("dev mode: %v, %d calls", err, c.Calls())
	}
}

func TestCheckURL(t *testing.T) {
	ctx := context.Background()
	c := NewClient(false)
	for _, raw := range []string{"http://example.com/", "https://127.0.0.1/", "https://10.0.0.5/x", "https://localhost/", "not a url", "https://u:p@example.com/"} {
		if err := c.CheckURL(ctx, "settings.url", raw); !errors.Is(err, ErrInvalidSettings) {
			t.Errorf("%s: %v", raw, err)
		}
	}
}

func TestTheClientFollowsNoRedirectsAndCapsAnswers(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/redirect", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/ok", http.StatusFound) })
	mux.HandleFunc("/big", func(w http.ResponseWriter, _ *http.Request) { w.Write(make([]byte, MaxAnswer+10)) })
	mux.HandleFunc("/boom", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) })
	mux.HandleFunc("/slow", func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(CallTimeout + time.Second):
		case <-r.Context().Done():
		}
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()
	c := NewClient(true)
	for _, path := range []string{"/redirect", "/big", "/boom"} {
		if err := call(c, ts.URL+path); !errors.Is(err, ErrUnavailable) {
			t.Errorf("%s: %v", path, err)
		}
	}
	if testing.Short() {
		return
	}
	if err := call(c, ts.URL+"/slow"); !errors.Is(err, ErrUnavailable) {
		t.Errorf("/slow: %v", err)
	}
}
