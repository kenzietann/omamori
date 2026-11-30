package defender

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestReadRetriesAndMutationNeverFollowsRedirects(t *testing.T) {
	const id = "aaaabbbb-0000-cccc-1111-dddd2222eeee"
	calls := 0
	client, err := New(id, id, "fake-secret", roundTrip(func(req *http.Request) (*http.Response, error) {
		calls++
		if req.URL.Host != "api.security.microsoft.com" {
			t.Fatalf("unexpected destination %s", req.URL.Host)
		}
		code, body, headers := http.StatusOK, `{"id":"aaaabbbb-0000-cccc-1111-dddd2222eeee","status":"Succeeded"}`, make(http.Header)
		switch {
		case req.Method == "POST":
			code = http.StatusTemporaryRedirect
			headers.Set("Location", "https://other.example/")
			body = "fake-token"
		case calls == 1:
			code = http.StatusTooManyRequests
			headers.Set("Retry-After", "0")
		}
		return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(body)), Header: headers, Request: req}, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	s := &Session{client: client, token: "fake-token"}
	if _, err := s.Action(context.Background(), id); err != nil || calls != 2 {
		t.Fatalf("status retry: calls=%d %v", calls, err)
	}
	_, err = s.Submit(context.Background(), "one-device", "Isolate", "test")
	if err == nil || calls != 3 || strings.Contains(err.Error(), "fake-token") || Rejected(err) {
		t.Fatalf("unexpected action follow-up: calls=%d %v", calls, err)
	}
}
func TestCancelledRateLimitWaitExitsWithoutRetry(t *testing.T) {
	const id = "aaaabbbb-0000-cccc-1111-dddd2222eeee"
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls := 0
	c, err := New(id, id, "synthetic", roundTrip(func(req *http.Request) (*http.Response, error) {
		calls++
		cancel()
		return &http.Response{StatusCode: 503, Body: io.NopCloser(strings.NewReader("")), Header: make(http.Header), Request: req}, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	_, err = (&Session{client: c, token: "synthetic"}).Action(ctx, id)
	if !errors.Is(err, context.Canceled) || calls != 1 {
		t.Fatal(err, calls)
	}
}
