package watchconfig

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestWebhookIsExplicitGenericAndDestinationRemainsPrivate(t *testing.T) {
	db := fixture(t)
	s := Default()
	s.Desktop = false
	if err := Save(db, s); err != nil {
		t.Fatal(err)
	}
	s, _ = Load(db)
	if got := deliver(t.Context(), db, s, 3, "high", nil, nil); got != "inbox only" {
		t.Fatal(got)
	}
	var calls int
	var body map[string]any
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Method != "POST" || r.URL.Query().Get("token") != "SECRET-FIXTURE" {
			t.Error("unexpected request")
		}
		json.NewDecoder(r.Body).Decode(&body)
		w.WriteHeader(202)
	}))
	defer server.Close()
	url := server.URL + "/test?token=SECRET-FIXTURE"
	if err := SetWebhook(db, url); err != nil {
		t.Fatal(err)
	}
	s, err := Load(db)
	if err != nil || s.WebhookHost == "" || strings.Contains(s.WebhookHost, "FIXTURE") {
		t.Fatal(s, err)
	}
	data, _ := os.ReadFile(filepath.Join(db+".ai-watch", policyFile))
	if strings.Contains(string(data), "FIXTURE") {
		t.Fatal("URL leaked into settings")
	}
	if got := deliver(t.Context(), db, s, 3, "high", func(context.Context) string { t.Fatal("desktop opted out"); return "" }, server.Client()); got != "webhook submitted" {
		t.Fatal(got)
	}
	if calls != 1 || len(body) != 4 || body["severity"] != "high" || body["count"] != float64(3) {
		t.Fatal(body, calls)
	}
	if err := ForgetWebhook(db); err != nil {
		t.Fatal(err)
	}
	if got := deliver(t.Context(), db, s, 3, "critical", nil, nil); !strings.Contains(got, "settings changed") || calls != 1 {
		t.Fatal(got, calls)
	}
	for _, bad := range []string{"http://127.0.0.1/path", "https://user:pass@example.com/x", "https://example.com/path#part", "\nhttps://example.test/x"} {
		if _, err := WebhookHost(bad); err == nil {
			t.Fatal(bad)
		}
	}
}
func TestNoticeFallbackAndNoRedirect(t *testing.T) {
	db := fixture(t)
	var followed int
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/next" {
			followed++
			return
		}
		http.Redirect(w, r, "/next", 307)
	}))
	defer server.Close()
	if err := SetWebhook(db, server.URL); err != nil {
		t.Fatal(err)
	}
	s, _ := Load(db)
	client := server.Client()
	client.CheckRedirect = hookClient.CheckRedirect
	got := deliver(t.Context(), db, s, 1, "unknown\nraw evidence", func(context.Context) string { return "unavailable" }, client)
	if got != "desktop unavailable; webhook failed" || followed > 0 {
		t.Fatal(got, followed)
	}
}

func TestWebhookChecksConsentAfterDesktopSubmission(t *testing.T) {
	db := fixture(t)
	var calls int
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls++ }))
	defer server.Close()
	if err := SetWebhook(db, server.URL); err != nil {
		t.Fatal(err)
	}
	s, err := Load(db)
	if err != nil {
		t.Fatal(err)
	}
	got := deliver(t.Context(), db, s, 1, "medium", func(context.Context) string {
		rev := s
		rev.MinLevel = "critical"
		if err := Save(db, rev); err != nil {
			t.Fatal(err)
		}
		return "submitted"
	}, server.Client())
	if calls != 0 || !strings.Contains(got, "skipped") {
		t.Fatal(got, calls)
	}
}

func TestForgettingHookCancelsOutstandingWaitWithoutResubmission(t *testing.T) {
	db := fixture(t)
	entered := make(chan struct{})
	disconnect := make(chan struct{})
	release := make(chan struct{})
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(disconnect)
		var body any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
			return
		}
		close(entered)
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer server.Close()
	defer close(release)
	s := Default()
	s.Desktop = false
	if err := Save(db, s); err != nil {
		t.Fatal(err)
	}
	if err := SetWebhook(db, server.URL); err != nil {
		t.Fatal(err)
	}
	s, _ = Load(db)
	done := make(chan string, 1)
	go func() { done <- deliver(t.Context(), db, s, 1, "high", nil, server.Client()) }()
	select {
	case <-entered:
	case <-time.After(time.Second * 3):
		t.Fatal("missing fake POST")
	}
	if err := ForgetWebhook(db); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-done:
		if got != "webhook unconfirmed" {
			t.Fatal(got)
		}
	case <-time.After(time.Second * 2):
		t.Fatal("revoked delivery wait did not stop")
	}
	select {
	case <-disconnect:
	case <-time.After(time.Second):
		t.Fatal("HTTP request was not cancelled")
	}
}
