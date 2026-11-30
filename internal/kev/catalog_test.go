package kev

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const sample = `{"catalogVersion":"2026.11.17","dateReleased":"2026-11-17T17:53:15Z","count":1,"vulnerabilities":[{"cveID":"CVE-2026-12345","vendorProject":"Example","product":"Widget","vulnerabilityName":"Example vulnerability","dateAdded":"2026-11-17","requiredAction":"Apply the vendor update."}]}`

type fakeTransport func(r *http.Request) (*http.Response, error)

func (f fakeTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func clientFor(t *testing.T, code int, body string, length int64) *http.Client {
	t.Helper()
	return &http.Client{Transport: fakeTransport(func(r *http.Request) (*http.Response, error) {
		if r.Method != "GET" || r.URL.String() != URL || r.Body != nil {
			t.Errorf("unexpected request %v %v", r.Method, r.URL)
		}
		return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(body)), ContentLength: length, Header: http.Header{}}, nil
	})}
}

func TestRefreshMeasuresBytesAndOfflineLoad(t *testing.T) {
	for _, length := range []int64{-1, int64(len(sample))} {
		target, path := t.TempDir(), CachePath(t.TempDir())
		var updates [][2]int64
		catalog, err := refresh(context.Background(), clientFor(t, 200, sample, length), path, target, func(done, total int64) { updates = append(updates, [2]int64{done, total}) })
		if err != nil || catalog.Count != 1 {
			t.Fatalf("refresh: %+v, %v", catalog, err)
		}
		if len(updates) < 2 || updates[0] != [2]int64{0, length} || updates[len(updates)-1] != [2]int64{int64(len(sample)), length} {
			t.Fatalf("progress: %v", updates)
		}
		saved, err := Load(path)
		if err != nil || !slices.Equal(saved.Entries, catalog.Entries) || saved.Version != catalog.Version {
			t.Errorf("saved catalog: %+v, %v", saved, err)
		}
	}
}

func TestFailedRefreshPreservesTheCache(t *testing.T) {
	path := CachePath(t.TempDir())
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(sample), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name, body string
		code       int
		length     int64
		cancel     bool
	}{
		{"http failure", "", 503, 0, false},
		{"bad data", `{"count":0}`, 200, -1, false},
		{"bad entry", strings.Replace(sample, "CVE-2026-", "CVE-abcd-", 1), 200, -1, false},
		{"incomplete body", sample, 200, int64(len(sample) + 1), false},
		{"over limit", "", 200, maxSize + 1, false},
		{"cancelled", sample, 200, -1, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			_, err := refresh(ctx, clientFor(t, test.code, test.body, test.length), path, t.TempDir(), func(done, _ int64) {
				if test.cancel && done > 0 {
					cancel()
				}
			})
			if err == nil || (test.cancel && !errors.Is(err, context.Canceled)) {
				t.Fatalf("error: %v", err)
			}
			data, err := os.ReadFile(path)
			if err != nil || string(data) != sample {
				t.Fatalf("previous catalog lost: %v", err)
			}
			names, err := os.ReadDir(filepath.Dir(path))
			if err != nil || len(names) != 1 {
				t.Fatalf("left temporary files: %v %v", names, err)
			}
		})
	}
}

func TestRefreshKeepsEvidenceReadOnly(t *testing.T) {
	target := t.TempDir()
	path := CachePath(target)
	client := &http.Client{Transport: fakeTransport(func(*http.Request) (*http.Response, error) {
		t.Fatal("sent a request for an invalid destination")
		return nil, nil
	})}
	if _, err := refresh(context.Background(), client, path, target, nil); err == nil {
		t.Fatal("cache inside evidence accepted")
	}
	if _, err := os.Stat(filepath.Dir(path)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("directory was created: %v", err)
	}
}
